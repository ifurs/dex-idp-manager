package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/source"
)

// fakeVault is a minimal Vault HTTP API for the endpoints the source uses.
type fakeVault struct {
	mu       sync.Mutex
	calls    []string
	tokens   map[string]time.Duration // token -> ttl (0 = never expires)
	secrets  map[string]any           // read path -> data (nil = soft deleted)
	keys     []string
	forbid   map[string]bool
	sealed   bool
	logins   int
	renewals int
	revoked  []string
}

func newFakeVault() *fakeVault {
	return &fakeVault{tokens: map[string]time.Duration{"root": 0}, secrets: map[string]any{}, forbid: map[string]bool{}}
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	f.calls = append(f.calls, r.Method+" "+path)
	token := r.Header.Get("X-Vault-Token")
	reply := func(code int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(body)
	}
	switch {
	case f.forbid[path]:
		reply(403, map[string]any{"errors": []string{"permission denied"}})
	case path == "sys/health":
		reply(200, map[string]any{"initialized": true, "sealed": f.sealed})
	case path == "auth/approle/login":
		var body map[string]string
		data, _ := io.ReadAll(r.Body)
		json.Unmarshal(data, &body)
		if body["secret_id"] != "abc" {
			reply(400, map[string]any{"errors": []string{"invalid secret id"}})
			return
		}
		f.logins++
		// a new token on every login, so tests can tell old from new
		tok := fmt.Sprintf("approle-token-%d", f.logins)
		f.tokens[tok] = time.Hour
		reply(200, map[string]any{"auth": map[string]any{"client_token": tok, "renewable": true, "lease_duration": 3600}})
	case path == "auth/token/lookup-self":
		ttl, ok := f.tokens[token]
		if !ok {
			reply(403, map[string]any{"errors": []string{"permission denied"}})
			return
		}
		reply(200, map[string]any{"data": map[string]any{"ttl": int(ttl.Seconds()), "renewable": ttl > 0}})
	case path == "auth/token/renew-self":
		f.renewals++
		f.tokens[token] = time.Hour
		reply(200, map[string]any{"auth": map[string]any{"client_token": token, "lease_duration": 3600}})
	case path == "auth/token/revoke-self":
		f.revoked = append(f.revoked, token)
		delete(f.tokens, token)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "LIST" || r.URL.Query().Get("list") == "true":
		if f.keys == nil {
			reply(404, map[string]any{"errors": []string{}})
			return
		}
		reply(200, map[string]any{"data": map[string]any{"keys": f.keys}})
	default:
		data, ok := f.secrets[path]
		if !ok {
			reply(404, map[string]any{"errors": []string{}})
			return
		}
		if strings.Contains(path, "/data/") {
			reply(200, map[string]any{"data": map[string]any{"data": data, "metadata": map[string]any{}}})
			return
		}
		reply(200, map[string]any{"data": data})
	}
}

func setup(t *testing.T, mutate func(*config.Vault)) (*fakeVault, *Source, *bytes.Buffer) {
	t.Helper()
	fake := newFakeVault()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	cfg := &config.Vault{
		Addr: server.URL, MountPoint: "kv", ClientsPath: "/dex/", Engine: "v2",
		CertCA: config.TLSVerify{Enabled: true}, RequestTimeout: 5 * time.Second,
		AuthMethod: "auto", Token: "root", AppRoleMount: "approle",
		KubernetesMount: "kubernetes", LDAPMount: "ldap", CertMount: "cert",
	}
	if mutate != nil {
		mutate(cfg)
	}
	logs := &bytes.Buffer{}
	s, err := New(cfg, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	return fake, s, logs
}

func TestAuthMethodSelection(t *testing.T) {
	cases := []struct {
		cfg  config.Vault
		want string
	}{
		{config.Vault{AuthMethod: "auto", Token: "t"}, "token"},
		{config.Vault{AuthMethod: "auto", Token: "t", AppRoleRoleID: "r"}, "approle"},
		{config.Vault{AuthMethod: "auto", Token: "t", KubernetesRole: "k"}, "kubernetes"},
		{config.Vault{AuthMethod: "auto", LDAPUsername: "u", LDAPPassword: "p"}, "ldap"},
		{config.Vault{AuthMethod: "auto", Cert: "c", CertKey: "k"}, "cert"},
		{config.Vault{AuthMethod: "ldap", Token: "t"}, "ldap"},
	}
	for _, tc := range cases {
		if got, _ := selectAuthMethod(&tc.cfg); got != tc.want {
			t.Errorf("%+v: got %s, want %s", tc.cfg, got, tc.want)
		}
	}
	if _, err := selectAuthMethod(&config.Vault{AuthMethod: "auto"}); err == nil || !strings.Contains(err.Error(), "No Vault auth method") {
		t.Fatalf("got %v", err)
	}
}

func TestReadSecretsV2(t *testing.T) {
	fake, s, _ := setup(t, nil)
	fake.keys = []string{"app", "nested/", "deleted", "denied"}
	fake.secrets["kv/data/dex/app"] = map[string]any{"secret": "s", "public": float64(1)}
	fake.secrets["kv/data/dex/deleted"] = nil
	fake.forbid["kv/data/dex/denied"] = true
	if err := s.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	entries, err := s.ReadSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []source.Entry{{Key: "app", Data: map[string]any{"secret": "s", "public": float64(1)}}, {Key: "deleted"}}
	if !reflect.DeepEqual(entries[:2], want) {
		t.Fatalf("got %#v", entries)
	}
	if len(entries) != 3 || entries[2].Key != "denied" || !strings.Contains(entries[2].Err, "permission denied") {
		t.Fatalf("denied entry: %#v", entries)
	}
	if !contains(fake.calls, "GET kv/metadata/dex") && !contains(fake.calls, "LIST kv/metadata/dex") {
		t.Fatalf("listed the wrong path: %v", fake.calls)
	}
}

func TestReadSecretsV1(t *testing.T) {
	fake, s, _ := setup(t, func(c *config.Vault) { c.Engine = "v1" })
	fake.keys = []string{"app"}
	fake.secrets["kv/dex/app"] = map[string]any{"secret": "s"}
	s.Connect(context.Background())
	entries, err := s.ReadSecrets(context.Background())
	if err != nil || len(entries) != 1 || entries[0].Data["secret"] != "s" {
		t.Fatalf("got %#v %v", entries, err)
	}
}

func TestMissingPathIsEmptyNotAnError(t *testing.T) {
	_, s, _ := setup(t, nil)
	s.Connect(context.Background())
	entries, err := s.ReadSecrets(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("got %#v %v", entries, err)
	}
}

func TestListPermissionErrorFailsWithHint(t *testing.T) {
	fake, s, _ := setup(t, nil)
	fake.forbid["kv/metadata/dex"] = true
	s.Connect(context.Background())
	_, err := s.ReadSecrets(context.Background())
	var serr *source.Error
	if !errors.As(err, &serr) || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("got %v", err)
	}
}

func TestEnvironmentTokenIsNotUsedForLoginMethods(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "root")
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	os.WriteFile(secretFile, []byte("abc\n"), 0o600) // trailing newline must be trimmed
	fake, s, _ := setup(t, func(c *config.Vault) {
		c.Token = ""
		c.AppRoleRoleID = "role"
		c.AppRoleSecretPath = secretFile
	})
	if err := s.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fake.logins != 1 || s.client.Token() != "approle-token-1" {
		t.Fatalf("logins=%d token=%q", fake.logins, s.client.Token())
	}
}

func TestEnsureSessionRenewsExpiringToken(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	os.WriteFile(secretFile, []byte("abc"), 0o600)
	fake, s, _ := setup(t, func(c *config.Vault) { c.Token = ""; c.AppRoleRoleID = "r"; c.AppRoleSecretPath = secretFile })
	s.Connect(context.Background())
	fake.tokens["approle-token-1"] = 30 * time.Second
	if err := s.EnsureSession(context.Background(), 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if fake.renewals != 1 {
		t.Fatalf("renewals=%d", fake.renewals)
	}
}

func TestEnsureSessionKeepsLongLivedToken(t *testing.T) {
	fake, s, _ := setup(t, nil)
	s.Connect(context.Background())
	s.EnsureSession(context.Background(), 2*time.Minute)
	if fake.renewals != 0 {
		t.Fatal("a non-expiring token must not be renewed")
	}
}

func TestEnsureSessionLogsInAgainWhenTokenIsGone(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	os.WriteFile(secretFile, []byte("abc"), 0o600)
	fake, s, _ := setup(t, func(c *config.Vault) { c.Token = ""; c.AppRoleRoleID = "r"; c.AppRoleSecretPath = secretFile })
	s.Connect(context.Background())
	delete(fake.tokens, "approle-token-1")
	if err := s.EnsureSession(context.Background(), time.Minute); err != nil {
		t.Fatal(err)
	}
	if fake.logins != 2 {
		t.Fatalf("logins=%d", fake.logins)
	}
}

func TestEnsureSessionFailsForInvalidStaticToken(t *testing.T) {
	fake, s, _ := setup(t, nil)
	s.Connect(context.Background())
	delete(fake.tokens, "root")
	if err := s.EnsureSession(context.Background(), time.Minute); err == nil || !strings.Contains(err.Error(), "no longer valid") {
		t.Fatalf("got %v", err)
	}
}

func TestCloseRevokesOnlyTokensItCreated(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	os.WriteFile(secretFile, []byte("abc"), 0o600)
	fake, s, _ := setup(t, func(c *config.Vault) { c.Token = ""; c.AppRoleRoleID = "r"; c.AppRoleSecretPath = secretFile })
	s.Connect(context.Background())
	s.Close(context.Background())
	if !reflect.DeepEqual(fake.revoked, []string{"approle-token-1"}) {
		t.Fatalf("revoked %v", fake.revoked)
	}

	fake, s, _ = setup(t, nil)
	s.Connect(context.Background())
	s.Close(context.Background())
	if len(fake.revoked) != 0 {
		t.Fatal("a configured token must not be revoked")
	}
}

func TestWaitsForSealedVault(t *testing.T) {
	fake, s, _ := setup(t, func(c *config.Vault) { c.MaxRetries = 1; c.RetryWait = time.Millisecond })
	fake.sealed = true
	if err := s.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Fatalf("got %v", err)
	}
}

func TestWarnsAboutInsecureTransport(t *testing.T) {
	logs := &bytes.Buffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	New(&config.Vault{AuthMethod: "auto", Token: "t", CertCA: config.TLSVerify{Enabled: false}, Addr: "http://vault.example.com:8200"}, log)
	if !strings.Contains(logs.String(), "verification is disabled") || !strings.Contains(logs.String(), "plain http") {
		t.Fatalf("logs: %s", logs)
	}
	logs.Reset()
	New(&config.Vault{AuthMethod: "auto", Token: "t", CertCA: config.TLSVerify{Enabled: true}, Addr: "http://127.0.0.1:8200"}, log)
	if logs.Len() != 0 {
		t.Fatalf("unexpected warning: %s", logs)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestRedirectsAreNotFollowedByDefault(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) { testRedirect(t, code) })
	}
}

func testRedirect(t *testing.T, code int) {
	var leaked []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = append(leaked, r.Header.Get("X-Vault-Token"))
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/health" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"initialized": true, "sealed": false}`))
			return
		}
		http.Redirect(w, r, target.URL+r.URL.Path, code)
	}))
	defer redirector.Close()
	s, err := New(&config.Vault{Addr: redirector.URL, AuthMethod: "token", Token: "leak-me", CertCA: config.TLSVerify{Enabled: true}, RequestTimeout: 5 * time.Second}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "VAULT_ALLOW_REDIRECT") {
		t.Fatalf("a redirect must fail with a hint, not be followed or count as success: %v", err)
	}
	if len(leaked) != 0 {
		t.Fatalf("the token reached the redirect target: %v", leaked)
	}
}

func TestAppRoleWithoutSecretID(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/sys/health":
			w.Write([]byte(`{"initialized": true, "sealed": false}`))
		case "/v1/auth/approle/login":
			json.NewDecoder(r.Body).Decode(&body)
			w.Write([]byte(`{"auth": {"client_token": "t"}}`))
		default:
			w.Write([]byte(`{"data": {"ttl": 0}}`))
		}
	}))
	defer server.Close()
	s, _ := New(&config.Vault{Addr: server.URL, AuthMethod: "auto", AppRoleRoleID: "role", AppRoleMount: "approle", CertCA: config.TLSVerify{Enabled: true}, RequestTimeout: 5 * time.Second}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err := s.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if body["role_id"] != "role" || body["secret_id"] != nil {
		t.Fatalf("login body %v", body)
	}
}

func TestReloginRevokesThePreviousToken(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	os.WriteFile(secretFile, []byte("abc"), 0o600)
	fake, s, _ := setup(t, func(c *config.Vault) { c.Token = ""; c.AppRoleRoleID = "r"; c.AppRoleSecretPath = secretFile })
	s.Connect(context.Background())
	fake.tokens["approle-token-1"] = 10 * time.Second // expiring, renewal not allowed below
	fake.mu.Lock()
	fake.forbid["auth/token/renew-self"] = true
	fake.mu.Unlock()
	if err := s.EnsureSession(context.Background(), time.Minute); err != nil {
		t.Fatal(err)
	}
	// the replaced token is revoked, the new one stays in use
	if fake.logins != 2 || !reflect.DeepEqual(fake.revoked, []string{"approle-token-1"}) || s.client.Token() != "approle-token-2" {
		t.Fatalf("logins=%d revoked=%v current=%s", fake.logins, fake.revoked, s.client.Token())
	}
}
