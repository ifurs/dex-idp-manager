package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// clean removes every variable the package reads, so the host cannot leak in.
func clean(t *testing.T) {
	t.Helper()
	for _, pair := range os.Environ() {
		name, _, _ := strings.Cut(pair, "=")
		for _, prefix := range []string{"VAULT_", "DEX_", "SYNC_", "METRICS_", "LOG_", "SSM_", "AWS_", "SECRETS_", "CLIENT_", "CA_CRT", "INTERNAL_METRICS"} {
			if strings.HasPrefix(strings.ToUpper(name), prefix) {
				t.Setenv(name, "")
				os.Unsetenv(name)
			}
		}
	}
}

func vaultEnv(t *testing.T) {
	t.Helper()
	clean(t)
	t.Setenv("VAULT_MOUNT_POINT", "kv")
	t.Setenv("VAULT_CLIENTS_PATH", "dex")
}

func mustLoad(t *testing.T) *Config {
	t.Helper()
	cfg, err := Load("", Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

func TestDefaults(t *testing.T) {
	vaultEnv(t)
	cfg := mustLoad(t)
	if cfg.General.SecretsBackend != "vault" || cfg.General.SyncInterval != time.Minute || cfg.General.LogLevel != "INFO" {
		t.Fatalf("general defaults: %+v", cfg.General)
	}
	if cfg.Dex.GRPCURL != "127.0.0.1:5557" || cfg.Dex.Timeout != 10*time.Second {
		t.Fatalf("dex defaults: %+v", cfg.Dex)
	}
	if !cfg.Vault.CertCA.Enabled || cfg.Vault.Engine != "v2" || cfg.Vault.Addr != "http://127.0.0.1:8200" {
		t.Fatalf("vault defaults: %+v", cfg.Vault)
	}
	if cfg.SSM != nil {
		t.Fatal("SSM settings must not load for the vault backend")
	}
}

func TestVaultCertCA(t *testing.T) {
	cases := map[string]TLSVerify{
		"false":           {Enabled: false},
		"False":           {Enabled: false},
		"0":               {Enabled: false},
		"true":            {Enabled: true},
		"":                {Enabled: true},
		"/etc/ssl/ca.pem": {Enabled: true, CAPath: "/etc/ssl/ca.pem"},
	}
	for value, want := range cases {
		vaultEnv(t)
		t.Setenv("VAULT_CERT_CA", value)
		if got := mustLoad(t).Vault.CertCA; got != want {
			t.Errorf("%q: got %+v, want %+v", value, got, want)
		}
	}
}

func TestVaultPathsAreRequired(t *testing.T) {
	clean(t)
	t.Setenv("VAULT_MOUNT_POINT", "kv")
	_, err := Load("", Overrides{})
	if err == nil || !strings.Contains(err.Error(), "VAULT_CLIENTS_PATH: Field required") {
		t.Fatalf("got %v", err)
	}
	if !IsConfigError(err) {
		t.Fatal("must be a configuration error")
	}
}

func TestChoicesAreValidated(t *testing.T) {
	vaultEnv(t)
	t.Setenv("VAULT_ENGINE", "v3")
	t.Setenv("LOG_LEVEL", "LOUD")
	_, err := Load("", Overrides{})
	if err == nil || !strings.Contains(err.Error(), "VAULT_ENGINE") || !strings.Contains(err.Error(), "LOG_LEVEL") {
		t.Fatalf("got %v", err)
	}
}

func TestLogLevelIsCaseInsensitive(t *testing.T) {
	vaultEnv(t)
	t.Setenv("LOG_LEVEL", "debug")
	if got := mustLoad(t).General.LogLevel; got != "DEBUG" {
		t.Fatalf("got %s", got)
	}
}

func TestErrorsNeverContainValues(t *testing.T) {
	vaultEnv(t)
	t.Setenv("VAULT_TOKEN", "s.supersecret")
	t.Setenv("SYNC_INTERVAL", "s.supersecret")
	t.Setenv("VAULT_PROXIES", "s.supersecret")
	os.Unsetenv("VAULT_CLIENTS_PATH")
	_, err := Load("", Overrides{})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("value in error: %v", err)
	}
}

func TestPruneExcludeIsCommaSeparated(t *testing.T) {
	vaultEnv(t)
	t.Setenv("SYNC_PRUNE_EXCLUDE", "a, b,,c")
	if got := mustLoad(t).General.SyncPruneExclude; !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Fatalf("got %v", got)
	}
}

func TestDexCertsAcceptNewAndLegacyNames(t *testing.T) {
	vaultEnv(t)
	t.Setenv("CLIENT_CRT", "/legacy.crt")
	t.Setenv("DEX_CA_CRT", "/new-ca.crt")
	cfg := mustLoad(t)
	if cfg.Dex.ClientCrt != "/legacy.crt" || cfg.Dex.CACrt != "/new-ca.crt" {
		t.Fatalf("got %+v", cfg.Dex)
	}
}

func TestEnvironmentWinsOverDotenv(t *testing.T) {
	vaultEnv(t)
	file := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(file, []byte("SYNC_INTERVAL=5\nvault_engine=v1\nDEX_GRPC_URL=dex:5557\n"), 0o600)
	t.Setenv("DEX_GRPC_URL", "127.0.0.1:1")
	cfg, err := Load(file, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.General.SyncInterval != 5*time.Second || cfg.Vault.Engine != "v1" || cfg.Dex.GRPCURL != "127.0.0.1:1" {
		t.Fatalf("got %+v %+v %+v", cfg.General, cfg.Vault.Engine, cfg.Dex.GRPCURL)
	}
}

func TestMissingDotenvIsIgnored(t *testing.T) {
	vaultEnv(t)
	if _, err := Load(filepath.Join(t.TempDir(), "absent"), Overrides{}); err != nil {
		t.Fatal(err)
	}
}

func TestOverridesWin(t *testing.T) {
	vaultEnv(t)
	t.Setenv("SYNC_ONCE", "false")
	once, interval, level := true, 7, "warning"
	cfg, err := Load("", Overrides{Once: &once, Interval: &interval, LogLevel: &level})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.General.SyncOnce || cfg.General.SyncInterval != 7*time.Second || cfg.General.LogLevel != "WARNING" {
		t.Fatalf("got %+v", cfg.General)
	}
}

func TestSSMBackend(t *testing.T) {
	clean(t)
	t.Setenv("SECRETS_BACKEND", "aws-ssm")
	t.Setenv("SSM_PATH", "/dex/clients/")
	cfg := mustLoad(t)
	if cfg.Vault != nil || cfg.SSM == nil || cfg.SSM.Path != "/dex/clients" {
		t.Fatalf("got %+v %+v", cfg.Vault, cfg.SSM)
	}
	t.Setenv("SSM_PATH", "/")
	if got := mustLoad(t).SSM.Path; got != "/" {
		t.Fatalf("root path: %q", got)
	}
}

func TestEmptySSMPathIsRejected(t *testing.T) {
	clean(t)
	t.Setenv("SECRETS_BACKEND", "aws-ssm")
	t.Setenv("SSM_PATH", "")
	if _, err := Load("", Overrides{}); err == nil || !strings.Contains(err.Error(), "SSM_PATH") {
		t.Fatalf("got %v", err)
	}
}

func TestNonFiniteTimeoutsAreRejected(t *testing.T) {
	for _, value := range []string{"nan", "inf", "-inf"} {
		vaultEnv(t)
		t.Setenv("DEX_TIMEOUT", value)
		if _, err := Load("", Overrides{}); err == nil || !strings.Contains(err.Error(), "DEX_TIMEOUT") {
			t.Errorf("%s: got %v", value, err)
		}
	}
}

func TestDotenvPasswordsWithDollarSignsSurvive(t *testing.T) {
	vaultEnv(t)
	file := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(file, []byte("VAULT_LDAP_PASSWORD=Pa$$W0RD\nVAULT_APPROLE_SECRET_ID=\"ab$1cd\"\n"), 0o600)
	cfg, err := Load(file, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Vault.LDAPPassword != "Pa$$W0RD" || cfg.Vault.AppRoleSecretID != "ab$1cd" {
		t.Fatalf("got %q %q", cfg.Vault.LDAPPassword, cfg.Vault.AppRoleSecretID)
	}
}

func TestSSMPathMustBeAbsolute(t *testing.T) {
	clean(t)
	t.Setenv("SECRETS_BACKEND", "aws-ssm")
	t.Setenv("SSM_PATH", "dex/clients")
	if _, err := Load("", Overrides{}); err == nil || !strings.Contains(err.Error(), "must start with '/'") {
		t.Fatalf("got %v", err)
	}
}

func TestProxies(t *testing.T) {
	vaultEnv(t)
	t.Setenv("VAULT_PROXIES", `{"https": "http://proxy:3128"}`)
	if got := mustLoad(t).Vault.Proxies; got["https"] != "http://proxy:3128" {
		t.Fatalf("got %v", got)
	}
}

// An unknown backend leaves open which source settings apply, so their
// absence must not be reported (dexus-vault reports only SECRETS_BACKEND).
func TestUnknownBackendReportsOnlyTheBackend(t *testing.T) {
	clean(t)
	t.Setenv("SECRETS_BACKEND", "consul")
	_, err := Load("", Overrides{})
	var cfgErr *Error
	if !errors.As(err, &cfgErr) {
		t.Fatalf("got %v, want a configuration error", err)
	}
	want := []string{"SECRETS_BACKEND: Input should be 'vault' or 'aws-ssm'"}
	if !reflect.DeepEqual(cfgErr.Problems, want) {
		t.Fatalf("problems %q, want %q", cfgErr.Problems, want)
	}
}
