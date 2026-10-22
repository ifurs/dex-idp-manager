// Package vault reads Dex client definitions from a HashiCorp Vault KV
// secrets engine (v1 or v2), one secret per client under a path.
package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/approle"
	"github.com/hashicorp/vault/api/auth/kubernetes"
	"github.com/hashicorp/vault/api/auth/ldap"

	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/source"
)

// loginMethods obtain their own token and can log in again when it expires.
var loginMethods = map[string]bool{"approle": true, "kubernetes": true, "ldap": true, "cert": true}

// Source is the Vault secret backend.
type Source struct {
	cfg        *config.Vault
	log        *slog.Logger
	authMethod string
	client     *vaultapi.Client
}

// New checks the configuration and selects the auth method.
func New(cfg *config.Vault, log *slog.Logger) (*Source, error) {
	method, err := selectAuthMethod(cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.CertCA.Enabled {
		log.Warn("Vault TLS certificate verification is disabled (VAULT_CERT_CA=false), the connection and the Vault token can be intercepted")
	}
	if source.IsPlaintextRemote(cfg.Addr) {
		log.Warn(fmt.Sprintf("VAULT_ADDR %s uses plain http, the Vault token and client secrets travel unencrypted", cfg.Addr))
	}
	return &Source{cfg: cfg, log: log, authMethod: method}, nil
}

// Name implements source.Source.
func (s *Source) Name() string { return "vault" }

// AuthMethod is the selected auth method.
func (s *Source) AuthMethod() string { return s.authMethod }

func selectAuthMethod(cfg *config.Vault) (string, error) {
	switch {
	case cfg.AuthMethod != "auto":
		return cfg.AuthMethod, nil
	case cfg.AppRoleRoleID != "":
		return "approle", nil
	case cfg.KubernetesRole != "":
		return "kubernetes", nil
	case cfg.LDAPUsername != "" && cfg.LDAPPassword != "":
		return "ldap", nil
	case cfg.Cert != "" && cfg.CertKey != "":
		return "cert", nil
	case cfg.Token != "":
		return "token", nil
	}
	return "", &source.Error{Message: "No Vault auth method configured, set VAULT_TOKEN, VAULT_APPROLE_ROLE_ID, VAULT_KUBERNETES_ROLE, VAULT_LDAP_USERNAME/PASSWORD or VAULT_CERT/KEY"}
}

func (s *Source) path() string { return strings.Trim(s.cfg.ClientsPath, "/") }

// newClient builds a client from the settings only: the Vault library's own
// VAULT_* environment handling is not used, so behavior matches the docs.
func (s *Source) newClient() (*vaultapi.Client, error) {
	cfg := s.cfg
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if len(cfg.Proxies) > 0 {
		proxies := cfg.Proxies
		transport.Proxy = func(r *http.Request) (*url.URL, error) {
			if proxy, ok := proxies[r.URL.Scheme]; ok {
				return url.Parse(proxy)
			}
			return nil, nil
		}
	}
	apiConfig := &vaultapi.Config{
		Address: cfg.Addr,
		// net/http must never follow redirects itself: it would copy the
		// X-Vault-Token header to the new host. With VAULT_ALLOW_REDIRECT the
		// Vault client handles them (with its own checks); without it, a
		// redirect is an error, not a 3xx answer that would pass as success.
		HttpClient: &http.Client{
			Transport: transport,
			CheckRedirect: func(r *http.Request, _ []*http.Request) error {
				if cfg.AllowRedirect {
					return http.ErrUseLastResponse
				}
				return fmt.Errorf("redirect from Vault to %s refused, set VAULT_ALLOW_REDIRECT=true to follow it", r.URL.Host)
			},
		},
		Timeout:          cfg.RequestTimeout,
		DisableRedirects: !cfg.AllowRedirect,
	}
	tls := &vaultapi.TLSConfig{Insecure: !cfg.CertCA.Enabled, CACert: cfg.CertCA.CAPath}
	if cfg.Cert != "" && cfg.CertKey != "" {
		tls.ClientCert, tls.ClientKey = cfg.Cert, cfg.CertKey
	}
	if err := apiConfig.ConfigureTLS(tls); err != nil {
		return nil, source.Errorf(err, "Vault TLS configuration")
	}
	client, err := vaultapi.NewClient(apiConfig)
	if err != nil {
		return nil, source.Errorf(err, "Vault client")
	}
	// NewClient picks up VAULT_TOKEN from the environment; only the token
	// method may use a token it did not obtain itself
	client.ClearToken()
	if cfg.Namespace != "" {
		client.SetNamespace(cfg.Namespace)
	}
	return client, nil
}

// waitReady waits until Vault is reachable, initialized and unsealed.
func (s *Source) waitReady(ctx context.Context, client *vaultapi.Client) error {
	for attempt := 0; ; attempt++ {
		health, err := client.Sys().HealthWithContext(ctx)
		var problem string
		switch {
		case err != nil:
			problem = fmt.Sprintf("unreachable (%v)", err)
		case !health.Initialized:
			problem = "not initialized"
		case health.Sealed:
			problem = "sealed"
		default:
			return nil
		}
		if attempt >= s.cfg.MaxRetries {
			return &source.Error{Message: fmt.Sprintf("Vault %s is %s", s.cfg.Addr, problem)}
		}
		s.log.Warn(fmt.Sprintf("Vault %s is %s, retry %d/%d", s.cfg.Addr, problem, attempt+1, s.cfg.MaxRetries))
		select {
		case <-ctx.Done():
			return &source.Error{Message: "interrupted while waiting for Vault"}
		case <-time.After(s.cfg.RetryWait):
		}
	}
}

func readTrimmed(path string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator's configuration
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func (s *Source) login(ctx context.Context, client *vaultapi.Client) error {
	cfg := s.cfg
	switch s.authMethod {
	case "approle":
		secretID := cfg.AppRoleSecretID
		if cfg.AppRoleSecretPath != "" {
			value, err := readTrimmed(cfg.AppRoleSecretPath)
			if err != nil {
				return err
			}
			secretID = value
		}
		if secretID == "" {
			// roles with bind_secret_id=false log in with the role id alone;
			// the helper below insists on a secret id
			return writeLogin(ctx, client, "auth/"+cfg.AppRoleMount+"/login", map[string]any{"role_id": cfg.AppRoleRoleID})
		}
		auth, err := approle.NewAppRoleAuth(cfg.AppRoleRoleID, &approle.SecretID{FromString: secretID}, approle.WithMountPath(cfg.AppRoleMount))
		if err != nil {
			return err
		}
		return loginWith(ctx, client, auth)
	case "kubernetes":
		// read on every login: projected service account tokens rotate
		jwt, err := readTrimmed(cfg.KubernetesJWT)
		if err != nil {
			return err
		}
		auth, err := kubernetes.NewKubernetesAuth(cfg.KubernetesRole, kubernetes.WithServiceAccountToken(jwt), kubernetes.WithMountPath(cfg.KubernetesMount))
		if err != nil {
			return err
		}
		return loginWith(ctx, client, auth)
	case "ldap":
		auth, err := ldap.NewLDAPAuth(cfg.LDAPUsername, &ldap.Password{FromString: cfg.LDAPPassword}, ldap.WithMountPath(cfg.LDAPMount))
		if err != nil {
			return err
		}
		return loginWith(ctx, client, auth)
	case "cert":
		if !cfg.CertCA.Enabled {
			return errors.New("cert auth requires TLS verification (VAULT_CERT_CA)")
		}
		return writeLogin(ctx, client, "auth/"+cfg.CertMount+"/login", map[string]any{"name": cfg.CertRole})
	case "token":
		if cfg.Token == "" {
			return errors.New("VAULT_TOKEN is not set")
		}
		client.SetToken(cfg.Token)
	}
	return nil
}

// writeLogin logs in through a plain write to an auth endpoint.
func writeLogin(ctx context.Context, client *vaultapi.Client, path string, data map[string]any) error {
	secret, err := client.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		return err
	}
	if secret == nil || secret.Auth == nil {
		return errors.New("no token in the login response")
	}
	client.SetToken(secret.Auth.ClientToken)
	return nil
}

func loginWith(ctx context.Context, client *vaultapi.Client, auth vaultapi.AuthMethod) error {
	secret, err := client.Auth().Login(ctx, auth)
	if err != nil {
		return err
	}
	if secret == nil || secret.Auth == nil {
		return errors.New("no token in the login response")
	}
	return nil
}

// Connect implements source.Source.
func (s *Source) Connect(ctx context.Context) error {
	client, err := s.newClient()
	if err != nil {
		return err
	}
	if err := s.waitReady(ctx, client); err != nil {
		return err
	}
	if err := s.login(ctx, client); err != nil {
		return source.Errorf(err, s.authMethod+" login to Vault failed")
	}
	if _, err := client.Auth().Token().LookupSelfWithContext(ctx); err != nil {
		return source.Errorf(err, s.authMethod+" login to Vault was not accepted")
	}
	if old := s.client; old != nil && loginMethods[s.authMethod] {
		// a token replaced by a new login is not needed any more
		if err := old.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
			s.log.Debug(fmt.Sprintf("Could not revoke the previous Vault token: %v", err))
		}
	}
	s.client = client
	s.log.Info(fmt.Sprintf("Authenticated to Vault %s via %s", s.cfg.Addr, s.authMethod))
	return nil
}

func isPermissionError(err error) bool {
	var re *vaultapi.ResponseError
	return errors.As(err, &re) && (re.StatusCode == http.StatusForbidden || re.StatusCode == http.StatusUnauthorized)
}

// EnsureSession implements source.Source: it renews the token, or logs in
// again, when it would expire within minTTL.
func (s *Source) EnsureSession(ctx context.Context, minTTL time.Duration) error {
	if s.client == nil {
		return s.Connect(ctx)
	}
	token, err := s.client.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		if isPermissionError(err) {
			if !loginMethods[s.authMethod] {
				return &source.Error{Message: "Vault token is no longer valid"}
			}
			s.log.Info("Vault token expired, logging in again")
			return s.Connect(ctx)
		}
		return source.Errorf(err, "Vault token lookup failed")
	}
	ttl, _ := token.TokenTTL()
	if ttl == 0 || ttl > minTTL {
		// a zero TTL means the token never expires
		return nil
	}
	if renewable, _ := token.TokenIsRenewable(); renewable {
		_, err := s.client.Auth().Token().RenewSelfWithContext(ctx, 0)
		if err == nil {
			s.log.Debug("Vault token renewed")
			return nil
		}
		s.log.Warn(fmt.Sprintf("Vault token renewal failed: %v", err))
	}
	if loginMethods[s.authMethod] {
		s.log.Info("Vault token is about to expire, logging in again")
		return s.Connect(ctx)
	}
	s.log.Warn(fmt.Sprintf("Vault token expires in %s and cannot be renewed", ttl))
	return nil
}

func (s *Source) list(ctx context.Context) ([]string, error) {
	listPath := s.cfg.MountPoint + "/" + s.path()
	if s.cfg.Engine == "v2" {
		listPath = s.cfg.MountPoint + "/metadata/" + s.path()
	}
	secret, err := s.client.Logical().ListWithContext(ctx, listPath)
	if err != nil {
		var re *vaultapi.ResponseError
		if errors.As(err, &re) && re.StatusCode == http.StatusForbidden {
			hint := ""
			if s.cfg.Engine == "v2" {
				hint = ", KV v2 needs 'list' on the metadata/ path"
			}
			return nil, source.Errorf(err, fmt.Sprintf("Permission denied listing '%s'%s", s.path(), hint))
		}
		return nil, source.Errorf(err, fmt.Sprintf("Failed to list '%s'", s.path()))
	}
	if secret == nil || secret.Data == nil {
		// nothing stored under the path yet
		return []string{}, nil
	}
	raw, _ := secret.Data["keys"].([]any)
	keys := make([]string, 0, len(raw))
	for _, k := range raw {
		if key, ok := k.(string); ok {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func (s *Source) read(ctx context.Context, key string) (map[string]any, error) {
	readPath := s.cfg.MountPoint + "/" + s.path() + "/" + key
	if s.cfg.Engine == "v2" {
		readPath = s.cfg.MountPoint + "/data/" + s.path() + "/" + key
	}
	secret, err := s.client.Logical().ReadWithContext(ctx, readPath)
	if err != nil {
		return nil, err
	}
	if secret == nil || secret.Data == nil {
		// removed between list and read
		return nil, nil
	}
	if s.cfg.Engine == "v1" {
		return secret.Data, nil
	}
	// KV v2: data is null when the latest version is deleted
	data, _ := secret.Data["data"].(map[string]any)
	return data, nil
}

// ReadSecrets implements source.Source.
func (s *Source) ReadSecrets(ctx context.Context) ([]source.Entry, error) {
	if s.client == nil {
		return nil, &source.Error{Message: "not connected to Vault"}
	}
	keys, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]source.Entry, 0, len(keys))
	for _, key := range keys {
		if strings.HasSuffix(key, "/") {
			s.log.Debug(fmt.Sprintf("Skipping sub-path '%s/%s'", s.path(), key))
			continue
		}
		data, err := s.read(ctx, key)
		if err != nil {
			entries = append(entries, source.Entry{Key: key, Err: err.Error()})
			continue
		}
		entries = append(entries, source.Entry{Key: key, Data: normalizeNumbers(data)})
	}
	return entries, nil
}

// normalizeNumbers turns json.Number values from the Vault client into
// float64, as a plain JSON decode would.
func normalizeNumbers(data map[string]any) map[string]any {
	if data == nil {
		return nil
	}
	for k, v := range data {
		if n, ok := v.(json.Number); ok {
			if f, err := n.Float64(); err == nil {
				data[k] = f
			}
		}
	}
	return data
}

// Close implements source.Source: tokens this process obtained by logging in
// are revoked, so they do not outlive it.
func (s *Source) Close(ctx context.Context) {
	if s.client != nil && loginMethods[s.authMethod] {
		if err := s.client.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
			s.log.Debug(fmt.Sprintf("Could not revoke Vault token: %v", err))
		} else {
			s.log.Debug("Vault token revoked")
		}
	}
	s.client = nil
}
