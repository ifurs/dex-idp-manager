// Package config reads the runtime configuration from environment variables
// and an optional .env file. Variable names are those of dexus-vault, so an
// existing configuration works unchanged. Real environment variables win over
// the .env file, names are case-insensitive.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

// General holds logging and sync loop settings.
type General struct {
	SecretsBackend   string
	LogLevel         string
	LogFormat        string
	SyncInterval     time.Duration
	SyncOnce         bool
	SyncDryRun       bool
	SyncPrune        bool
	SyncPrunePrefix  string
	SyncPruneExclude []string
}

// Metrics holds the HTTP server settings for /metrics, /healthz and /readyz.
type Metrics struct {
	Enable   bool
	Addr     string
	Port     int
	Internal bool
}

// Dex holds the Dex gRPC connection settings.
type Dex struct {
	GRPCURL    string
	ClientCrt  string
	ClientKey  string
	CACrt      string
	Timeout    time.Duration
	MaxRetries int
	RetryWait  time.Duration
}

// TLSVerify is VAULT_CERT_CA: verification on or off, or a CA bundle path.
type TLSVerify struct {
	Enabled bool
	CAPath  string
}

// Vault holds the Vault KV source settings.
type Vault struct {
	Addr              string
	MountPoint        string
	ClientsPath       string
	Engine            string
	Namespace         string
	CertCA            TLSVerify
	RequestTimeout    time.Duration
	AllowRedirect     bool
	Proxies           map[string]string
	MaxRetries        int
	RetryWait         time.Duration
	AuthMethod        string
	Token             string
	AppRoleRoleID     string
	AppRoleSecretID   string
	AppRoleSecretPath string
	AppRoleMount      string
	KubernetesRole    string
	KubernetesJWT     string
	KubernetesMount   string
	LDAPUsername      string
	LDAPPassword      string
	LDAPMount         string
	Cert              string
	CertKey           string
	CertRole          string
	CertMount         string
}

// SSM holds the AWS Systems Manager Parameter Store source settings.
type SSM struct {
	Path            string
	Region          string
	Profile         string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	EndpointURL     string
	Timeout         time.Duration
	MaxRetries      int
}

// Config is the complete configuration. Only the selected source is loaded.
type Config struct {
	General General
	Metrics Metrics
	Dex     Dex
	Vault   *Vault
	SSM     *SSM
}

// Overrides are command line values that win over the environment.
type Overrides struct {
	Once      *bool
	DryRun    *bool
	Prune     *bool
	Interval  *int
	LogLevel  *string
	LogFormat *string
	Backend   *string
}

// Error lists every invalid setting, by variable name, without values.
type Error struct {
	Problems []string
}

func (e *Error) Error() string {
	return "Invalid configuration:\n  " + strings.Join(e.Problems, "\n  ")
}

// Load reads the configuration. envFile may be empty or missing.
func Load(envFile string, overrides Overrides) (*Config, error) {
	env := environment(envFile)
	r := &reader{env: env}
	cfg := &Config{}

	g := &cfg.General
	g.SecretsBackend = r.choice("SECRETS_BACKEND", "vault", overrideString(overrides.Backend), "vault", "aws-ssm")
	backendValid := len(r.problems) == 0
	g.LogLevel = strings.ToUpper(r.choice("LOG_LEVEL", "INFO", overrideString(overrides.LogLevel), "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"))
	g.LogFormat = r.choice("LOG_FORMAT", "text", overrideString(overrides.LogFormat), "text", "json")
	interval := r.integer("SYNC_INTERVAL", 60, 1, overrides.Interval)
	g.SyncInterval = time.Duration(interval) * time.Second
	g.SyncOnce = r.boolean("SYNC_ONCE", false, overrides.Once)
	g.SyncDryRun = r.boolean("SYNC_DRY_RUN", false, overrides.DryRun)
	g.SyncPrune = r.boolean("SYNC_PRUNE", false, overrides.Prune)
	g.SyncPrunePrefix = r.str("SYNC_PRUNE_PREFIX", "")
	g.SyncPruneExclude = splitCSV(r.str("SYNC_PRUNE_EXCLUDE", ""))

	m := &cfg.Metrics
	m.Enable = r.boolean("METRICS_ENABLE", true, nil)
	m.Addr = r.str("METRICS_ADDR", "0.0.0.0")
	m.Port = r.integer("METRICS_PORT", 8000, 0, nil)
	m.Internal = r.boolean("INTERNAL_METRICS", false, nil)

	d := &cfg.Dex
	d.GRPCURL = r.str("DEX_GRPC_URL", "127.0.0.1:5557")
	d.ClientCrt = r.str("DEX_CLIENT_CRT", "", "CLIENT_CRT")
	d.ClientKey = r.str("DEX_CLIENT_KEY", "", "CLIENT_KEY")
	d.CACrt = r.str("DEX_CA_CRT", "", "CA_CRT")
	d.Timeout = r.seconds("DEX_TIMEOUT", 10, true)
	d.MaxRetries = r.integer("DEX_MAX_RETRIES", 20, 0, nil)
	d.RetryWait = r.seconds("DEX_RETRY_WAIT", 3, false)

	switch {
	case !backendValid:
		// which source settings apply is unknown; reporting the missing
		// Vault settings would only mislead
	case g.SecretsBackend == "aws-ssm":
		cfg.SSM = loadSSM(r)
	default:
		cfg.Vault = loadVault(r)
	}

	if len(r.problems) > 0 {
		return nil, &Error{Problems: r.problems}
	}
	return cfg, nil
}

func loadVault(r *reader) *Vault {
	v := &Vault{}
	v.Addr = r.str("VAULT_ADDR", "http://127.0.0.1:8200")
	v.MountPoint = r.required("VAULT_MOUNT_POINT")
	v.ClientsPath = r.required("VAULT_CLIENTS_PATH")
	v.Engine = r.choice("VAULT_ENGINE", "v2", "", "v1", "v2")
	v.Namespace = r.str("VAULT_NAMESPACE", "")
	v.CertCA = r.tlsVerify("VAULT_CERT_CA")
	v.RequestTimeout = r.seconds("VAULT_REQUEST_TIMEOUT", 10, true)
	v.AllowRedirect = r.boolean("VAULT_ALLOW_REDIRECT", false, nil)
	v.Proxies = r.proxies("VAULT_PROXIES")
	v.MaxRetries = r.integer("VAULT_MAX_RETRIES", 20, 0, nil)
	v.RetryWait = r.seconds("VAULT_RETRY_WAIT", 3, false)
	v.AuthMethod = r.choice("VAULT_AUTH_METHOD", "auto", "", "auto", "approle", "kubernetes", "ldap", "cert", "token")
	v.Token = r.str("VAULT_TOKEN", "")
	v.AppRoleRoleID = r.str("VAULT_APPROLE_ROLE_ID", "")
	v.AppRoleSecretID = r.str("VAULT_APPROLE_SECRET_ID", "")
	v.AppRoleSecretPath = r.str("VAULT_APPROLE_SECRET_PATH", "")
	v.AppRoleMount = r.str("VAULT_APPROLE_MOUNT_POINT", "approle")
	v.KubernetesRole = r.str("VAULT_KUBERNETES_ROLE", "")
	v.KubernetesJWT = r.str("VAULT_KUBERNETES_JWT_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token")
	v.KubernetesMount = r.str("VAULT_KUBERNETES_MOUNT_POINT", "kubernetes")
	v.LDAPUsername = r.str("VAULT_LDAP_USERNAME", "")
	v.LDAPPassword = r.str("VAULT_LDAP_PASSWORD", "")
	v.LDAPMount = r.str("VAULT_LDAP_MOUNT_POINT", "ldap")
	v.Cert = r.str("VAULT_CERT", "")
	v.CertKey = r.str("VAULT_CERT_KEY", "")
	v.CertRole = r.str("VAULT_CERT_ROLE", "")
	v.CertMount = r.str("VAULT_CERT_MOUNT_POINT", "cert")
	return v
}

func loadSSM(r *reader) *SSM {
	s := &SSM{}
	path, present := r.lookup("SSM_PATH")
	s.Path = path
	if !present {
		r.problems = append(r.problems, "SSM_PATH: Field required")
	} else {
		if !strings.HasPrefix(s.Path, "/") {
			r.problems = append(r.problems, "SSM_PATH: must start with '/', e.g. /dex/clients")
		}
		if trimmed := strings.TrimRight(s.Path, "/"); trimmed != "" {
			s.Path = trimmed
		} else {
			s.Path = "/"
		}
	}
	s.Region = r.str("AWS_REGION", "")
	s.Profile = r.str("AWS_PROFILE", "")
	s.AccessKeyID = r.str("AWS_ACCESS_KEY_ID", "")
	s.SecretAccessKey = r.str("AWS_SECRET_ACCESS_KEY", "")
	s.SessionToken = r.str("AWS_SESSION_TOKEN", "")
	s.EndpointURL = r.str("SSM_ENDPOINT_URL", "")
	s.Timeout = r.seconds("SSM_TIMEOUT", 10, true)
	s.MaxRetries = r.integer("SSM_MAX_RETRIES", 5, 1, nil)
	return s
}

// environment merges the .env file under the real environment, keyed by
// upper-case name.
func environment(envFile string) map[string]string {
	env := map[string]string{}
	if envFile != "" {
		for k, v := range readDotenv(envFile) {
			env[strings.ToUpper(k)] = v
		}
	}
	for _, pair := range os.Environ() {
		if k, v, ok := strings.Cut(pair, "="); ok {
			env[strings.ToUpper(k)] = v
		}
	}
	return env
}

type reader struct {
	env      map[string]string
	problems []string
}

func (r *reader) lookup(names ...string) (string, bool) {
	for _, name := range names {
		if v, ok := r.env[name]; ok {
			return v, true
		}
	}
	return "", false
}

func (r *reader) str(name, fallback string, aliases ...string) string {
	if v, ok := r.lookup(append([]string{name}, aliases...)...); ok {
		return v
	}
	return fallback
}

func (r *reader) required(name string) string {
	v, ok := r.lookup(name)
	if !ok {
		r.problems = append(r.problems, name+": Field required")
	}
	return v
}

func (r *reader) choice(name, fallback, override string, allowed ...string) string {
	value := r.str(name, fallback)
	if override != "" {
		value = override
	}
	for _, a := range allowed {
		if strings.EqualFold(value, a) {
			return a
		}
	}
	r.problems = append(r.problems, fmt.Sprintf("%s: Input should be %s", name, quoteList(allowed)))
	return fallback
}

func (r *reader) integer(name string, fallback, minimum int, override *int) int {
	if override != nil {
		if *override < minimum {
			r.problems = append(r.problems, fmt.Sprintf("%s: Input should be greater than or equal to %d", name, minimum))
		}
		return *override
	}
	raw, ok := r.lookup(name)
	if !ok {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		r.problems = append(r.problems, name+": Input should be a valid integer")
		return fallback
	}
	if n < minimum {
		r.problems = append(r.problems, fmt.Sprintf("%s: Input should be greater than or equal to %d", name, minimum))
	}
	return n
}

// seconds parses a number of seconds, possibly fractional.
func (r *reader) seconds(name string, fallback float64, positive bool) time.Duration {
	value := fallback
	if raw, ok := r.lookup(name); ok {
		f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			r.problems = append(r.problems, name+": Input should be a valid number")
		} else {
			value = f
		}
	}
	if positive && value <= 0 {
		r.problems = append(r.problems, name+": Input should be greater than 0")
	} else if value < 0 {
		r.problems = append(r.problems, name+": Input should be greater than or equal to 0")
	}
	return time.Duration(value * float64(time.Second))
}

func (r *reader) boolean(name string, fallback bool, override *bool) bool {
	if override != nil {
		return *override
	}
	raw, ok := r.lookup(name)
	if !ok {
		return fallback
	}
	b, valid := parseBool(raw)
	if !valid {
		r.problems = append(r.problems, name+": Input should be a valid boolean")
		return fallback
	}
	return b
}

func (r *reader) tlsVerify(name string) TLSVerify {
	raw, ok := r.lookup(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return TLSVerify{Enabled: true}
	}
	if b, valid := parseBool(raw); valid {
		return TLSVerify{Enabled: b}
	}
	return TLSVerify{Enabled: true, CAPath: raw}
}

func (r *reader) proxies(name string) map[string]string {
	raw, ok := r.lookup(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	var proxies map[string]string
	if err := json.Unmarshal([]byte(raw), &proxies); err != nil {
		r.problems = append(r.problems, name+`: Input should be a JSON object, e.g. {"https": "http://proxy:3128"}`)
		return nil
	}
	return proxies
}

func parseBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on", "t", "y":
		return true, true
	case "0", "false", "no", "off", "f", "n":
		return false, true
	}
	return false, false
}

func splitCSV(raw string) []string {
	items := []string{}
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = "'" + v + "'"
	}
	if len(quoted) == 1 {
		return quoted[0]
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " or " + quoted[len(quoted)-1]
}

func overrideString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// IsConfigError reports whether err is a configuration error (exit code 2).
func IsConfigError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}
