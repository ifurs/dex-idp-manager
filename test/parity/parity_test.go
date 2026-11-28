//go:build parity

// Package parity runs the same scenarios through dexus-vault (the Python
// original) and dex-idp-manager and compares the outcome: the client state
// left in Dex, the exit code, configuration error messages and metrics.
// See README.md; run it with test/parity/run.sh.
package parity

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	dexapi "github.com/dexidp/dex/api/v2"
)

// intended lists the differences that are by design, keyed by
// "<scenario>/<backend>/<aspect>"; the value says why. Everything else that
// differs fails the test.
var intended = map[string]string{}

// intendedProblems are configuration error differences that are by design,
// keyed by "<scenario>/<backend>". The dex-idp-manager lines are pinned: any
// other difference, or a change to these lines, fails.
var intendedProblems = map[string]struct {
	why  string
	want []string
}{
	"config-ssm-relative/ssm": {
		why:  "wording only: pydantic prefixes messages of custom validators with \"Value error, \"",
		want: []string{"SSM_PATH: must start with '/', e.g. /dex/clients"},
	},
	"config-bad-values/vault": {
		why:  "dexus-vault validates its settings groups one after another and stops at the first group with errors, so it never reports DEX_TIMEOUT or METRICS_PORT here; dex-idp-manager reports every invalid setting at once. The SYNC_PRUNE message drops pydantic's \", unable to interpret input\"",
		want: badValuesProblems,
	},
	"config-bad-values/ssm": {why: "as config-bad-values/vault", want: badValuesProblems},
	"config-bad-vault/vault": {
		why: "wording only: the VAULT_PROXIES message shows the expected JSON object",
		want: []string{
			"VAULT_AUTH_METHOD: Input should be 'auto', 'approle', 'kubernetes', 'ldap', 'cert' or 'token'",
			"VAULT_ENGINE: Input should be 'v1' or 'v2'",
			`VAULT_PROXIES: Input should be a JSON object, e.g. {"https": "http://proxy:3128"}`,
			"VAULT_REQUEST_TIMEOUT: Input should be greater than 0",
		},
	},
}

var badValuesProblems = []string{
	"DEX_TIMEOUT: Input should be a valid number",
	"LOG_FORMAT: Input should be 'text' or 'json'",
	"LOG_LEVEL: Input should be 'DEBUG', 'INFO', 'WARNING', 'ERROR' or 'CRITICAL'",
	"METRICS_PORT: Input should be a valid integer",
	"SYNC_INTERVAL: Input should be greater than or equal to 1",
	"SYNC_PRUNE: Input should be a valid boolean",
}

type scenario struct {
	name    string
	only    string // "vault" or "ssm"; empty for both backends
	dex     []*dexapi.Client
	entries []entry
	env     map[string]string
	unset   []string // source variables removed from the environment
	args    []string
	want    *expect // dexus-vault's outcome on both backends, checked first
}

var fullClient = map[string]any{
	"id":                        "parity-full",
	"secret":                    "s-full",
	"name":                      "Full",
	"logo_url":                  "https://example.com/logo.png",
	"redirect_uris":             []any{"https://a.example.com/cb", "https://b.example.com/cb"},
	"trusted_peers":             []any{"parity-min"},
	"allowed_connectors":        []any{"mock"},
	"sso_shared_with":           []any{"parity-min"},
	"backchannel_logout_uri":    "https://a.example.com/bc",
	"post_logout_redirect_uris": []any{"https://a.example.com/"},
	"refresh_token_lifetime":    "session",
}

var scenarios = []scenario{
	{
		name: "create",
		want: want(0, "parity-full", "parity-min", "parity-pub"),
		entries: []entry{
			{key: "full", data: fullClient},
			{key: "parity-min", data: map[string]any{"secret": "s-min"}},
			{key: "pub", data: map[string]any{"id": "parity-pub", "public": true, "redirect_uris": []any{"http://localhost/cb"}}},
		},
	},
	{
		name: "formats",
		// rejected: a numeric secret (parity-num) and null values (parity-nulls);
		// client_id is not an alias, so that client is named after its secret
		want: want(0, "clientid", "parity-camel", "parity-csv", "parity-emptyid", "parity-jsonstr", "parity-pubcaps", "parity-pubstr", "parity-pubyes", "parity-spaces", "parity-typo"),
		entries: []entry{
			{key: "csv", data: map[string]any{"id": "parity-csv", "secret": "s-csv", "redirect_uris": "https://a/cb, https://b/cb", "trusted_peers": "x,y"}},
			{key: "jsonstr", data: map[string]any{"id": "parity-jsonstr", "secret": "s-js", "redirect_uris": `["https://a/cb"]`, "allowed_connectors": `["mock"]`}},
			{key: "camel", data: map[string]any{"id": "parity-camel", "secret": "s-camel", "redirectUris": []any{"https://c/cb"}, "logoUrl": "https://c/l.png", "trustedPeers": []any{"parity-csv"}, "refreshTokenLifetime": "session"}},
			{key: "pubstr", data: map[string]any{"id": "parity-pubstr", "public": "true"}},
			{key: "pubyes", data: map[string]any{"id": "parity-pubyes", "public": "yes"}},
			{key: "pubcaps", data: map[string]any{"id": "parity-pubcaps", "public": "True", "secret": "s-pubcaps"}},
			{key: "numsecret", data: map[string]any{"id": "parity-num", "secret": 12345}},
			{key: "parity-emptyid", data: map[string]any{"id": "", "secret": "s-emptyid"}},
			{key: "clientid", data: map[string]any{"client_id": "parity-clientid", "secret": "s-cid"}},
			{key: "typo", data: map[string]any{"id": "parity-typo", "secret": "s-typo", "redirect_uri": "https://t/cb"}},
			{key: "spaces", data: map[string]any{"id": "parity-spaces", "secret": "s-sp", "name": "  padded  ", "redirect_uris": []any{" https://s/cb "}}},
			{key: "nulls", data: map[string]any{"id": "parity-nulls", "secret": "s-nulls", "name": nil, "redirect_uris": nil}},
		},
	},
	{
		name: "update",
		want: want(0, "parity-clear", "parity-ext", "parity-order", "parity-pubflip", "parity-rotate", "parity-same", "parity-up"),
		dex: []*dexapi.Client{
			{Id: "parity-up", Secret: "s-up", Name: "Old", RedirectUris: []string{"https://a/cb"}},
			{Id: "parity-rotate", Secret: "s-old", Name: "Rotate"},
			{Id: "parity-clear", Secret: "s-clear", Name: "Clear", RedirectUris: []string{"https://a/cb", "https://b/cb"}},
			{Id: "parity-same", Secret: "s-same", Name: "Same", RedirectUris: []string{"https://a/cb"}},
			{Id: "parity-ext", Secret: "s-ext", BackchannelLogoutUri: "https://a/bc", RefreshTokenLifetime: "session"},
			{Id: "parity-pubflip", Secret: "s-flip"},
			{Id: "parity-order", Secret: "s-order", RedirectUris: []string{"https://a/cb", "https://b/cb"}},
		},
		entries: []entry{
			{key: "up", data: map[string]any{"id": "parity-up", "secret": "s-up", "name": "New", "redirect_uris": []any{"https://a/cb", "https://b/cb"}}},
			{key: "rotate", data: map[string]any{"id": "parity-rotate", "secret": "s-new", "name": "Rotate"}},
			{key: "clear", data: map[string]any{"id": "parity-clear", "secret": "s-clear"}},
			{key: "same", data: map[string]any{"id": "parity-same", "secret": "s-same", "name": "Same", "redirect_uris": []any{"https://a/cb"}}},
			{key: "ext", data: map[string]any{"id": "parity-ext", "secret": "s-ext", "refresh_token_lifetime": "standalone"}},
			{key: "pubflip", data: map[string]any{"id": "parity-pubflip", "public": true}},
			{key: "order", data: map[string]any{"id": "parity-order", "secret": "s-order", "redirect_uris": []any{"https://b/cb", "https://a/cb"}}},
		},
	},
	{
		name: "prune-prefix",
		want: want(0, "other-app", "parity-excl", "parity-keep"),
		dex: []*dexapi.Client{
			{Id: "parity-keep", Secret: "s-keep"},
			{Id: "parity-old", Secret: "s-old"},
			{Id: "parity-excl", Secret: "s-excl"},
			{Id: "other-app", Secret: "s-other"},
		},
		entries: []entry{{key: "keep", data: map[string]any{"id": "parity-keep", "secret": "s-keep"}}},
		env:     map[string]string{"SYNC_PRUNE": "true", "SYNC_PRUNE_PREFIX": "parity-", "SYNC_PRUNE_EXCLUDE": "parity-excl, unrelated"},
	},
	{
		name:    "prune-all",
		want:    want(0, "parity-keep"),
		dex:     []*dexapi.Client{{Id: "parity-keep", Secret: "s-keep"}, {Id: "a-other", Secret: "s-a"}, {Id: "b-other", Secret: "s-b", Public: true}},
		entries: []entry{{key: "keep", data: map[string]any{"id": "parity-keep", "secret": "s-keep"}}},
		args:    []string{"--prune"},
	},
	{
		name: "prune-guards",
		want: want(0, "parity-bad", "parity-dup", "parity-keep"),
		dex: []*dexapi.Client{
			{Id: "parity-bad", Secret: "s-bad"},
			{Id: "parity-dup", Secret: "s-dup"},
			{Id: "parity-gone", Secret: "s-gone"},
			{Id: "parity-keep", Secret: "s-keep"},
		},
		entries: []entry{
			{key: "bad", data: map[string]any{"id": "parity-bad", "name": "no secret"}},
			{key: "dup1", data: map[string]any{"id": "parity-dup", "secret": "s-dup1"}},
			{key: "dup2", data: map[string]any{"id": "parity-dup", "secret": "s-dup2"}},
			{key: "keep", data: map[string]any{"id": "parity-keep", "secret": "s-keep"}},
		},
		env: map[string]string{"SYNC_PRUNE": "true"},
	},
	{
		name: "prune-empty-source",
		want: want(0, "parity-a"),
		dex:  []*dexapi.Client{{Id: "parity-a", Secret: "s-a"}},
		env:  map[string]string{"SYNC_PRUNE": "true"},
	},
	{
		name: "prune-only-invalid",
		want: want(0), // shared behavior worth a decision, see README
		dex:  []*dexapi.Client{{Id: "parity-a", Secret: "s-a"}},
		entries: []entry{
			{key: "bad", data: map[string]any{"id": "parity-bad"}},
		},
		env: map[string]string{"SYNC_PRUNE": "true"},
	},
	{
		name: "duplicates",
		want: want(0, "parity-dup", "parity-fine"),
		dex:  []*dexapi.Client{{Id: "parity-dup", Secret: "s-old", Name: "Old"}},
		entries: []entry{
			{key: "parity-dup", data: map[string]any{"secret": "s-a", "name": "A"}},
			{key: "other", data: map[string]any{"id": "parity-dup", "secret": "s-b", "name": "B"}},
			{key: "dupnew1", data: map[string]any{"id": "parity-dupnew", "secret": "s-c"}},
			{key: "dupnew2", data: map[string]any{"id": "parity-dupnew", "secret": "s-c"}},
			{key: "fine", data: map[string]any{"id": "parity-fine", "secret": "s-fine"}},
		},
	},
	{
		name: "invalid",
		want: want(0, "parity-fine", "parity-nosecret"),
		dex:  []*dexapi.Client{{Id: "parity-nosecret", Secret: "s-keep", Name: "Keep"}},
		entries: []entry{
			{key: "nosecret", data: map[string]any{"id": "parity-nosecret", "name": "changed"}},
			{key: "lifetime", data: map[string]any{"id": "parity-lifetime", "secret": "s-l", "refresh_token_lifetime": "forever"}},
			{key: "public", data: map[string]any{"id": "parity-public", "secret": "s-p", "public": "maybe"}},
			{key: "uris", data: map[string]any{"id": "parity-uris", "secret": "s-u", "redirect_uris": 42}},
			{key: "name", data: map[string]any{"id": "parity-name", "secret": "s-n", "name": []any{"list"}}},
			{key: "nestedid", data: map[string]any{"id": map[string]any{"x": 1}, "secret": "s-x"}},
			{key: "empty", data: map[string]any{}},
			{key: "fine", data: map[string]any{"id": "parity-fine", "secret": "s-fine"}},
		},
	},
	{
		name: "invalid-raw",
		want: want(0, "parity-fine"),
		only: "ssm",
		entries: []entry{
			{key: "notjson", raw: "not json"},
			{key: "list", raw: `["a", "b"]`},
			{key: "string", raw: `"text"`},
			{key: "fine", data: map[string]any{"id": "parity-fine", "secret": "s-fine"}},
		},
	},
	{
		name: "dry-run",
		want: want(0, "parity-gone", "parity-rotate", "parity-up"),
		dex:  []*dexapi.Client{{Id: "parity-up", Secret: "s-up", Name: "Old"}, {Id: "parity-gone", Secret: "s-gone"}, {Id: "parity-rotate", Secret: "s-old"}},
		entries: []entry{
			{key: "new", data: map[string]any{"id": "parity-new", "secret": "s-new"}},
			{key: "up", data: map[string]any{"id": "parity-up", "secret": "s-up", "name": "New"}},
			{key: "rotate", data: map[string]any{"id": "parity-rotate", "secret": "s-rot"}},
		},
		args: []string{"--dry-run", "--prune"},
	},
	{
		name:    "dry-run-env",
		want:    want(0, "parity-gone"),
		dex:     []*dexapi.Client{{Id: "parity-gone", Secret: "s-gone"}},
		entries: []entry{{key: "new", data: map[string]any{"id": "parity-new", "secret": "s-new"}}},
		env:     map[string]string{"SYNC_DRY_RUN": "yes", "SYNC_PRUNE": "on"},
	},
	{
		name:    "no-prune-flag",
		want:    want(0, "parity-gone", "parity-new"),
		dex:     []*dexapi.Client{{Id: "parity-gone", Secret: "s-gone"}},
		entries: []entry{{key: "new", data: map[string]any{"id": "parity-new", "secret": "s-new"}}},
		env:     map[string]string{"SYNC_PRUNE": "true"},
		args:    []string{"--no-prune"},
	},
	{
		name:  "config-missing",
		want:  want(2),
		only:  "vault",
		unset: []string{"VAULT_MOUNT_POINT", "VAULT_CLIENTS_PATH"},
	},
	{
		name:  "config-ssm-missing",
		want:  want(2),
		only:  "ssm",
		unset: []string{"SSM_PATH"},
	},
	{
		name: "config-ssm-relative",
		want: want(2),
		only: "ssm",
		env:  map[string]string{"SSM_PATH": "dex/clients"},
	},
	{
		name: "config-bad-values",
		want: want(2),
		env: map[string]string{
			"SYNC_INTERVAL": "0", "LOG_LEVEL": "LOUD", "LOG_FORMAT": "xml", "DEX_TIMEOUT": "abc",
			"SYNC_PRUNE": "maybe", "METRICS_PORT": "http",
		},
	},
	{
		name: "config-bad-vault",
		want: want(2),
		only: "vault",
		env:  map[string]string{"VAULT_ENGINE": "v3", "VAULT_AUTH_METHOD": "magic", "VAULT_PROXIES": "nope", "VAULT_REQUEST_TIMEOUT": "0"},
	},
	{
		name: "config-bad-backend",
		want: want(2),
		env:  map[string]string{"SECRETS_BACKEND": "consul"},
	},
	{
		name: "config-lowercase-names",
		want: want(0, "other", "parity-fine"),
		only: "vault",
		env:  map[string]string{"log_level": "debug", "sync_prune": "true", "sync_prune_prefix": "parity-"},
		dex:  []*dexapi.Client{{Id: "parity-gone", Secret: "s-gone"}, {Id: "other", Secret: "s-o"}},
		entries: []entry{
			{key: "fine", data: map[string]any{"id": "parity-fine", "secret": "s-fine"}},
		},
	},
	{
		name: "dex-unreachable",
		want: want(1),
		env:  map[string]string{"DEX_GRPC_URL": "127.0.0.1:1", "DEX_MAX_RETRIES": "0"},
	},
	{
		name: "vault-unreachable",
		want: want(1),
		only: "vault",
		env:  map[string]string{"VAULT_ADDR": "http://127.0.0.1:1", "VAULT_MAX_RETRIES": "0"},
	},
	{
		name:    "vault-bad-token",
		want:    want(1),
		only:    "vault",
		env:     map[string]string{"VAULT_TOKEN": "not-a-token"},
		entries: []entry{{key: "fine", data: map[string]any{"id": "parity-fine", "secret": "s-fine"}}},
	},
	{
		name:    "vault-kv-v1-on-v2",
		want:    want(0), // a v1 path on a v2 mount lists nothing: an empty source
		only:    "vault",
		env:     map[string]string{"VAULT_ENGINE": "v1"},
		entries: []entry{{key: "fine", data: map[string]any{"id": "parity-fine", "secret": "s-fine"}}},
	},
}

// expect is a scenario's reference outcome: the exit code and the client
// ids left in Dex.
type expect struct {
	code int
	ids  []string
}

func want(code int, ids ...string) *expect {
	if ids == nil {
		ids = []string{}
	}
	return &expect{code: code, ids: ids}
}

func sortedIDs(state map[string]map[string]any) []string {
	ids := make([]string, 0, len(state))
	for id := range state {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func baseEnv() map[string]string {
	return map[string]string{
		"DEX_GRPC_URL":    dexURL,
		"DEX_MAX_RETRIES": "5",
		"DEX_RETRY_WAIT":  "1",
		"LOG_LEVEL":       "DEBUG",
	}
}

// knownSecrets are the secrets the scenario defines; any other secret in Dex
// was generated by Dex.
func knownSecrets(s scenario) map[string]bool {
	known := map[string]bool{}
	for _, c := range s.dex {
		known[c.Secret] = true
	}
	for _, e := range s.entries {
		if v, ok := e.data["secret"]; ok {
			known[fmt.Sprint(v)] = true
		}
	}
	return known
}

var problemLine = regexp.MustCompile(`(?m)^  ([A-Za-z_]+): (.*)$`)

// configProblems are the "  NAME: message" lines of "Invalid configuration".
func configProblems(output string) []string {
	_, after, found := strings.Cut(output, "Invalid configuration:")
	if !found {
		return nil
	}
	var out []string
	for _, m := range problemLine.FindAllStringSubmatch(after, -1) {
		out = append(out, strings.ToUpper(m[1])+": "+m[2])
	}
	sort.Strings(out)
	return out
}

type outcome struct {
	code     int
	state    map[string]map[string]any
	problems []string
	output   string
}

func TestParity(t *testing.T) {
	dex := newDex(t)
	sources := []source{newVault(t), newSSM(t)}
	var report []string
	failed := 0

	for _, s := range scenarios {
		for _, src := range sources {
			if s.only != "" && s.only != src.name() {
				continue
			}
			label := s.name + "/" + src.name()
			t.Run(label, func(t *testing.T) {
				path := s.name
				src.seed(path, s.entries)
				environment := baseEnv()
				maps.Copy(environment, src.env(path))
				for _, name := range s.unset {
					delete(environment, name)
				}
				maps.Copy(environment, s.env)
				args := append([]string{"--once"}, s.args...)

				outcomes := map[string]outcome{}
				for _, im := range impls() {
					dex.reset(s.dex)
					r := run(t, im.image, environment, args...)
					outcomes[im.name] = outcome{
						code:     r.code,
						state:    dex.snapshot(knownSecrets(s)),
						problems: configProblems(r.output),
						output:   r.output,
					}
				}
				py, gov := outcomes["dexus-vault"], outcomes["dex-idp-manager"]
				line := fmt.Sprintf("%-26s %-6s exit %d/%d  clients %d/%d", s.name, src.name(), py.code, gov.code, len(py.state), len(gov.state))
				var diffs []string
				if py.code != gov.code {
					diffs = append(diffs, check(t, label+"/exit", fmt.Sprintf("exit code: dexus-vault %d, dex-idp-manager %d", py.code, gov.code)))
				}
				if d := diffState(py.state, gov.state); d != "" {
					diffs = append(diffs, check(t, label+"/state", "Dex state differs:\n"+d))
				}
				if !reflect.DeepEqual(py.problems, gov.problems) {
					message := fmt.Sprintf("config errors differ:\n    dexus-vault:     %q\n    dex-idp-manager: %q", py.problems, gov.problems)
					if ip, ok := intendedProblems[label]; ok && reflect.DeepEqual(gov.problems, ip.want) {
						diffs = append(diffs, "intended "+message+"\n      why: "+ip.why)
					} else {
						diffs = append(diffs, check(t, label+"/config-errors", message))
					}
				}
				// the reference outcome: agreeing on a broken run is not parity
				if s.want == nil {
					t.Errorf("%s: no expected outcome; dexus-vault gave exit %d, clients %q", label, py.code, sortedIDs(py.state))
				} else if py.code != s.want.code || !reflect.DeepEqual(sortedIDs(py.state), s.want.ids) {
					t.Errorf("%s: dexus-vault gave exit %d, clients %q; expected exit %d, clients %q (environment problem, or a fixture changed)", label, py.code, sortedIDs(py.state), s.want.code, s.want.ids)
				}
				status := "same"
				for _, d := range diffs {
					if strings.HasPrefix(d, "FAIL") {
						status = "DIFFERENT"
					} else if status == "same" {
						status = "intended"
					}
				}
				report = append(report, line+"  "+status)
				for _, d := range diffs {
					report = append(report, "    "+d)
				}
				if status == "DIFFERENT" {
					failed++
					t.Logf("dexus-vault output:\n%s\ndex-idp-manager output:\n%s", py.output, gov.output)
				}
			})
		}
	}
	t.Logf("\nscenario                   source  exit py/go  clients py/go  result\n%s\n%d scenario runs differ unexpectedly", strings.Join(report, "\n"), failed)
}

// check marks a difference as failed unless it is listed in intended.
func check(t *testing.T, key, message string) string {
	t.Helper()
	if reason, ok := intended[key]; ok {
		return "intended " + message + "\n      why: " + reason
	}
	t.Errorf("%s: %s", key, message)
	return "FAIL " + message
}

func diffState(a, b map[string]map[string]any) string {
	ids := map[string]bool{}
	for id := range a {
		ids[id] = true
	}
	for id := range b {
		ids[id] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	var out []string
	for _, id := range sorted {
		ca, okA := a[id]
		cb, okB := b[id]
		switch {
		case !okA:
			out = append(out, fmt.Sprintf("      %s: only after dex-idp-manager", id))
		case !okB:
			out = append(out, fmt.Sprintf("      %s: only after dexus-vault", id))
		default:
			fields := map[string]bool{}
			for k := range ca {
				fields[k] = true
			}
			for k := range cb {
				fields[k] = true
			}
			names := make([]string, 0, len(fields))
			for k := range fields {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				if !reflect.DeepEqual(ca[k], cb[k]) {
					ja, _ := json.Marshal(ca[k])
					jb, _ := json.Marshal(cb[k])
					out = append(out, fmt.Sprintf("      %s.%s: dexus-vault %s, dex-idp-manager %s", id, k, ja, jb))
				}
			}
		}
	}
	return strings.Join(out, "\n")
}

// TestMetricsParity runs both implementations as a daemon for one sync and
// compares the exported series after the prefix swap. Values are compared
// for the deterministic series only.
func TestMetricsParity(t *testing.T) {
	dex := newDex(t)
	deterministic := regexp.MustCompile(`^dex_idp_manager_(client_operations_total|syncs_total|clients|invalid_secrets|build_info|sync_duration_seconds_count)\{`)
	for _, src := range []source{newVault(t), newSSM(t)} {
		t.Run(src.name(), func(t *testing.T) {
			path := "metrics"
			src.seed(path, []entry{
				{key: "a", data: map[string]any{"id": "parity-a", "secret": "s-a"}},
				{key: "b", data: map[string]any{"id": "parity-b", "secret": "s-b"}},
				{key: "bad", data: map[string]any{"id": "parity-bad"}},
			})
			environment := baseEnv()
			maps.Copy(environment, src.env(path))
			environment["SYNC_INTERVAL"] = "3600"
			environment["SYNC_PRUNE"] = "true"
			environment["METRICS_ADDR"] = "127.0.0.1"
			results := map[string]map[string]float64{}
			for _, im := range impls() {
				dex.reset([]*dexapi.Client{{Id: "parity-b", Secret: "s-old"}, {Id: "parity-gone", Secret: "s-gone"}})
				port := freePort(t)
				environment["METRICS_PORT"] = fmt.Sprint(port)
				results[im.name] = daemon(t, im, environment, port)
			}
			py, gov := results["dexus-vault"], results["dex-idp-manager"]
			checkShim(t, py)
			keys := map[string]bool{}
			for k := range py {
				keys[k] = true
			}
			for k := range gov {
				keys[k] = true
			}
			sorted := make([]string, 0, len(keys))
			for k := range keys {
				sorted = append(sorted, k)
			}
			sort.Strings(sorted)
			var lines []string
			for _, k := range sorted {
				vp, okP := py[k]
				vg, okG := gov[k]
				switch {
				case !okP || !okG:
					lines = append(lines, check(t, "metrics/"+src.name()+"/"+k, fmt.Sprintf("%s only in %s", k, map[bool]string{true: "dexus-vault", false: "dex-idp-manager"}[okP])))
				case deterministic.MatchString(k) && vp != vg:
					lines = append(lines, check(t, "metrics/"+src.name()+"/"+k, fmt.Sprintf("%s: dexus-vault %v, dex-idp-manager %v", k, vp, vg)))
				}
			}
			t.Logf("%d series compared (%d with values), %d differences\n    %s", len(sorted), countMatching(sorted, deterministic), len(lines), strings.Join(lines, "\n    "))
		})
	}
}

// checkShim fails when deploy/prometheus/rename-shim.yaml has no recording
// rule for a series dexus-vault exports.
func checkShim(t *testing.T, py map[string]float64) {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/prometheus/rename-shim.yaml")
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*- record: (\S+)$`).FindAllStringSubmatch(string(raw), -1) {
		records[m[1]] = true
	}
	for key := range py {
		name, _, _ := strings.Cut(key, "{")
		if !records[name] {
			t.Errorf("rename-shim.yaml has no rule for %s (dexus-vault exports %s)", name, strings.Replace(name, "dex_idp_manager_", "dexus_vault_", 1))
			records[name] = true
		}
	}
}

func countMatching(keys []string, re *regexp.Regexp) int {
	n := 0
	for _, k := range keys {
		if re.MatchString(k) {
			n++
		}
	}
	return n
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestHandover is the switch-over: one implementation syncs, then the other
// runs on the state it left. The second must find nothing to change, in both
// directions, for every scenario that ends with clients in Dex.
func TestHandover(t *testing.T) {
	dex := newDex(t)
	var entries []entry
	for _, s := range scenarios {
		if s.name == "create" || s.name == "formats" || s.name == "update" {
			entries = append(entries, s.entries...)
		}
	}
	for _, src := range []source{newVault(t), newSSM(t)} {
		for _, order := range [][2]impl{{impls()[0], impls()[1]}, {impls()[1], impls()[0]}} {
			first, second := order[0], order[1]
			t.Run(src.name()+"/"+first.name+"-then-"+second.name, func(t *testing.T) {
				path := "handover"
				src.seed(path, entries)
				environment := baseEnv()
				maps.Copy(environment, src.env(path))
				environment["SYNC_PRUNE"] = "true"
				dex.reset(nil)
				known := map[string]bool{}
				for _, e := range entries {
					if v, ok := e.data["secret"]; ok {
						known[fmt.Sprint(v)] = true
					}
				}
				if r := run(t, first.image, environment, "--once"); r.code != 0 {
					t.Fatalf("%s exited %d:\n%s", first.name, r.code, r.output)
				}
				before := dex.snapshot(known)
				r := run(t, second.image, environment, "--once")
				after := dex.snapshot(known)
				if r.code != 0 {
					t.Errorf("%s exited %d", second.name, r.code)
				}
				if d := diffState(before, after); d != "" {
					t.Errorf("%s changed what %s synced:\n%s", second.name, first.name, d)
				}
				if strings.Contains(r.output, "Done: ") {
					t.Errorf("%s applied changes after %s:\n%s", second.name, first.name, r.output)
				}
				t.Logf("%d clients synced by %s, unchanged by %s", len(before), first.name, second.name)
			})
		}
	}
}
