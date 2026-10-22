package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ifurs/dex-idp-manager/internal/version"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	code := run(append([]string{"--env-file", filepath.Join(t.TempDir(), "none")}, args...), stdout, stderr)
	return code, stdout.String(), stderr.String()
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, pair := range os.Environ() {
		name, _, _ := strings.Cut(pair, "=")
		if strings.HasPrefix(name, "VAULT_") || strings.HasPrefix(name, "SYNC_") || strings.HasPrefix(name, "DEX_") || name == "SECRETS_BACKEND" {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := runCLI(t, "--version")
	if code != 0 || strings.TrimSpace(stdout) != version.Version {
		t.Fatalf("exit %d, output %q", code, stdout)
	}
}

func TestHelpExitsZero(t *testing.T) {
	if code, _, stderr := runCLI(t, "-h"); code != 0 || !strings.Contains(stderr, "Usage") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestPositionalArgumentsAreRejected(t *testing.T) {
	// flag parsing stops at the first argument: "foo --once" would silently drop --once
	if code, _, stderr := runCLI(t, "foo", "--once"); code != 2 || !strings.Contains(stderr, "unexpected argument") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestUnknownFlagIsAConfigError(t *testing.T) {
	if code, _, _ := runCLI(t, "--nope"); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestConfigErrorsExitTwoWithoutValues(t *testing.T) {
	clearEnv(t)
	t.Setenv("VAULT_TOKEN", "s.supersecret")
	code, _, stderr := runCLI(t, "--once")
	if code != 2 || !strings.Contains(stderr, "VAULT_MOUNT_POINT: Field required") || strings.Contains(stderr, "supersecret") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestInvalidBackendFlag(t *testing.T) {
	clearEnv(t)
	code, _, stderr := runCLI(t, "--backend", "consul")
	if code != 2 || !strings.Contains(stderr, "SECRETS_BACKEND") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestNoPruneOverridesEnvironment(t *testing.T) {
	clearEnv(t)
	t.Setenv("VAULT_TOKEN", "t")
	t.Setenv("VAULT_MOUNT_POINT", "kv")
	t.Setenv("VAULT_CLIENTS_PATH", "dex")
	t.Setenv("SYNC_PRUNE", "true")
	t.Setenv("DEX_GRPC_URL", "127.0.0.1:1")
	t.Setenv("DEX_MAX_RETRIES", "0")
	t.Setenv("METRICS_ENABLE", "false")
	_, stdout, _ := runCLI(t, "--once", "--no-prune")
	if strings.Contains(stdout, "Pruning enabled") {
		t.Fatalf("--no-prune ignored: %s", stdout)
	}
	_, stdout, _ = runCLI(t, "--once")
	if !strings.Contains(stdout, "Pruning enabled") {
		t.Fatalf("SYNC_PRUNE ignored: %s", stdout)
	}
}
