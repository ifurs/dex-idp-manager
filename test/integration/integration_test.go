//go:build integration

// End-to-end tests against real Dex, Vault and the moto AWS emulator:
//
//	deploy/local/start.sh up
//	go test -tags integration ./test/integration/
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	vaultapi "github.com/hashicorp/vault/api"

	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/dex"
	"github.com/ifurs/dex-idp-manager/internal/source/ssm"
	"github.com/ifurs/dex-idp-manager/internal/source/vault"
	"github.com/ifurs/dex-idp-manager/internal/syncer"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

var (
	vaultAddr   = env("IT_VAULT_ADDR", "http://127.0.0.1:8200")
	vaultToken  = env("IT_VAULT_TOKEN", "root")
	dexURL      = env("IT_DEX_GRPC_URL", "127.0.0.1:5557")
	ssmEndpoint = env("IT_SSM_ENDPOINT", "http://127.0.0.1:5050")
	binary      string
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "dex-idp-manager-it")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "dex-idp-manager")
	build := exec.Command("go", "build", "-o", binary, "../../cmd/dex-idp-manager")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func prefix(t *testing.T) string {
	b := make([]byte, 4)
	rand.Read(b)
	return "it-" + hex.EncodeToString(b) + "-"
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)) }

func newDex(t *testing.T, p string) *dex.API {
	t.Helper()
	api, err := dex.New(&config.Dex{GRPCURL: dexURL, Timeout: 10 * time.Second, MaxRetries: 10, RetryWait: time.Second}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if err := api.WaitReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ids, _ := api.ListClientIDs(context.Background())
		for _, id := range ids {
			if strings.HasPrefix(id, p) {
				api.DeleteClient(context.Background(), id)
			}
		}
		api.Close()
	})
	return api
}

// --- Vault

type kv struct {
	t      *testing.T
	client *vaultapi.Client
	path   string
}

func newKV(t *testing.T, path string) *kv {
	t.Helper()
	client, err := vaultapi.NewClient(&vaultapi.Config{Address: vaultAddr})
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken(vaultToken)
	k := &kv{t: t, client: client, path: path}
	t.Cleanup(func() {
		list, _ := client.Logical().List("secret/metadata/" + path)
		if list != nil {
			for _, key := range list.Data["keys"].([]any) {
				client.Logical().Delete("secret/metadata/" + path + "/" + key.(string))
			}
		}
	})
	return k
}

func (k *kv) put(key string, data map[string]any) {
	if _, err := k.client.Logical().Write("secret/data/"+k.path+"/"+key, map[string]any{"data": data}); err != nil {
		k.t.Fatal(err)
	}
}

func (k *kv) delete(key string) {
	k.client.Logical().Delete("secret/metadata/" + k.path + "/" + key)
}

func vaultSyncer(t *testing.T, api *dex.API, path, p string) *syncer.Syncer {
	t.Helper()
	src, err := vault.New(&config.Vault{
		Addr: vaultAddr, Token: vaultToken, AuthMethod: "token", MountPoint: "secret", ClientsPath: path,
		Engine: "v2", CertCA: config.TLSVerify{Enabled: true}, RequestTimeout: 10 * time.Second,
	}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { src.Close(context.Background()) })
	return syncer.New(api, src, syncer.Options{Prune: true, PrunePrefix: p}, quiet())
}

func runOnce(t *testing.T, s *syncer.Syncer) *syncer.Report {
	t.Helper()
	report, err := s.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func ops(report *syncer.Report) map[string]int {
	out := map[string]int{}
	for k, v := range report.Operations {
		out[string(k.Operation)+"/"+k.Status] = v
	}
	return out
}

func TestVaultLifecycle(t *testing.T) {
	p := prefix(t)
	path := strings.TrimSuffix(p, "-")
	api := newDex(t, p)
	store := newKV(t, path)
	app, other := p+"app", p+"other"
	store.put("app", map[string]any{"id": app, "secret": "s1", "redirect_uris": "http://a/cb"})
	store.put("other", map[string]any{"id": other, "public": true, "allowed_connectors": []any{"mock"}})
	store.put("broken", map[string]any{"name": "no secret"})
	s := vaultSyncer(t, api, path, p)

	report := runOnce(t, s)
	if !report.OK() || report.Invalid != 1 || ops(report)["create/ok"] != 2 {
		t.Fatalf("first sync %+v %v", report, ops(report))
	}
	if c, _ := api.GetClient(context.Background(), other); c == nil || c.AllowedConnectors[0] != "mock" {
		t.Fatalf("other %+v", c)
	}

	if report = runOnce(t, s); report.Unchanged != 2 || len(report.Operations) != 0 {
		t.Fatalf("no-op sync %+v", report)
	}

	store.put("app", map[string]any{"id": app, "secret": "s1", "redirect_uris": []any{"http://a/cb", "http://b/cb"}})
	if got := ops(runOnce(t, s)); got["update/ok"] != 1 || len(got) != 1 {
		t.Fatalf("update %v", got)
	}

	store.put("app", map[string]any{"id": app, "secret": "s2", "redirect_uris": []any{"http://a/cb"}})
	if got := ops(runOnce(t, s)); got["recreate/ok"] != 1 || len(got) != 1 {
		t.Fatalf("recreate %v", got)
	}
	if c, _ := api.GetClient(context.Background(), app); c.Secret.Value() != "s2" {
		t.Fatal("secret not changed")
	}

	store.delete("other")
	if got := ops(runOnce(t, s)); got["delete/ok"] != 1 || len(got) != 1 {
		t.Fatalf("prune %v", got)
	}
	if c, _ := api.GetClient(context.Background(), other); c != nil {
		t.Fatal("other not pruned")
	}
	if c, _ := api.GetClient(context.Background(), app); c == nil {
		t.Fatal("app must stay")
	}
}

func cli(t *testing.T, environment map[string]string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(binary, append([]string{"--env-file", filepath.Join(t.TempDir(), "none")}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	for k, v := range environment {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(out)
}

func TestCLIOnceWithVault(t *testing.T) {
	p := prefix(t)
	path := strings.TrimSuffix(p, "-")
	api := newDex(t, p)
	newKV(t, path).put("cli", map[string]any{"id": p + "cli", "secret": "s"})
	code, out := cli(t, map[string]string{
		"VAULT_ADDR": vaultAddr, "VAULT_TOKEN": vaultToken, "VAULT_MOUNT_POINT": "secret",
		"VAULT_CLIENTS_PATH": path, "DEX_GRPC_URL": dexURL,
	}, "--once")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if c, _ := api.GetClient(context.Background(), p+"cli"); c == nil {
		t.Fatal("client not created")
	}
}

func TestCLIOnceFailsOnUnreachableDex(t *testing.T) {
	code, out := cli(t, map[string]string{
		"VAULT_ADDR": vaultAddr, "VAULT_TOKEN": vaultToken, "VAULT_MOUNT_POINT": "secret",
		"VAULT_CLIENTS_PATH": "x", "DEX_GRPC_URL": "127.0.0.1:1", "DEX_MAX_RETRIES": "0",
	}, "--once")
	if code != 1 || !strings.Contains(out, "Dex is unreachable") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

// --- AWS SSM (moto)

type params struct {
	t      *testing.T
	client *awsssm.Client
	path   string
	names  map[string]bool
}

func newParams(t *testing.T, path string) *params {
	t.Helper()
	client := awsssm.New(awsssm.Options{
		Region:       "eu-west-1",
		BaseEndpoint: aws.String(ssmEndpoint),
		Credentials:  credentials.NewStaticCredentialsProvider("testing", "testing", ""),
	})
	p := &params{t: t, client: client, path: path, names: map[string]bool{}}
	t.Cleanup(func() {
		for name := range p.names {
			client.DeleteParameter(context.Background(), &awsssm.DeleteParameterInput{Name: aws.String(name)})
		}
	})
	return p
}

func (p *params) put(key string, value any, kind types.ParameterType) {
	text, ok := value.(string)
	if !ok {
		data, _ := json.Marshal(value)
		text = string(data)
	}
	name := p.path + "/" + key
	_, err := p.client.PutParameter(context.Background(), &awsssm.PutParameterInput{Name: aws.String(name), Value: aws.String(text), Type: kind, Overwrite: aws.Bool(true)})
	if err != nil {
		p.t.Fatal(err)
	}
	p.names[name] = true
}

func (p *params) delete(key string) {
	name := p.path + "/" + key
	p.client.DeleteParameter(context.Background(), &awsssm.DeleteParameterInput{Name: aws.String(name)})
	delete(p.names, name)
}

func ssmEnv(path string) map[string]string {
	return map[string]string{
		"SECRETS_BACKEND": "aws-ssm", "SSM_PATH": path, "SSM_ENDPOINT_URL": ssmEndpoint,
		"AWS_REGION": "eu-west-1", "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
		"DEX_GRPC_URL": dexURL, "AWS_EC2_METADATA_DISABLED": "true",
	}
}

func TestSSMLifecycle(t *testing.T) {
	p := prefix(t)
	path := "/" + strings.TrimSuffix(p, "-") + "/clients"
	api := newDex(t, p)
	store := newParams(t, path)
	app, other := p+"app", p+"other"
	store.put("app", map[string]any{"id": app, "secret": "s1", "redirect_uris": []any{"http://a/cb"}}, types.ParameterTypeSecureString)
	store.put("other", map[string]any{"id": other, "public": true}, types.ParameterTypeString)
	store.put("broken", "not json", types.ParameterTypeSecureString)
	// nested parameters are not part of the path
	store.put("nested/deep", map[string]any{"id": p + "deep", "secret": "s"}, types.ParameterTypeSecureString)

	src := ssm.New(&config.SSM{Path: path, Region: "eu-west-1", EndpointURL: ssmEndpoint, AccessKeyID: "testing", SecretAccessKey: "testing", Timeout: 10 * time.Second, MaxRetries: 3}, quiet())
	if err := src.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := syncer.New(api, src, syncer.Options{Prune: true, PrunePrefix: p}, quiet())

	if got := ops(runOnce(t, s)); got["create/ok"] != 2 {
		t.Fatalf("first sync %v", got)
	}
	if c, _ := api.GetClient(context.Background(), p+"deep"); c != nil {
		t.Fatal("nested parameter was synced")
	}

	store.put("app", map[string]any{"id": app, "secret": "s2", "redirect_uris": []any{"http://a/cb"}}, types.ParameterTypeSecureString)
	store.delete("broken")
	if got := ops(runOnce(t, s)); got["recreate/ok"] != 1 || len(got) != 1 {
		t.Fatalf("recreate %v", got)
	}

	store.delete("other")
	if got := ops(runOnce(t, s)); got["delete/ok"] != 1 || len(got) != 1 {
		t.Fatalf("prune %v", got)
	}
}

func TestCLIOnceWithSSM(t *testing.T) {
	p := prefix(t)
	path := "/" + strings.TrimSuffix(p, "-") + "/clients"
	api := newDex(t, p)
	newParams(t, path).put("cli", map[string]any{"id": p + "cli", "secret": "s"}, types.ParameterTypeSecureString)
	if code, out := cli(t, ssmEnv(path), "--once"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if c, _ := api.GetClient(context.Background(), p+"cli"); c == nil {
		t.Fatal("client not created")
	}
}

func TestCLIRequiresSSMPath(t *testing.T) {
	environment := ssmEnv("/x")
	delete(environment, "SSM_PATH")
	code, out := cli(t, environment, "--once")
	if code != 2 || !strings.Contains(out, "SSM_PATH") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestCLIOnceWithIRSAWebIdentity(t *testing.T) {
	p := prefix(t)
	path := "/" + strings.TrimSuffix(p, "-") + "/clients"
	api := newDex(t, p)
	newParams(t, path).put("irsa", map[string]any{"id": p + "irsa", "secret": "s"}, types.ParameterTypeSecureString)
	token := filepath.Join(t.TempDir(), "token")
	os.WriteFile(token, []byte("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQifQ.c2ln"), 0o600)
	environment := ssmEnv(path)
	// what the EKS pod identity webhook injects for IRSA; moto serves STS
	delete(environment, "AWS_ACCESS_KEY_ID")
	delete(environment, "AWS_SECRET_ACCESS_KEY")
	environment["AWS_ROLE_ARN"] = "arn:aws:iam::123456789012:role/dex-idp-manager"
	environment["AWS_WEB_IDENTITY_TOKEN_FILE"] = token
	environment["AWS_ENDPOINT_URL_STS"] = ssmEndpoint
	if code, out := cli(t, environment, "--once"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if c, _ := api.GetClient(context.Background(), p+"irsa"); c == nil {
		t.Fatal("client not created with IRSA credentials")
	}
}
