//go:build parity

package parity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	dexapi "github.com/dexidp/dex/api/v2"
	vaultapi "github.com/hashicorp/vault/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// Only the local stack from deploy/local: the harness deletes every Dex
// client and writes to Vault and SSM.
var (
	pyImage     = env("PARITY_PY_IMAGE", "dexus-vault:parity")
	goImage     = env("PARITY_GO_IMAGE", "dex-idp-manager:parity")
	dexURL      = env("PARITY_DEX_GRPC_URL", "127.0.0.1:5557")
	vaultAddr   = env("PARITY_VAULT_ADDR", "http://127.0.0.1:8200")
	vaultToken  = env("PARITY_VAULT_TOKEN", "root")
	ssmEndpoint = env("PARITY_SSM_ENDPOINT", "http://127.0.0.1:5050")
)

const (
	vaultMount = "secret" // KV v2 mount of the Vault dev server
	pathRoot   = "parity"
	region     = "eu-west-1"
)

// --- implementations

type impl struct{ name, image string }

func impls() []impl {
	return []impl{{"dexus-vault", pyImage}, {"dex-idp-manager", goImage}}
}

type runResult struct {
	code   int
	output string
}

func dockerArgs(image string, environment map[string]string, extra ...string) []string {
	keys := make([]string, 0, len(environment))
	for k := range environment {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	args := []string{"run", "--rm", "--network", "host"}
	for _, k := range keys {
		args = append(args, "-e", k+"="+environment[k])
	}
	return append(args, extra...)
}

var runs int

// run starts the image once and waits for it to exit.
func run(t *testing.T, image string, environment map[string]string, args ...string) runResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	runs++
	name := fmt.Sprintf("parity-run-%d-%d", os.Getpid(), runs)
	cmd := exec.CommandContext(ctx, "docker", dockerArgs(image, environment, append([]string{"--name", name, image}, args...)...)...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		// killing the docker client leaves the container running against Dex
		_ = exec.Command("docker", "rm", "-f", name).Run()
		t.Fatalf("docker run %s timed out:\n%s", image, out)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("docker run %s: %v", image, err)
	}
	code := cmd.ProcessState.ExitCode()
	if code >= 125 { // docker itself failed, not the program
		t.Fatalf("docker run %s exited %d:\n%s", image, code, out)
	}
	return runResult{code: code, output: string(out)}
}

// --- Dex

type dexClient struct {
	t    *testing.T
	conn *grpc.ClientConn
	api  dexapi.DexClient
}

// requireLocal stops the harness before it deletes anything outside the
// local stack: every endpoint must be a loopback address.
func requireLocal(t *testing.T) {
	t.Helper()
	for name, endpoint := range map[string]string{"PARITY_DEX_GRPC_URL": dexURL, "PARITY_VAULT_ADDR": vaultAddr, "PARITY_SSM_ENDPOINT": ssmEndpoint} {
		hostport := endpoint
		if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
			hostport = u.Host
		}
		host, _, err := net.SplitHostPort(hostport)
		if err != nil {
			host = hostport
		}
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			t.Fatalf("%s=%s is not a loopback address; the harness deletes every Dex client and only runs against deploy/local", name, endpoint)
		}
	}
}

func newDex(t *testing.T) *dexClient {
	t.Helper()
	requireLocal(t)
	conn, err := grpc.NewClient(dexURL, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	d := &dexClient{t: t, conn: conn, api: dexapi.NewDexClient(conn)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		v, err := d.api.GetVersion(ctx, &dexapi.VersionReq{})
		if err == nil {
			if v.Api < 4 {
				t.Fatalf("Dex API %d, the harness needs Dex v2.46+ (API 4)", v.Api)
			}
			return d
		}
		if ctx.Err() != nil {
			t.Fatalf("Dex at %s not reachable: %v", dexURL, err)
		}
		time.Sleep(time.Second)
	}
}

func (d *dexClient) ids() []string {
	d.t.Helper()
	resp, err := d.api.ListClients(context.Background(), &dexapi.ListClientReq{})
	if err != nil {
		d.t.Fatal(err)
	}
	ids := make([]string, 0, len(resp.Clients))
	for _, c := range resp.Clients {
		ids = append(ids, c.Id)
	}
	sort.Strings(ids)
	return ids
}

// reset deletes every client and creates the given ones.
func (d *dexClient) reset(clients []*dexapi.Client) {
	d.t.Helper()
	ctx := context.Background()
	for _, id := range d.ids() {
		if _, err := d.api.DeleteClient(ctx, &dexapi.DeleteClientReq{Id: id}); err != nil {
			d.t.Fatalf("delete %s: %v", id, err)
		}
	}
	for _, c := range clients {
		resp, err := d.api.CreateClient(ctx, &dexapi.CreateClientReq{Client: c})
		if err != nil || resp.AlreadyExists {
			d.t.Fatalf("create %s: %v", c.Id, err)
		}
	}
}

// snapshot is the complete client state, as Dex returns it. Secrets are
// replaced by a label: known secrets by a short hash, others (generated by
// Dex for public clients) by "dex-generated".
func (d *dexClient) snapshot(known map[string]bool) map[string]map[string]any {
	d.t.Helper()
	state := map[string]map[string]any{}
	for _, id := range d.ids() {
		resp, err := d.api.GetClient(context.Background(), &dexapi.GetClientReq{Id: id})
		if err != nil {
			d.t.Fatalf("get %s: %v", id, err)
		}
		raw, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(resp.Client)
		if err != nil {
			d.t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			d.t.Fatal(err)
		}
		secret, _ := fields["secret"].(string)
		switch {
		case secret == "":
			fields["secret"] = ""
		case known[secret]:
			sum := sha256.Sum256([]byte(secret))
			fields["secret"] = "sha256:" + hex.EncodeToString(sum[:4])
		default:
			fields["secret"] = "dex-generated"
		}
		state[id] = fields
	}
	return state
}

// --- sources

// entry is one secret (Vault) or parameter (SSM). raw is written to SSM as
// is and has no Vault equivalent: Vault secrets are always JSON objects.
type entry struct {
	key  string
	data map[string]any
	raw  string
}

type source interface {
	seed(path string, entries []entry)
	env(path string) map[string]string
	name() string
}

type vaultSource struct {
	t      *testing.T
	client *vaultapi.Client
}

func newVault(t *testing.T) *vaultSource {
	t.Helper()
	client, err := vaultapi.NewClient(&vaultapi.Config{Address: vaultAddr})
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken(vaultToken)
	return &vaultSource{t: t, client: client}
}

func (v *vaultSource) name() string { return "vault" }

func (v *vaultSource) seed(path string, entries []entry) {
	v.t.Helper()
	full := pathRoot + "/" + path
	if list, err := v.client.Logical().List(vaultMount + "/metadata/" + full); err != nil {
		v.t.Fatal(err)
	} else if list != nil {
		for _, key := range list.Data["keys"].([]any) {
			if _, err := v.client.Logical().Delete(vaultMount + "/metadata/" + full + "/" + key.(string)); err != nil {
				v.t.Fatal(err)
			}
		}
	}
	for _, e := range entries {
		if e.data == nil {
			continue
		}
		if _, err := v.client.Logical().Write(vaultMount+"/data/"+full+"/"+e.key, map[string]any{"data": e.data}); err != nil {
			v.t.Fatalf("vault put %s: %v", e.key, err)
		}
	}
}

func (v *vaultSource) env(path string) map[string]string {
	return map[string]string{
		"VAULT_ADDR":         vaultAddr,
		"VAULT_TOKEN":        vaultToken,
		"VAULT_MOUNT_POINT":  vaultMount,
		"VAULT_CLIENTS_PATH": pathRoot + "/" + path,
		"VAULT_MAX_RETRIES":  "2",
		"VAULT_RETRY_WAIT":   "1",
	}
}

type ssmSource struct {
	t      *testing.T
	client *awsssm.Client
}

func newSSM(t *testing.T) *ssmSource {
	t.Helper()
	client := awsssm.New(awsssm.Options{
		Region:       region,
		BaseEndpoint: aws.String(ssmEndpoint),
		Credentials:  credentials.NewStaticCredentialsProvider("testing", "testing", ""),
	})
	return &ssmSource{t: t, client: client}
}

func (s *ssmSource) name() string { return "ssm" }

func (s *ssmSource) seed(path string, entries []entry) {
	s.t.Helper()
	ctx := context.Background()
	full := "/" + pathRoot + "/" + path
	pages := awsssm.NewGetParametersByPathPaginator(s.client, &awsssm.GetParametersByPathInput{Path: aws.String(full), Recursive: aws.Bool(true)})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			s.t.Fatal(err)
		}
		for _, p := range page.Parameters {
			if _, err := s.client.DeleteParameter(ctx, &awsssm.DeleteParameterInput{Name: p.Name}); err != nil {
				s.t.Fatal(err)
			}
		}
	}
	for _, e := range entries {
		value := e.raw
		if e.data != nil {
			b, err := json.Marshal(e.data)
			if err != nil {
				s.t.Fatal(err)
			}
			value = string(b)
		}
		if _, err := s.client.PutParameter(ctx, &awsssm.PutParameterInput{
			Name: aws.String(full + "/" + e.key), Value: aws.String(value),
			Type: types.ParameterTypeSecureString, Overwrite: aws.Bool(true),
		}); err != nil {
			s.t.Fatalf("ssm put %s: %v", e.key, err)
		}
	}
}

func (s *ssmSource) env(path string) map[string]string {
	return map[string]string{
		"SECRETS_BACKEND":       "aws-ssm",
		"SSM_PATH":              "/" + pathRoot + "/" + path,
		"SSM_ENDPOINT_URL":      ssmEndpoint,
		"AWS_REGION":            region,
		"AWS_ACCESS_KEY_ID":     "testing",
		"AWS_SECRET_ACCESS_KEY": "testing",
	}
}

// --- metrics

// daemon runs the image without --once until its first sync is visible on
// /metrics, and returns the parsed series.
func daemon(t *testing.T, im impl, environment map[string]string, port int) map[string]float64 {
	t.Helper()
	name := fmt.Sprintf("parity-%s-%d", im.name, port)
	if out, err := exec.Command("docker", dockerArgs(im.image, environment, "-d", "--name", name, im.image)...).CombinedOutput(); err != nil {
		t.Fatalf("docker run -d %s: %v\n%s", im.image, err, out)
	}
	defer func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("%s logs:\n%s", im.name, logs)
		}
		_ = exec.Command("docker", "rm", "-f", name).Run()
	}()
	return series(scrape(t, port))
}

// scrape fetches /metrics until a sync has been recorded.
func scrape(t *testing.T, port int) string {
	t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d/metrics", port)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url) // #nosec G107 -- local test endpoint
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if bytes.Contains(body, []byte("syncs_total{")) {
				return string(body)
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("no sync recorded on %s", url)
	return ""
}

// series parses the Prometheus text format into name{labels} -> value,
// with the dexus_vault_ prefix renamed and label values normalized
// (le="1.0" and le="1" are the same bucket).
func series(text string) map[string]float64 {
	out := map[string]float64{}
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cut := strings.LastIndexByte(line, ' ')
		key, raw := line[:cut], line[cut+1:]
		var value float64
		fmt.Sscan(raw, &value)
		name, labels, _ := strings.Cut(key, "{")
		name = strings.Replace(name, "dexus_vault_", "dex_idp_manager_", 1)
		labels = strings.TrimSuffix(labels, "}")
		var parts []string
		for _, pair := range splitLabels(labels) {
			k, v, _ := strings.Cut(pair, "=")
			v = strings.Trim(v, `"`)
			if k == "le" && v != "+Inf" {
				var f float64
				fmt.Sscan(v, &f)
				v = fmt.Sprint(f)
			}
			if k == "version" {
				v = "*"
			}
			parts = append(parts, k+"="+v)
		}
		sort.Strings(parts)
		out[name+"{"+strings.Join(parts, ",")+"}"] = value
	}
	return out
}

func splitLabels(labels string) []string {
	if labels == "" {
		return nil
	}
	var parts []string
	var cur strings.Builder
	quoted := false
	for _, r := range labels {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	return append(parts, cur.String())
}
