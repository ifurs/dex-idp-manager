package ssm

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"

	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/source"
)

// fakeSSM serves pages of parameters and records the requests.
type fakeSSM struct {
	pages    [][]types.Parameter
	err      error
	requests []*ssm.GetParametersByPathInput
}

func (f *fakeSSM) GetParametersByPath(_ context.Context, in *ssm.GetParametersByPathInput, _ ...func(*ssm.Options)) (*ssm.GetParametersByPathOutput, error) {
	f.requests = append(f.requests, in)
	if f.err != nil {
		return nil, f.err
	}
	page := 0
	if in.NextToken != nil {
		page = int((*in.NextToken)[0] - '0')
	}
	out := &ssm.GetParametersByPathOutput{Parameters: f.pages[page]}
	if page+1 < len(f.pages) {
		out.NextToken = aws.String(string(rune('0' + page + 1)))
	}
	return out, nil
}

func param(name, value string) types.Parameter {
	return types.Parameter{Name: aws.String(name), Value: aws.String(value), Type: types.ParameterTypeSecureString}
}

func newSource(t *testing.T, path string, fake *fakeSSM) *Source {
	t.Helper()
	s := New(&config.SSM{Path: path}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	s.newClient = func(context.Context) (API, string, error) { return fake, "eu-west-1", nil }
	if err := s.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReadsAndDecodesParametersAcrossPages(t *testing.T) {
	fake := &fakeSSM{pages: [][]types.Parameter{
		{param("/dex/clients/b", `{"secret": "s"}`)},
		{param("/dex/clients/a", `{"id": "x", "public": true}`)},
	}}
	entries, err := newSource(t, "/dex/clients", fake).ReadSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []source.Entry{
		{Key: "a", Data: map[string]any{"id": "x", "public": true}},
		{Key: "b", Data: map[string]any{"secret": "s"}},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %#v", entries)
	}
	req := fake.requests[0]
	if aws.ToString(req.Path) != "/dex/clients" || aws.ToBool(req.Recursive) || !aws.ToBool(req.WithDecryption) {
		t.Fatalf("request %+v", req)
	}
	if len(fake.requests) != 2 {
		t.Fatalf("pages requested: %d", len(fake.requests))
	}
}

func TestInvalidValuesAreReportedWithoutTheValue(t *testing.T) {
	fake := &fakeSSM{pages: [][]types.Parameter{{
		param("/dex/clients/broken", `{"secret": "hunter2",`),
		param("/dex/clients/list", "a,b"),
		param("/dex/clients/array", `["hunter2"]`),
	}}}
	entries, _ := newSource(t, "/dex/clients", fake).ReadSecrets(context.Background())
	if len(entries) != 3 {
		t.Fatalf("got %#v", entries)
	}
	for _, e := range entries {
		if e.Data != nil || !strings.Contains(e.Err, "not a JSON object") || strings.Contains(e.Err, "hunter2") {
			t.Errorf("entry %#v", e)
		}
	}
}

func TestAccessDeniedFailsWithHint(t *testing.T) {
	fake := &fakeSSM{err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized"}}
	_, err := newSource(t, "/dex/clients", fake).ReadSecrets(context.Background())
	var serr *source.Error
	if !errors.As(err, &serr) || !strings.Contains(err.Error(), "ssm:GetParametersByPath") {
		t.Fatalf("got %v", err)
	}
}

func TestEmptyPathReturnsNoEntries(t *testing.T) {
	entries, err := newSource(t, "/dex/clients", &fakeSSM{pages: [][]types.Parameter{{}}}).ReadSecrets(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("got %#v %v", entries, err)
	}
}

func TestRootPathKeys(t *testing.T) {
	fake := &fakeSSM{pages: [][]types.Parameter{{param("/app", `{"secret": "s"}`)}}}
	entries, _ := newSource(t, "/", fake).ReadSecrets(context.Background())
	if len(entries) != 1 || entries[0].Key != "app" {
		t.Fatalf("got %#v", entries)
	}
}

func TestReadBeforeConnectFails(t *testing.T) {
	s := New(&config.SSM{Path: "/dex"}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if _, err := s.ReadSecrets(context.Background()); err == nil || !strings.Contains(err.Error(), "not connected") {
		t.Fatalf("got %v", err)
	}
}

func TestMissingRegionFailsAtConnect(t *testing.T) {
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	s := New(&config.SSM{Path: "/dex", MaxRetries: 1}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err := s.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "region") {
		t.Fatalf("got %v", err)
	}
}

func TestStaticCredentialsAreUsed(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	s := New(&config.SSM{Path: "/dex", Region: "eu-west-1", AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret-example", MaxRetries: 1}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	client, region, err := s.awsClient(context.Background())
	if err != nil || region != "eu-west-1" {
		t.Fatalf("got %v %s", err, region)
	}
	creds, err := client.(*ssm.Client).Options().Credentials.Retrieve(context.Background())
	if err != nil || creds.AccessKeyID != "AKIDEXAMPLE" {
		t.Fatalf("got %+v %v", creds, err)
	}
}

func TestWarnsAboutPlainHTTPEndpoint(t *testing.T) {
	logs := &bytes.Buffer{}
	New(&config.SSM{Path: "/dex", EndpointURL: "http://ssm.internal:5000"}, slog.New(slog.NewTextHandler(logs, nil)))
	if !strings.Contains(logs.String(), "plain http") {
		t.Fatalf("logs: %s", logs)
	}
}
