// Package ssm reads Dex client definitions from AWS Systems Manager
// Parameter Store: every parameter directly under a path is one client, its
// value a JSON object. SecureString parameters are decrypted.
package ssm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"

	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/source"
)

// API is the part of the SSM client the source uses.
type API interface {
	GetParametersByPath(ctx context.Context, in *ssm.GetParametersByPathInput, opts ...func(*ssm.Options)) (*ssm.GetParametersByPathOutput, error)
}

// Source is the AWS SSM Parameter Store backend.
type Source struct {
	cfg    *config.SSM
	log    *slog.Logger
	client API
	region string
	// newClient is replaced in tests
	newClient func(ctx context.Context) (API, string, error)
}

// New returns an SSM source; credentials come from the standard AWS chain
// (environment, shared config and SSO profiles, web identity for EKS IRSA,
// EKS Pod Identity, ECS or EC2 roles), or from the static settings.
func New(cfg *config.SSM, log *slog.Logger) *Source {
	if source.IsPlaintextRemote(cfg.EndpointURL) {
		log.Warn(fmt.Sprintf("SSM_ENDPOINT_URL %s uses plain http, decrypted parameters travel unencrypted", cfg.EndpointURL))
	}
	s := &Source{cfg: cfg, log: log}
	s.newClient = s.awsClient
	return s
}

// Name implements source.Source.
func (s *Source) Name() string { return "aws-ssm" }

func (s *Source) awsClient(ctx context.Context) (API, string, error) {
	cfg := s.cfg
	options := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRetryMode(aws.RetryModeStandard),
		// SSM_MAX_RETRIES counts retries, like boto3; the SDK counts attempts
		awsconfig.WithRetryMaxAttempts(cfg.MaxRetries + 1),
		awsconfig.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(cfg.Timeout)),
	}
	if cfg.Region != "" {
		options = append(options, awsconfig.WithRegion(cfg.Region))
	}
	if cfg.Profile != "" {
		options = append(options, awsconfig.WithSharedConfigProfile(cfg.Profile))
	}
	if cfg.AccessKeyID != "" && cfg.SecretAccessKey != "" {
		// for a .env file; the default chain already reads the environment
		options = append(options, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken)))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return nil, "", err
	}
	if awsCfg.Region == "" {
		return nil, "", errors.New("no AWS region, set AWS_REGION")
	}
	client := ssm.NewFromConfig(awsCfg, func(o *ssm.Options) {
		if cfg.EndpointURL != "" {
			o.BaseEndpoint = aws.String(cfg.EndpointURL)
		}
	})
	return client, awsCfg.Region, nil
}

// Connect implements source.Source.
func (s *Source) Connect(ctx context.Context) error {
	client, region, err := s.newClient(ctx)
	if err != nil {
		return source.Errorf(err, "Cannot create AWS SSM client")
	}
	s.client, s.region = client, region
	s.log.Info(fmt.Sprintf("Reading clients from AWS SSM %s in %s", s.cfg.Path, region))
	return nil
}

// EnsureSession implements source.Source; the AWS SDK refreshes temporary
// credentials (including a rotated IRSA token) on its own.
func (s *Source) EnsureSession(ctx context.Context, _ time.Duration) error {
	if s.client == nil {
		return s.Connect(ctx)
	}
	return nil
}

func (s *Source) prefix() string { return strings.TrimRight(s.cfg.Path, "/") + "/" }

func (s *Source) fetch(ctx context.Context) ([]struct{ name, value string }, error) {
	paginator := ssm.NewGetParametersByPathPaginator(s.client, &ssm.GetParametersByPathInput{
		Path:           aws.String(s.cfg.Path),
		Recursive:      aws.Bool(false),
		WithDecryption: aws.Bool(true),
	})
	var parameters []struct{ name, value string }
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			hint := ""
			var apiErr smithy.APIError
			if errors.As(err, &apiErr) && apiErr.ErrorCode() == "AccessDeniedException" {
				hint = ", needs ssm:GetParametersByPath on the path (and kms:Decrypt for a customer managed key)"
			}
			return nil, source.Errorf(err, fmt.Sprintf("Failed to read parameters under '%s'%s", s.cfg.Path, hint))
		}
		for _, p := range page.Parameters {
			parameters = append(parameters, struct{ name, value string }{aws.ToString(p.Name), aws.ToString(p.Value)})
		}
	}
	return parameters, nil
}

// ReadSecrets implements source.Source.
func (s *Source) ReadSecrets(ctx context.Context) ([]source.Entry, error) {
	if s.client == nil {
		return nil, &source.Error{Message: "not connected to AWS SSM"}
	}
	parameters, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]source.Entry, 0, len(parameters))
	for _, p := range parameters {
		key := strings.TrimPrefix(p.name, s.prefix())
		var data any
		if err := json.Unmarshal([]byte(p.value), &data); err != nil {
			// JSON errors name positions only, never the value
			entries = append(entries, source.Entry{Key: key, Err: "value is not a JSON object: " + syntaxError(err)})
			continue
		}
		object, ok := data.(map[string]any)
		if !ok {
			entries = append(entries, source.Entry{Key: key, Err: fmt.Sprintf("value is not a JSON object: expected an object, got %s", jsonType(data))})
			continue
		}
		entries = append(entries, source.Entry{Key: key, Data: object})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	return entries, nil
}

func syntaxError(err error) string {
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {
		return fmt.Sprintf("invalid JSON at offset %d", syntax.Offset)
	}
	return "invalid JSON"
}

func jsonType(v any) string {
	switch v.(type) {
	case []any:
		return "list"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	}
	return "unknown"
}

// Close implements source.Source.
func (s *Source) Close(context.Context) { s.client = nil }
