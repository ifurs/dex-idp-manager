// Package dex wraps the Dex gRPC API.
package dex

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	dexapi "github.com/dexidp/dex/api/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/ifurs/dex-idp-manager/internal/client"
	"github.com/ifurs/dex-idp-manager/internal/config"
)

// Dex API versions reported by GetVersion.
const (
	APIListClients    = 3 // Dex v2.44.0
	APIExtendedFields = 4 // Dex v2.46.0
)

// Error is a failed Dex call.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

// API is a Dex gRPC connection.
type API struct {
	cfg           *config.Dex
	log           *slog.Logger
	conn          *grpc.ClientConn
	dex           dexapi.DexClient
	ServerVersion string
	APIVersion    int32
}

// New opens a connection to Dex (gRPC connects lazily, on the first call).
func New(cfg *config.Dex, log *slog.Logger) (*API, error) {
	if (cfg.ClientCrt == "") != (cfg.ClientKey == "") {
		return nil, &Error{Message: "Dex client certificate and key must be set together"}
	}
	creds, err := transportCredentials(cfg, log)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(cfg.GRPCURL, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, &Error{Message: fmt.Sprintf("Dex gRPC client: %v", err)}
	}
	return &API{cfg: cfg, log: log, conn: conn, dex: dexapi.NewDexClient(conn)}, nil
}

func transportCredentials(cfg *config.Dex, log *slog.Logger) (credentials.TransportCredentials, error) {
	if cfg.ClientCrt == "" && cfg.CACrt == "" {
		log.Warn(fmt.Sprintf("Connecting to Dex %s without TLS, set DEX_CA_CRT (and DEX_CLIENT_CRT/DEX_CLIENT_KEY for mTLS)", cfg.GRPCURL))
		return insecure.NewCredentials(), nil
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACrt != "" {
		pem, err := os.ReadFile(cfg.CACrt) // #nosec G304 -- path from the operator's configuration
		if err != nil {
			return nil, &Error{Message: fmt.Sprintf("Dex CA certificate: %v", err)}
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, &Error{Message: "Dex CA certificate: no PEM certificates found"}
		}
		tlsConfig.RootCAs = pool
	}
	if cfg.ClientCrt != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCrt, cfg.ClientKey)
		if err != nil {
			return nil, &Error{Message: fmt.Sprintf("Dex client certificate: %v", err)}
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	log.Debug(fmt.Sprintf("Connecting to Dex %s over TLS", cfg.GRPCURL))
	return credentials.NewTLS(tlsConfig), nil
}

func (a *API) call(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, a.cfg.Timeout)
}

func wrap(what string, err error) error {
	if s, ok := status.FromError(err); ok {
		return &Error{Message: fmt.Sprintf("%s: %s: %s", what, s.Code(), s.Message())}
	}
	return &Error{Message: fmt.Sprintf("%s: %v", what, err)}
}

// isNotFound: Dex returns storage.ErrNotFound as a plain error, so it
// arrives as UNKNOWN with "not found" in the message.
func isNotFound(err error) bool {
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	return s.Code() == codes.NotFound || (s.Code() == codes.Unknown && strings.Contains(s.Message(), "not found"))
}

// SupportsList reports whether Dex has ListClients (needed to prune).
func (a *API) SupportsList() bool { return a.APIVersion >= APIListClients }

// SupportsExtendedFields reports whether Dex knows the v2.46 client fields.
func (a *API) SupportsExtendedFields() bool { return a.APIVersion >= APIExtendedFields }

// GetVersion asks Dex for its version and records its API capabilities.
func (a *API) GetVersion(ctx context.Context) error {
	ctx, cancel := a.call(ctx)
	defer cancel()
	resp, err := a.dex.GetVersion(ctx, &dexapi.VersionReq{})
	if err != nil {
		return wrap("get version", err)
	}
	a.ServerVersion, a.APIVersion = resp.GetServer(), resp.GetApi()
	return nil
}

// WaitReady waits until Dex answers, retrying DEX_MAX_RETRIES times. As a
// sidecar, Dex usually starts at the same time and needs a few seconds.
func (a *API) WaitReady(ctx context.Context) error {
	for attempt := 0; ; attempt++ {
		err := a.GetVersion(ctx)
		if err == nil {
			a.log.Info(fmt.Sprintf("Connected to Dex %s (API %d)", a.ServerVersion, a.APIVersion))
			if !a.SupportsList() {
				a.log.Warn("Dex older than v2.44.0 has no ListClients, pruning is disabled")
			}
			if !a.SupportsExtendedFields() {
				a.log.Info("Dex older than v2.46.0, these client fields are ignored: " + strings.Join(client.ExtendedFields, ", "))
			}
			return nil
		}
		if attempt >= a.cfg.MaxRetries {
			return &Error{Message: fmt.Sprintf("Dex is unreachable: %v", err)}
		}
		a.log.Warn(fmt.Sprintf("Dex is unavailable (%v), retry %d/%d", err, attempt+1, a.cfg.MaxRetries))
		select {
		case <-ctx.Done():
			return &Error{Message: "interrupted while waiting for Dex"}
		case <-time.After(a.cfg.RetryWait):
		}
	}
}

// GetClient returns the client, or nil when Dex has no client with that id.
func (a *API) GetClient(ctx context.Context, id string) (*client.Client, error) {
	ctx, cancel := a.call(ctx)
	defer cancel()
	resp, err := a.dex.GetClient(ctx, &dexapi.GetClientReq{Id: id})
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, wrap(fmt.Sprintf("get client '%s'", id), err)
	}
	c := client.FromProto(resp.GetClient())
	return &c, nil
}

// ListClientIDs returns the ids of all clients, static ones included.
func (a *API) ListClientIDs(ctx context.Context) ([]string, error) {
	ctx, cancel := a.call(ctx)
	defer cancel()
	resp, err := a.dex.ListClients(ctx, &dexapi.ListClientReq{})
	if err != nil {
		return nil, wrap("list clients", err)
	}
	ids := make([]string, 0, len(resp.GetClients()))
	for _, c := range resp.GetClients() {
		ids = append(ids, c.GetId())
	}
	return ids, nil
}

// CreateClient creates the client; an existing id is an error.
func (a *API) CreateClient(ctx context.Context, c client.Client) error {
	ctx, cancel := a.call(ctx)
	defer cancel()
	resp, err := a.dex.CreateClient(ctx, &dexapi.CreateClientReq{Client: c.ToProto()})
	if err != nil {
		return wrap(fmt.Sprintf("create client '%s'", c.ID), err)
	}
	if resp.GetAlreadyExists() {
		return &Error{Message: fmt.Sprintf("create client '%s': already exists", c.ID)}
	}
	return nil
}

// UpdateClient changes the client in place (not secret or public).
func (a *API) UpdateClient(ctx context.Context, c client.Client) error {
	ctx, cancel := a.call(ctx)
	defer cancel()
	resp, err := a.dex.UpdateClient(ctx, c.ToUpdateRequest())
	if err != nil {
		return wrap(fmt.Sprintf("update client '%s'", c.ID), err)
	}
	if resp.GetNotFound() {
		return &Error{Message: fmt.Sprintf("update client '%s': not found", c.ID)}
	}
	return nil
}

// DeleteClient deletes the client; false means it did not exist.
func (a *API) DeleteClient(ctx context.Context, id string) (bool, error) {
	ctx, cancel := a.call(ctx)
	defer cancel()
	resp, err := a.dex.DeleteClient(ctx, &dexapi.DeleteClientReq{Id: id})
	if err != nil {
		return false, wrap(fmt.Sprintf("delete client '%s'", id), err)
	}
	return !resp.GetNotFound(), nil
}

// Close closes the connection.
func (a *API) Close() error { return a.conn.Close() }

// IsDexError reports whether err came from Dex.
func IsDexError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}
