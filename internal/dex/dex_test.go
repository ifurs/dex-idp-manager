package dex

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	dexapi "github.com/dexidp/dex/api/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/ifurs/dex-idp-manager/internal/client"
	"github.com/ifurs/dex-idp-manager/internal/config"
)

// server implements the client RPCs with the semantics of Dex v2.46
// (server/apiserver/clients.go): not found is a plain error, so UNKNOWN.
type server struct {
	dexapi.UnimplementedDexServer
	apiVersion int32
	clients    map[string]*dexapi.Client
	updates    []*dexapi.UpdateClientReq
}

func (s *server) GetVersion(context.Context, *dexapi.VersionReq) (*dexapi.VersionResp, error) {
	return &dexapi.VersionResp{Server: "v2.46.0", Api: s.apiVersion}, nil
}

func (s *server) GetClient(_ context.Context, r *dexapi.GetClientReq) (*dexapi.GetClientResp, error) {
	if c, ok := s.clients[r.Id]; ok {
		return &dexapi.GetClientResp{Client: c}, nil
	}
	return nil, errors.New("not found")
}

func (s *server) CreateClient(_ context.Context, r *dexapi.CreateClientReq) (*dexapi.CreateClientResp, error) {
	if _, ok := s.clients[r.Client.Id]; ok {
		return &dexapi.CreateClientResp{AlreadyExists: true}, nil
	}
	s.clients[r.Client.Id] = r.Client
	return &dexapi.CreateClientResp{Client: r.Client}, nil
}

func (s *server) UpdateClient(_ context.Context, r *dexapi.UpdateClientReq) (*dexapi.UpdateClientResp, error) {
	s.updates = append(s.updates, r)
	if _, ok := s.clients[r.Id]; !ok {
		return &dexapi.UpdateClientResp{NotFound: true}, nil
	}
	return &dexapi.UpdateClientResp{}, nil
}

func (s *server) DeleteClient(_ context.Context, r *dexapi.DeleteClientReq) (*dexapi.DeleteClientResp, error) {
	if _, ok := s.clients[r.Id]; !ok {
		return &dexapi.DeleteClientResp{NotFound: true}, nil
	}
	delete(s.clients, r.Id)
	return &dexapi.DeleteClientResp{}, nil
}

func (s *server) ListClients(context.Context, *dexapi.ListClientReq) (*dexapi.ListClientResp, error) {
	resp := &dexapi.ListClientResp{}
	for id := range s.clients {
		resp.Clients = append(resp.Clients, &dexapi.ClientInfo{Id: id})
	}
	return resp, nil
}

func start(t *testing.T, apiVersion int32) (*API, *server, *bytes.Buffer) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	srv := &server{apiVersion: apiVersion, clients: map[string]*dexapi.Client{}}
	g := grpc.NewServer()
	dexapi.RegisterDexServer(g, srv)
	go g.Serve(listener)
	t.Cleanup(g.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	api := &API{cfg: &config.Dex{Timeout: 5 * time.Second}, log: slog.New(slog.NewTextHandler(logs, nil)), conn: conn, dex: dexapi.NewDexClient(conn)}
	t.Cleanup(func() { api.Close() })
	return api, srv, logs
}

func TestCapabilitiesFollowTheAPIVersion(t *testing.T) {
	for version, want := range map[int32][2]bool{2: {false, false}, 3: {true, false}, 4: {true, true}} {
		api, _, logs := start(t, version)
		if err := api.WaitReady(context.Background()); err != nil {
			t.Fatal(err)
		}
		if api.SupportsList() != want[0] || api.SupportsExtendedFields() != want[1] {
			t.Errorf("api %d: list=%v extended=%v", version, api.SupportsList(), api.SupportsExtendedFields())
		}
		if version == 2 && !strings.Contains(logs.String(), "pruning is disabled") {
			t.Errorf("api 2 should warn about pruning: %s", logs)
		}
	}
}

func TestNotFoundIsNilNotAnError(t *testing.T) {
	api, _, _ := start(t, 4)
	c, err := api.GetClient(context.Background(), "missing")
	if err != nil || c != nil {
		t.Fatalf("got %v %v", c, err)
	}
}

func TestClientLifecycle(t *testing.T) {
	api, srv, _ := start(t, 4)
	ctx := context.Background()
	c := client.Client{ID: "app", Secret: "s", RedirectURIs: []string{"http://a"}}
	if err := api.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := api.CreateClient(ctx, c); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second create: %v", err)
	}
	got, err := api.GetClient(ctx, "app")
	if err != nil || got.Secret.Value() != "s" || got.RedirectURIs[0] != "http://a" {
		t.Fatalf("got %+v %v", got, err)
	}
	if err := api.UpdateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if req := srv.updates[0]; req.BackchannelLogoutUri == nil || req.RefreshTokenLifetime == nil {
		t.Fatal("update must send the optional fields")
	}
	ids, _ := api.ListClientIDs(ctx)
	if len(ids) != 1 || ids[0] != "app" {
		t.Fatalf("ids %v", ids)
	}
	if existed, err := api.DeleteClient(ctx, "app"); !existed || err != nil {
		t.Fatalf("delete: %v %v", existed, err)
	}
	if existed, _ := api.DeleteClient(ctx, "app"); existed {
		t.Fatal("second delete should report not found")
	}
	if err := api.UpdateClient(ctx, c); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("update of a missing client: %v", err)
	}
}

func TestWaitReadyGivesUp(t *testing.T) {
	api, err := New(&config.Dex{GRPCURL: "127.0.0.1:1", Timeout: 200 * time.Millisecond, MaxRetries: 1, RetryWait: time.Millisecond}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	if err := api.WaitReady(context.Background()); err == nil || !strings.Contains(err.Error(), "Dex is unreachable") {
		t.Fatalf("got %v", err)
	}
}

func TestCertAndKeyMustBeSetTogether(t *testing.T) {
	_, err := New(&config.Dex{GRPCURL: "x:1", ClientCrt: "/c.crt"}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err == nil || !strings.Contains(err.Error(), "set together") {
		t.Fatalf("got %v", err)
	}
}

func TestPlaintextConnectionWarns(t *testing.T) {
	logs := &bytes.Buffer{}
	api, err := New(&config.Dex{GRPCURL: "127.0.0.1:5557"}, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	api.Close()
	if !strings.Contains(logs.String(), "without TLS") {
		t.Fatalf("logs: %s", logs)
	}
}
