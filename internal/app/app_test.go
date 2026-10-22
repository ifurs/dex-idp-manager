package app

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/ifurs/dex-idp-manager/internal/client"
	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/metrics"
	"github.com/ifurs/dex-idp-manager/internal/source"
	"github.com/ifurs/dex-idp-manager/internal/syncer"
)

// signalSource simulates SIGTERM arriving in the middle of a sync: reading
// the secrets cancels the loop's context.
type signalSource struct {
	cancel  context.CancelFunc
	entries []source.Entry
}

func (s *signalSource) Name() string                                       { return "test" }
func (s *signalSource) Connect(context.Context) error                      { return nil }
func (s *signalSource) EnsureSession(context.Context, time.Duration) error { return nil }
func (s *signalSource) Close(context.Context)                              {}
func (s *signalSource) ReadSecrets(context.Context) ([]source.Entry, error) {
	s.cancel()
	return s.entries, nil
}

// recordingDex fails every call made on a cancelled context, as gRPC does.
type recordingDex struct {
	mu      sync.Mutex
	clients map[string]client.Client
	calls   []string
}

func (d *recordingDex) SupportsList() bool           { return true }
func (d *recordingDex) SupportsExtendedFields() bool { return true }
func (d *recordingDex) record(ctx context.Context, call string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	d.calls = append(d.calls, call)
	return nil
}
func (d *recordingDex) GetClient(ctx context.Context, id string) (*client.Client, error) {
	if err := d.record(ctx, "get "+id); err != nil {
		return nil, err
	}
	if c, ok := d.clients[id]; ok {
		return &c, nil
	}
	return nil, nil
}
func (d *recordingDex) ListClientIDs(context.Context) ([]string, error) { return nil, nil }
func (d *recordingDex) CreateClient(ctx context.Context, c client.Client) error {
	if err := d.record(ctx, "create "+c.ID); err != nil {
		return err
	}
	d.clients[c.ID] = c
	return nil
}
func (d *recordingDex) UpdateClient(ctx context.Context, c client.Client) error {
	return d.record(ctx, "update "+c.ID)
}
func (d *recordingDex) DeleteClient(ctx context.Context, id string) (bool, error) {
	if err := d.record(ctx, "delete "+id); err != nil {
		return false, err
	}
	delete(d.clients, id)
	return true, nil
}

func TestShutdownDuringASyncLetsItFinish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	old, _ := client.FromMap(map[string]any{"id": "app", "secret": "old"})
	dex := &recordingDex{clients: map[string]client.Client{"app": old}}
	src := &signalSource{cancel: cancel, entries: []source.Entry{{Key: "app", Data: map[string]any{"secret": "new"}}}}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	g := config.General{SyncInterval: time.Hour}

	code := loop(ctx, src, syncer.New(dex, src, syncer.Options{}, log), metrics.New(time.Hour, false, "test"), g, log)

	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	// the recreate completed: deleted and created again with the new secret
	if c, ok := dex.clients["app"]; !ok || c.Secret.Value() != "new" {
		t.Fatalf("client after shutdown: %+v, calls %v", dex.clients, dex.calls)
	}
}

func TestOnceExitCodes(t *testing.T) {
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	g := config.General{SyncInterval: time.Hour, SyncOnce: true}
	for name, entries := range map[string][]source.Entry{
		"ok":    {{Key: "app", Data: map[string]any{"secret": "s"}}},
		"empty": nil,
	} {
		dex := &recordingDex{clients: map[string]client.Client{}}
		src := &signalSource{cancel: func() {}, entries: entries}
		if code := loop(context.Background(), src, syncer.New(dex, src, syncer.Options{}, log), metrics.New(time.Hour, false, "test"), g, log); code != ExitOK {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

// stuckSource simulates a Vault re-login waiting for an unavailable Vault.
type stuckSource struct{ signalSource }

func (s *stuckSource) EnsureSession(ctx context.Context, _ time.Duration) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestShutdownInterruptsAReloginWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	src := &stuckSource{}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	dex := &recordingDex{clients: map[string]client.Client{}}
	done := make(chan int, 1)
	go func() {
		done <- loop(ctx, src, syncer.New(dex, src, syncer.Options{}, log), metrics.New(time.Hour, false, "test"), config.General{SyncInterval: time.Hour}, log)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not interrupt the session renewal")
	}
}
