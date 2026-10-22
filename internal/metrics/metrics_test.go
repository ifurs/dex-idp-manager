package metrics

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ifurs/dex-idp-manager/internal/syncer"
)

func serve(t *testing.T) (*Metrics, string) {
	t.Helper()
	m := New(time.Minute, false, "vault")
	server, err := m.Start("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Shutdown(context.Background()) })
	return m, "http://" + server.Addr()
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestHealthAndReadiness(t *testing.T) {
	m, base := serve(t)
	if code, _ := get(t, base+"/healthz"); code != 200 {
		t.Fatalf("healthz %d", code)
	}
	if code, _ := get(t, base+"/readyz"); code != 503 {
		t.Fatalf("readyz before a sync %d", code)
	}
	m.Record(&syncer.Report{Operations: map[syncer.OperationKey]int{}}, time.Millisecond)
	if code, _ := get(t, base+"/readyz"); code != 200 {
		t.Fatalf("readyz after a sync %d", code)
	}
	if code, _ := get(t, base+"/nope"); code != 404 {
		t.Fatalf("unknown path %d", code)
	}
}

func TestFailedSyncIsNotReady(t *testing.T) {
	m, base := serve(t)
	m.Record(nil, time.Millisecond)
	if code, _ := get(t, base+"/readyz"); code != 503 {
		t.Fatalf("readyz %d", code)
	}
}

func TestReportWithErrorsIsNotReady(t *testing.T) {
	m, _ := serve(t)
	m.Record(&syncer.Report{Errors: 1, Operations: map[syncer.OperationKey]int{}}, time.Millisecond)
	if m.Ready() {
		t.Fatal("a sync with errors must not make the pod ready")
	}
}

func TestCountersAccumulateAcrossSyncs(t *testing.T) {
	m, base := serve(t)
	for i := 0; i < 2; i++ {
		m.Record(&syncer.Report{Clients: 3, Invalid: 1, Operations: map[syncer.OperationKey]int{{Operation: syncer.Create, Status: "ok"}: 1}}, time.Millisecond)
	}
	_, body := get(t, base+"/metrics")
	for _, want := range []string{
		`dex_idp_manager_client_operations_total{operation="create",status="ok"} 2`,
		`dex_idp_manager_syncs_total{result="success"} 2`,
		"dex_idp_manager_clients 3",
		"dex_idp_manager_invalid_secrets 1",
		`dex_idp_manager_build_info{backend="vault",version="`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "go_goroutines") {
		t.Error("internal metrics must be off by default")
	}
}

func TestOnlyGetIsServed(t *testing.T) {
	_, base := serve(t)
	resp, err := http.Post(base+"/healthz", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST got %d", resp.StatusCode)
	}
}
