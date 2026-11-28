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

// The buckets are dexus-vault's (prometheus_client defaults), so dashboards
// and recording rules that select an le value keep working after the switch.
func TestDurationBucketsMatchDexusVault(t *testing.T) {
	m, base := serve(t)
	m.Record(&syncer.Report{}, time.Millisecond)
	_, body := get(t, base+"/metrics")
	var got []string
	for _, line := range strings.Split(body, "\n") {
		if _, rest, ok := strings.Cut(line, `dex_idp_manager_sync_duration_seconds_bucket{le="`); ok {
			le, _, _ := strings.Cut(rest, `"`)
			got = append(got, le)
		}
	}
	want := []string{"0.005", "0.01", "0.025", "0.05", "0.075", "0.1", "0.25", "0.5", "0.75", "1", "2.5", "5", "7.5", "10", "+Inf"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("buckets %v, want %v", got, want)
	}
}
