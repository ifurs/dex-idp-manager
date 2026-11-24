// Package metrics exposes Prometheus metrics and the /healthz and /readyz
// probes on one HTTP server.
package metrics

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/ifurs/dex-idp-manager/internal/syncer"
	"github.com/ifurs/dex-idp-manager/internal/version"
)

const namespace = "dex_idp_manager"

// durationBuckets are the default buckets of Python's prometheus_client, the
// ones dexus-vault exports, so queries that select an le value keep working.
var durationBuckets = []float64{.005, .01, .025, .05, .075, .1, .25, .5, .75, 1, 2.5, 5, 7.5, 10}

// Metrics records sync results.
type Metrics struct {
	interval    time.Duration
	registry    *prometheus.Registry
	lastSuccess atomic.Int64 // unix nanoseconds, 0 = never

	operations     *prometheus.CounterVec
	syncs          *prometheus.CounterVec
	duration       prometheus.Histogram
	lastSyncTime   prometheus.Gauge
	lastOKTime     prometheus.Gauge
	clients        prometheus.Gauge
	invalidSecrets prometheus.Gauge
}

// New creates the metrics in their own registry. internal adds the Go
// runtime and process collectors.
func New(interval time.Duration, internal bool, backend string) *Metrics {
	m := &Metrics{interval: interval, registry: prometheus.NewRegistry()}
	if internal {
		m.registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	}
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: namespace, Name: "build_info", Help: "Build information"}, []string{"version", "backend"})
	info.WithLabelValues(version.Version, backend).Set(1)
	m.operations = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "client_operations_total", Help: "Client operations applied to Dex"}, []string{"operation", "status"})
	m.syncs = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "syncs_total", Help: "Sync runs by result"}, []string{"result"})
	m.duration = prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: namespace, Name: "sync_duration_seconds", Help: "Duration of a sync run", Buckets: durationBuckets})
	m.lastSyncTime = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "last_sync_timestamp_seconds", Help: "Time of the last sync run"})
	m.lastOKTime = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "last_success_timestamp_seconds", Help: "Time of the last sync run without errors"})
	m.clients = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "clients", Help: "Valid clients defined in the source"})
	m.invalidSecrets = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "invalid_secrets", Help: "Secrets in the source that are not valid client definitions"})
	m.registry.MustRegister(info, m.operations, m.syncs, m.duration, m.lastSyncTime, m.lastOKTime, m.clients, m.invalidSecrets)
	return m
}

// Record records one sync; report is nil when the sync failed early.
func (m *Metrics) Record(report *syncer.Report, duration time.Duration) {
	now := time.Now()
	m.duration.Observe(duration.Seconds())
	m.lastSyncTime.Set(float64(now.Unix()))
	if report != nil {
		m.clients.Set(float64(report.Clients))
		m.invalidSecrets.Set(float64(report.Invalid))
		for key, count := range report.Operations {
			m.operations.WithLabelValues(string(key.Operation), key.Status).Add(float64(count))
		}
	}
	if report != nil && report.OK() {
		m.syncs.WithLabelValues("success").Inc()
		m.lastOKTime.Set(float64(now.Unix()))
		m.lastSuccess.Store(now.UnixNano())
	} else {
		m.syncs.WithLabelValues("failure").Inc()
	}
}

// Ready is true once a sync succeeded, as long as successes keep coming.
func (m *Metrics) Ready() bool {
	last := m.lastSuccess.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) < 3*m.interval+time.Minute
}

// Handler serves /metrics, /healthz and /readyz.
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !m.Ready() {
			reply(w, http.StatusServiceUnavailable, "not ready")
			return
		}
		reply(w, http.StatusOK, "ready")
	})
	return mux
}

// reply writes a plain text probe answer; a client that hung up cannot be
// told anything, so the write error is deliberately dropped.
func reply(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, text+"\n")
}

// Server is the running HTTP server.
type Server struct {
	server   *http.Server
	listener net.Listener
}

// Start listens on addr:port and serves in the background.
func (m *Metrics) Start(addr string, port int) (*Server, error) {
	listener, err := net.Listen("tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler:           m.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			panic(err)
		}
	}()
	return &Server{server: server, listener: listener}, nil
}

// Addr is the address the server listens on.
func (s *Server) Addr() string { return s.listener.Addr().String() }

// Shutdown stops the server.
func (s *Server) Shutdown(ctx context.Context) error { return s.server.Shutdown(ctx) }
