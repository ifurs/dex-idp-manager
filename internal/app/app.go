// Package app runs the sync loop.
package app

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/dex"
	"github.com/ifurs/dex-idp-manager/internal/metrics"
	"github.com/ifurs/dex-idp-manager/internal/source"
	"github.com/ifurs/dex-idp-manager/internal/source/ssm"
	"github.com/ifurs/dex-idp-manager/internal/source/vault"
	"github.com/ifurs/dex-idp-manager/internal/syncer"
)

// Exit codes.
const (
	ExitOK      = 0
	ExitFailure = 1
	ExitConfig  = 2
)

// NewSource builds the configured secret source.
func NewSource(cfg *config.Config, log *slog.Logger) (source.Source, error) {
	if cfg.SSM != nil {
		return ssm.New(cfg.SSM, log), nil
	}
	return vault.New(cfg.Vault, log)
}

// Run syncs until ctx is cancelled (SIGTERM/SIGINT), or once with SYNC_ONCE.
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) int {
	g := cfg.General
	options := syncer.Options{DryRun: g.SyncDryRun, Prune: g.SyncPrune, PrunePrefix: g.SyncPrunePrefix, PruneExclude: g.SyncPruneExclude}
	if options.DryRun {
		log.Info("Dry-run mode, no changes will be made to Dex")
	}
	if options.Prune {
		scope := "all ids"
		if options.PrunePrefix != "" {
			scope = fmt.Sprintf("ids starting with '%s'", options.PrunePrefix)
		}
		log.Warn("Pruning enabled for " + scope)
	}

	m := metrics.New(g.SyncInterval, cfg.Metrics.Internal, g.SecretsBackend)
	if cfg.Metrics.Enable && !g.SyncOnce {
		server, err := m.Start(cfg.Metrics.Addr, cfg.Metrics.Port)
		if err != nil {
			log.Error(fmt.Sprintf("Cannot serve metrics on %s:%d: %v", cfg.Metrics.Addr, cfg.Metrics.Port, err))
			return ExitFailure
		}
		defer shutdown(server, log)
		log.Info(fmt.Sprintf("Serving /metrics, /healthz and /readyz on %s", server.Addr()))
	}

	dexAPI, err := dex.New(&cfg.Dex, log)
	if err != nil {
		log.Error(err.Error())
		return ExitFailure
	}
	defer func() {
		if err := dexAPI.Close(); err != nil {
			log.Debug(fmt.Sprintf("Closing the Dex connection: %v", err))
		}
	}()
	if err := dexAPI.WaitReady(ctx); err != nil {
		return startupFailure(ctx, log, err)
	}

	src, err := NewSource(cfg, log)
	if err != nil {
		log.Error(err.Error())
		return ExitFailure
	}
	if err := src.Connect(ctx); err != nil {
		return startupFailure(ctx, log, err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		src.Close(closeCtx)
	}()

	return loop(ctx, src, syncer.New(dexAPI, src, options, log), m, g, log)
}

// loop runs syncs until ctx is cancelled. A sync that has started always
// finishes: it runs on a context that a shutdown signal does not cancel, so
// a recreate is never cut between its delete and create. Every Dex and
// source call still has its own deadline. Renewing the source session is
// not a sync and stays interruptible, so a re-login waiting for an
// unavailable Vault does not hold up shutdown.
func loop(ctx context.Context, src source.Source, s *syncer.Syncer, m *metrics.Metrics, g config.General, log *slog.Logger) int {
	for {
		started := time.Now()
		var report *syncer.Report
		if err := src.EnsureSession(ctx, 2*g.SyncInterval); err != nil {
			if ctx.Err() != nil {
				return ExitOK
			}
			log.Error("Sync failed: " + err.Error())
		} else if report, err = s.RunOnce(context.WithoutCancel(ctx)); err != nil {
			report = nil
			log.Error("Sync failed: " + err.Error())
		}
		m.Record(report, time.Since(started))

		if g.SyncOnce {
			if report != nil && report.OK() {
				return ExitOK
			}
			return ExitFailure
		}
		log.Debug(fmt.Sprintf("Next sync in %s", g.SyncInterval))
		select {
		case <-ctx.Done():
			return ExitOK
		case <-time.After(g.SyncInterval):
		}
	}
}

// startupFailure: a shutdown requested while starting is a clean exit.
func startupFailure(ctx context.Context, log *slog.Logger, err error) int {
	if ctx.Err() != nil {
		return ExitOK
	}
	log.Error(err.Error())
	return ExitFailure
}

func shutdown(server *metrics.Server, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Debug(fmt.Sprintf("Stopping the metrics server: %v", err))
	}
}

// NewLogger returns a text or JSON logger at the configured level.
func NewLogger(level, format string, out interface{ Write([]byte) (int, error) }) *slog.Logger {
	var lvl slog.Level
	switch strings.ToUpper(level) {
	case "DEBUG":
		lvl = slog.LevelDebug
	case "WARNING":
		lvl = slog.LevelWarn
	case "ERROR":
		lvl = slog.LevelError
	case "CRITICAL":
		lvl = slog.LevelError + 4
	default:
		lvl = slog.LevelInfo
	}
	options := &slog.HandlerOptions{Level: lvl}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(out, options))
	}
	return slog.New(slog.NewTextHandler(out, options))
}
