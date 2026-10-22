// Command dex-idp-manager keeps Dex OAuth2 clients in sync with client
// definitions stored in HashiCorp Vault or AWS SSM Parameter Store. It is
// meant to run as a sidecar next to Dex.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ifurs/dex-idp-manager/internal/app"
	"github.com/ifurs/dex-idp-manager/internal/config"
	"github.com/ifurs/dex-idp-manager/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("dex-idp-manager", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: dex-idp-manager [flags]\n\nSyncs Dex clients from Vault or AWS SSM. Every flag can also be set with\nthe environment variable shown, see the README.\n\n")
		flags.PrintDefaults()
	}
	showVersion := flags.Bool("version", false, "print the version and exit")
	once := flags.Bool("once", false, "run one sync and exit, non-zero on errors (SYNC_ONCE)")
	dryRun := flags.Bool("dry-run", false, "log changes without applying them (SYNC_DRY_RUN)")
	prune := flags.Bool("prune", false, "delete Dex clients missing in the source (SYNC_PRUNE)")
	noPrune := flags.Bool("no-prune", false, "never prune, overrides SYNC_PRUNE")
	interval := flags.Int("interval", 0, "seconds between syncs (SYNC_INTERVAL)")
	logLevel := flags.String("log-level", "", "DEBUG, INFO, WARNING, ERROR or CRITICAL (LOG_LEVEL)")
	logFormat := flags.String("log-format", "", "text or json (LOG_FORMAT)")
	backend := flags.String("backend", "", "vault or aws-ssm (SECRETS_BACKEND)")
	envFile := flags.String("env-file", ".env", "dotenv file to read")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return app.ExitOK
		}
		return app.ExitConfig
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q, all options are flags\n", flags.Arg(0))
		return app.ExitConfig
	}
	if *showVersion {
		fmt.Fprintln(stdout, version.Version)
		return app.ExitOK
	}

	// only flags given on the command line override the environment
	var overrides config.Overrides
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "once":
			overrides.Once = once
		case "dry-run":
			overrides.DryRun = dryRun
		case "prune":
			overrides.Prune = prune
		case "no-prune":
			off := !*noPrune
			overrides.Prune = &off
		case "interval":
			overrides.Interval = interval
		case "log-level":
			overrides.LogLevel = logLevel
		case "log-format":
			overrides.LogFormat = logFormat
		case "backend":
			overrides.Backend = backend
		}
	})

	cfg, err := config.Load(*envFile, overrides)
	if err != nil {
		// never prints values: they may be tokens or passwords
		fmt.Fprintln(stderr, err)
		return app.ExitConfig
	}

	log := app.NewLogger(cfg.General.LogLevel, cfg.General.LogFormat, stdout)
	log.Info("Starting dex-idp-manager " + version.Version)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	go func() {
		select {
		case received := <-signals:
			log.Info(fmt.Sprintf("Received %s, stopping...", received))
			cancel()
		case <-ctx.Done():
		}
	}()
	return app.Run(ctx, cfg, log)
}
