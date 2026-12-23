# Changelog

All notable changes to dex-idp-manager. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/): from 1.0.0 on, environment variables, command line options, exit codes, the client format and metric names change only in a major release.

## [Unreleased]

### Security

- Build with Go 1.27.5 (module minimum 1.26.12) and golang.org/x/net 0.64.0, which fix vulnerabilities in the Go standard library and `x/net`.

## [1.0.0] - 2026-12-07

First release. dex-idp-manager is the Go successor of [dexus-vault](https://github.com/ifurs/dexus-vault) 0.4.1 and a drop-in replacement for it: same environment variables, `.env` files, command line options, client format and behavior. Migrating: README, "Migrating from dexus-vault".

### Added

- Syncs Dex OAuth2 clients over Dex's gRPC API from HashiCorp Vault (KV v1/v2; token, AppRole, Kubernetes, LDAP and certificate auth; namespaces) or AWS SSM Parameter Store (IRSA, EKS Pod Identity, profiles). Creates, updates in place, recreates only when Dex cannot update in place, and optionally prunes (`SYNC_PRUNE`, `SYNC_PRUNE_PREFIX`, `SYNC_PRUNE_EXCLUDE`) with the same guards as dexus-vault.
- Dry-run (`--dry-run`), one-shot mode (`--once`, non-zero exit on errors), text and JSON logs, `/metrics`, `/healthz` and `/readyz`.
- Dex v2.46 client fields: `allowed_connectors`, `sso_shared_with`, `backchannel_logout_uri`, `post_logout_redirect_uris`, `refresh_token_lifetime` (ignored with a warning on older Dex).
- Static binaries for Linux and macOS (amd64, arm64) with build provenance, and a signed multi-arch distroless image of about 38 MB with SBOM and provenance.
- Parity harness (`test/parity/`, CI job *Parity with dexus-vault*): runs a scenario matrix through dexus-vault and dex-idp-manager against real Dex, Vault and an SSM emulator, checks each scenario against a pinned reference outcome, and compares the Dex client state, exit codes, configuration errors, metrics, settings, options and a switch-over in both directions. Its README lists the intended differences.
- Sample Prometheus alerts (`deploy/prometheus/alerts.yaml`) with promtool unit tests, and a recording-rule shim (`deploy/prometheus/rename-shim.yaml`) that publishes dexus-vault's metrics under the new names during the migration.

### Changed (compared with dexus-vault)

- Metrics are named `dex_idp_manager_*` instead of `dexus_vault_*`, with the same names, labels and buckets after the prefix.
- Logs use Go's `log/slog` format; JSON logs have the fields `time`, `level` and `msg`.
- Configuration errors list every invalid setting at once (dexus-vault stopped at the first group with errors). A negative `METRICS_PORT` is a configuration error (exit 2).
- `INTERNAL_METRICS` exports Go runtime and process metrics.
- No PyPI package: use the image or a release binary.

### Fixed (found by the parity harness, before the first release)

- `dex_idp_manager_sync_duration_seconds` now has dexus-vault's histogram buckets (with `0.075`, `0.75` and `7.5`), so queries that select an `le` value keep working.
- An unknown `SECRETS_BACKEND` is reported alone, without misleading "Field required" errors for the Vault settings.

[Unreleased]: https://github.com/ifurs/dex-idp-manager/compare/1.0.0...HEAD
[1.0.0]: https://github.com/ifurs/dex-idp-manager/releases/tag/1.0.0
