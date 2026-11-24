# dex-idp-manager

Keeps the OAuth2 clients of [Dex](https://dexidp.io) in sync with client definitions stored in **HashiCorp Vault** (KV v1/v2) or **AWS Systems Manager Parameter Store**. The secret backend is the source of truth. It is built to run as a **sidecar** in the Dex pod: a single static binary in a distroless image of about 38 MB, talking to Dex on `127.0.0.1`.

It is the Go successor of [dexus-vault](https://github.com/ifurs/dexus-vault) and uses the same environment variables, client format and behavior, so an existing dexus-vault configuration works unchanged.

- [How it works](#how-it-works)
- [Running as a Dex sidecar](#running-as-a-dex-sidecar)
- [Configuration](#configuration)
- [Client definitions](#client-definitions)
- [Pruning](#pruning)
- [Metrics and probes](#metrics-and-probes)
- [Local testing](#local-testing)
- [Development](#development)
- [Releasing](#releasing)
- [Migrating from dexus-vault](#migrating-from-dexus-vault)

## How it works

Every `SYNC_INTERVAL` seconds it:

1. lists and reads the client definitions in the backend and validates each one;
2. fetches each client from Dex over gRPC and compares them;
3. applies the difference:
   - missing clients are **created**;
   - changed clients are **updated in place** with `UpdateClient`;
   - clients are **recreated** (deleted and created again) only when Dex cannot update the change in place: a new `secret`, a change of `public`, or clearing a list, name or logo;
   - with [pruning](#pruning) enabled, clients that are no longer in the backend are **deleted**.

Invalid secrets, and secrets that define the same client id twice, are reported and their clients left untouched. Secret values never appear in logs, errors or metrics.

## Running as a Dex sidecar

Dex's gRPC API (`grpc.addr` in the Dex config) only needs to listen on `127.0.0.1:5557`, the default `DEX_GRPC_URL`, so it is never exposed outside the pod.

```yaml
# Dex config: keep the admin API inside the pod
grpc:
  addr: 127.0.0.1:5557
```

```yaml
spec:
  serviceAccountName: dex
  containers:
    - name: dex
      image: ghcr.io/dexidp/dex:v2.46.0
      # ...
    - name: dex-idp-manager
      image: ifurs/dex-idp-manager:1.0.0
      env:
        - { name: VAULT_ADDR, value: "https://vault.vault.svc:8200" }
        - { name: VAULT_MOUNT_POINT, value: "kv" }
        - { name: VAULT_CLIENTS_PATH, value: "dex" }
        - { name: VAULT_KUBERNETES_ROLE, value: "dex-idp-manager" }
        - { name: LOG_FORMAT, value: "json" }
      ports:
        - { name: manager-http, containerPort: 8000 }
      # liveness only: a readiness probe here would take Dex out of its
      # Service whenever a sync fails (see below)
      livenessProbe:
        httpGet: { path: /healthz, port: manager-http }
      resources:
        requests: { cpu: 10m, memory: 32Mi }
        limits: { memory: 64Mi }
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities: { drop: ["ALL"] }
```

Dex and the sidecar start together. The sidecar waits for Dex (`DEX_MAX_RETRIES` × `DEX_RETRY_WAIT`, one minute by default) and for Vault, then syncs.

Do not give the sidecar a readiness probe in the Dex pod. A pod is only ready when all its containers are, so a failing sync (for example Vault being briefly unavailable) would remove Dex from its Service and break logins that have nothing to do with the sync. Alert on `dex_idp_manager_last_success_timestamp_seconds` instead. `/readyz` is meant for running dex-idp-manager on its own, outside the Dex pod.

For a one-off sync, for example a Kubernetes Job before a Dex rollout, run with `--once`: the exit code is 0 only if the sync had no errors.

### Credentials in Kubernetes

- **Vault**: Kubernetes auth (`VAULT_KUBERNETES_ROLE`) uses the pod's service account token, read again on every login, so token rotation is handled. Tokens obtained by logging in are renewed before they expire and revoked on shutdown.
- **AWS SSM on EKS**: give the service account an IAM role with IRSA (`eks.amazonaws.com/role-arn` annotation) or EKS Pod Identity. The AWS SDK finds and refreshes the credentials itself; set only `SECRETS_BACKEND=aws-ssm`, `SSM_PATH` and `AWS_REGION`. Do not set `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` in the pod: static keys take precedence over IRSA and Pod Identity. Private clusters need VPC endpoints for `ssm` and `sts` (IRSA) or `eks-auth` (Pod Identity).

## Configuration

Settings come from environment variables and from a `.env` file in the working directory (`--env-file` to choose another). Real environment variables win over the file; names are case-insensitive. Command line flags win over both.

```text
--once                run one sync and exit, non-zero on errors (SYNC_ONCE)
--dry-run             log changes without applying them (SYNC_DRY_RUN)
--prune / --no-prune  delete Dex clients missing in the source (SYNC_PRUNE)
--interval N          seconds between syncs (SYNC_INTERVAL)
--log-level LEVEL     DEBUG, INFO, WARNING, ERROR or CRITICAL (LOG_LEVEL)
--log-format FORMAT   text or json (LOG_FORMAT)
--backend NAME        vault or aws-ssm (SECRETS_BACKEND)
--env-file PATH       dotenv file to read (default .env)
--version             print the version
```

Exit codes: `0` success or clean shutdown (SIGTERM/SIGINT), `1` Dex or the backend unreachable or a failed `--once` sync, `2` invalid configuration (messages never contain values).

### General

| variable | default | description |
|:---|:---:|:---|
| SECRETS_BACKEND | vault | `vault` or `aws-ssm` |
| SYNC_INTERVAL | 60 | Seconds between syncs |
| SYNC_ONCE | false | Run one sync and exit |
| SYNC_DRY_RUN | false | Log planned changes without applying them |
| SYNC_PRUNE | false | Delete Dex clients that are not in the backend, see [Pruning](#pruning) |
| SYNC_PRUNE_PREFIX | - | Only prune clients whose id starts with this prefix |
| SYNC_PRUNE_EXCLUDE | - | Comma-separated client ids that are never pruned |
| LOG_LEVEL | INFO | DEBUG, INFO, WARNING, ERROR or CRITICAL |
| LOG_FORMAT | text | `text` or `json` |
| METRICS_ENABLE | true | Serve `/metrics`, `/healthz` and `/readyz` (not with `--once`) |
| METRICS_ADDR | 0.0.0.0 | Listen address |
| METRICS_PORT | 8000 | Listen port |
| INTERNAL_METRICS | false | Also export Go runtime and process metrics |

### Dex

| variable | default | description |
|:---|:---:|:---|
| DEX_GRPC_URL | 127.0.0.1:5557 | Dex gRPC address |
| DEX_CA_CRT | - | CA of the Dex gRPC server certificate (enables TLS) |
| DEX_CLIENT_CRT, DEX_CLIENT_KEY | - | Client certificate and key for mutual TLS |
| DEX_TIMEOUT | 10 | Deadline in seconds for each gRPC call |
| DEX_MAX_RETRIES | 20 | Startup retries while Dex is unreachable |
| DEX_RETRY_WAIT | 3 | Seconds between startup retries |

`CA_CRT`, `CLIENT_CRT` and `CLIENT_KEY` are accepted as aliases. Without certificates the connection is not encrypted, which is fine for a sidecar on `127.0.0.1` and logged as a warning. If Dex's gRPC port is reachable from outside the pod, configure `grpc.tlsClientCA` in Dex and use mutual TLS: the API gives full administrative access.

Dex versions: any Dex v2 release works. `allowed_connectors`, `sso_shared_with`, `backchannel_logout_uri`, `post_logout_redirect_uris` and `refresh_token_lifetime` need Dex v2.46.0 (ignored with a warning on older servers); pruning needs Dex v2.44.0 (`ListClients`).

### Vault

| variable | required | default | description |
|:---|:---:|:---:|:---|
| VAULT_ADDR | - | http://127.0.0.1:8200 | Vault address |
| VAULT_MOUNT_POINT | yes | - | KV engine mount point |
| VAULT_CLIENTS_PATH | yes | - | Path inside the engine with one secret per client |
| VAULT_ENGINE | - | v2 | `v1` or `v2` |
| VAULT_NAMESPACE | - | - | Vault Enterprise / HCP namespace |
| VAULT_CERT_CA | - | true | TLS verification: `true` (system CAs), `false`, or a CA bundle path |
| VAULT_REQUEST_TIMEOUT | - | 10 | Seconds per request |
| VAULT_ALLOW_REDIRECT | - | false | Follow HTTP redirects |
| VAULT_PROXIES | - | - | JSON, e.g. `{"https": "http://proxy:3128"}` |
| VAULT_MAX_RETRIES | - | 20 | Startup retries while Vault is unreachable or sealed |
| VAULT_RETRY_WAIT | - | 3 | Seconds between startup retries |
| VAULT_AUTH_METHOD | - | auto | `auto`, `token`, `approle`, `kubernetes`, `ldap` or `cert` |

With `auto`, the first configured method in this order is used:

| method | variables |
|:---|:---|
| AppRole | `VAULT_APPROLE_ROLE_ID` and `VAULT_APPROLE_SECRET_ID` or `VAULT_APPROLE_SECRET_PATH` (file, e.g. from Vault Agent; both may be left out for roles with `bind_secret_id=false`); `VAULT_APPROLE_MOUNT_POINT` (default `approle`) |
| Kubernetes | `VAULT_KUBERNETES_ROLE`; `VAULT_KUBERNETES_JWT_PATH` (default `/var/run/secrets/kubernetes.io/serviceaccount/token`); `VAULT_KUBERNETES_MOUNT_POINT` (default `kubernetes`) |
| LDAP | `VAULT_LDAP_USERNAME`, `VAULT_LDAP_PASSWORD`; `VAULT_LDAP_MOUNT_POINT` (default `ldap`) |
| Certificate | `VAULT_CERT`, `VAULT_CERT_KEY`; `VAULT_CERT_ROLE`; `VAULT_CERT_MOUNT_POINT` (default `cert`); needs TLS verification |
| Token | `VAULT_TOKEN` |

Only these settings are used: the Vault Go client's own `VAULT_*` environment handling (for example `VAULT_SKIP_VERIFY`) is not applied. Disabled TLS verification and plain `http://` to a remote Vault are logged as warnings.

Policy for KV v2 mounted at `kv` with clients under `dex/`:

```hcl
path "kv/metadata/dex/*" {
  capabilities = ["list"]
}
path "kv/data/dex/*" {
  capabilities = ["read"]
}
```

### AWS SSM Parameter Store

| variable | required | default | description |
|:---|:---:|:---:|:---|
| SSM_PATH | yes | - | Parameter path, e.g. `/dex/clients` |
| AWS_REGION | - | from the AWS config | Region |
| AWS_PROFILE | - | - | Shared config or SSO profile |
| SSM_ENDPOINT_URL | - | - | Custom endpoint (VPC endpoint, emulator) |
| SSM_TIMEOUT | - | 10 | Seconds per request |
| SSM_MAX_RETRIES | - | 5 | Retries per request after the first attempt; throttling is retried |
| AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN | - | - | Static credentials, normally not needed |

Every parameter **directly** under `SSM_PATH` is one client, its value a JSON object; nested parameters are ignored. Use `SecureString`, values are decrypted on read. IAM: `ssm:GetParametersByPath` on `arn:aws:ssm:<region>:<account>:parameter/dex/clients`, plus `kms:Decrypt` for a customer managed key (the default `aws/ssm` key needs no extra permission).

## Client definitions

Each secret (Vault) or parameter (SSM) is one client:

```json
{
  "id": "my-app",
  "secret": "a-long-random-secret",
  "name": "My App",
  "logo_url": "https://example.com/logo.png",
  "public": false,
  "redirect_uris": ["https://app.example.com/callback"],
  "trusted_peers": ["other-app"],
  "allowed_connectors": ["github"],
  "sso_shared_with": ["other-app"],
  "backchannel_logout_uri": "https://app.example.com/backchannel-logout",
  "post_logout_redirect_uris": ["https://app.example.com/"],
  "refresh_token_lifetime": "standalone"
}
```

- `id` defaults to the secret or parameter name.
- `secret` is required for confidential clients. Public clients (`"public": true`) may leave it out; Dex then keeps managing it.
- `refresh_token_lifetime` is `standalone` (default) or `session`.
- Lists can be JSON lists, JSON-encoded strings or comma-separated strings, and `"public": "true"` works too, so the key/value view of the Vault UI is fine. camelCase keys are accepted; unknown keys are reported, which catches typos such as `redirect_uri`.

## Pruning

With `SYNC_PRUNE=true`, Dex clients that are not in the backend are deleted. Dex clients carry no owner label, so limit the scope with `SYNC_PRUNE_PREFIX` and `SYNC_PRUNE_EXCLUDE`. A sync never prunes when a secret could not be read or a client could not be checked, when the backend returned no clients at all (for example a wrong path), or for the ids of invalid or duplicate secrets. Static clients from the Dex config cannot be deleted through the API; they are tried once and skipped afterwards. Try `--dry-run --prune --once` first.

## Metrics and probes

| metric | type | description |
|:---|:---|:---|
| `dex_idp_manager_client_operations_total{operation, status}` | counter | create, update, recreate, delete; ok, failed, planned |
| `dex_idp_manager_syncs_total{result}` | counter | success or failure |
| `dex_idp_manager_sync_duration_seconds` | histogram | duration of a sync |
| `dex_idp_manager_last_sync_timestamp_seconds` | gauge | time of the last sync |
| `dex_idp_manager_last_success_timestamp_seconds` | gauge | time of the last sync without errors |
| `dex_idp_manager_clients` | gauge | valid clients in the backend |
| `dex_idp_manager_invalid_secrets` | gauge | invalid client definitions |
| `dex_idp_manager_build_info{version, backend}` | gauge | build information |

`sync_duration_seconds` uses the buckets dexus-vault used (0.005 to 10 seconds, including 0.075, 0.75 and 7.5).

`/healthz` answers 200 while the process runs. `/readyz` answers 200 once a sync succeeded and as long as successes keep coming (within `3 × SYNC_INTERVAL + 60s`), 503 otherwise.

### Alerts

[deploy/prometheus/alerts.yaml](deploy/prometheus/alerts.yaml) has sample alerts: no successful sync for 10 minutes (`DexIdpManagerSyncStale`), every sync failing, Dex rejecting client operations, invalid client definitions, and an empty backend path. Load it as a Prometheus rule file or copy the groups into a `PrometheusRule`. [rules_test.yaml](deploy/prometheus/rules_test.yaml) holds promtool unit tests for them, which CI runs.

### Renamed metrics: `dexus_vault_*` → `dex_idp_manager_*`

Every dexus-vault metric exists under the new prefix with the same name, type, labels and buckets after it:

| dexus-vault | dex-idp-manager |
|:---|:---|
| `dexus_vault_client_operations_total` | `dex_idp_manager_client_operations_total` |
| `dexus_vault_syncs_total` | `dex_idp_manager_syncs_total` |
| `dexus_vault_sync_duration_seconds` | `dex_idp_manager_sync_duration_seconds` |
| `dexus_vault_last_sync_timestamp_seconds` | `dex_idp_manager_last_sync_timestamp_seconds` |
| `dexus_vault_last_success_timestamp_seconds` | `dex_idp_manager_last_success_timestamp_seconds` |
| `dexus_vault_clients` | `dex_idp_manager_clients` |
| `dexus_vault_invalid_secrets` | `dex_idp_manager_invalid_secrets` |
| `dexus_vault_build_info` | `dex_idp_manager_build_info` |

To keep dashboards and alerts working while both run, write them for the new names and load [deploy/prometheus/rename-shim.yaml](deploy/prometheus/rename-shim.yaml): recording rules that copy each `dexus_vault_*` series to its `dex_idp_manager_*` name with the same labels. A pod runs one or the other, so the copies never collide with real series. Instead of the shim you can rename at scrape time, without the evaluation lag of recording rules:

```yaml
# scrape config (or ServiceMonitor/PodMonitor metricRelabelings)
metric_relabel_configs:
  - source_labels: [__name__]
    regex: dexus_vault_(.+)
    target_label: __name__
    replacement: dex_idp_manager_$1
```

Remove the shim once `count({__name__=~"dexus_vault_.+"})` returns nothing. Graphs that span the switch show the old and the new series side by side; counters restart at 0 with the new pod either way.

## Local testing

[deploy/local](deploy/local) has Dex v2.46, a Vault dev server, an AWS SSM emulator ([moto](https://github.com/getmoto/moto)) and sample clients, some broken on purpose:

```bash
deploy/local/start.sh up                 # also writes deploy/local/.env and .env.ssm
go run ./cmd/dex-idp-manager --env-file deploy/local/.env --once
go run ./cmd/dex-idp-manager --env-file deploy/local/.env.ssm --once
deploy/local/start.sh up --with-manager  # the image as a sidecar sharing Dex's network
deploy/local/start.sh down
```

Not for production: Vault runs in dev mode with the root token `root`.

## Development

Go 1.26 or newer.

```bash
go test -race ./...                                    # unit tests
deploy/local/start.sh up && go test -tags integration ./test/integration/
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
docker build -t dex-idp-manager .
test/parity/run.sh                                     # same scenarios through dexus-vault and this, compared
```

The [parity harness](test/parity/README.md) runs a scenario matrix (create, update, recreate, prune, duplicates, invalid secrets, dry-run, configuration errors; Vault and SSM) through the dexus-vault and dex-idp-manager images and compares the Dex client state, exit codes, configuration errors, metrics, settings and command line options. Its README lists the differences that are intended.

The Dex API comes from the official module `github.com/dexidp/dex/api/v2`, pinned to the commit of the Dex v2.46.0 release, because the latest tagged module (`api/v2.4.0`) predates the v2.46 client fields.

For [Claude Code](https://claude.com/claude-code), [CLAUDE.md](CLAUDE.md) holds the project rules, and `.claude/` defines project agents (researcher, developer, tester, reviewer, security auditor) and skills; their hooks are in [scripts/agents](scripts/agents).

## Releasing

Releases are automatic and never start from a hand-pushed tag or a manual run:

1. Open a pull request that bumps `Version` in [internal/version/version.go](internal/version/version.go). CI's *Release preview* shows "Merging this pull request releases X" and fails on a version lower than the latest release.
2. Review and merge it into `main`.
3. The *Release* workflow builds static, reproducible binaries for Linux and macOS (amd64, arm64) with `SHA256SUMS`, attests their build provenance, creates the tag and the GitHub release, then publishes the multi-arch image (`X`, `X.Y`, `latest`), signed with cosign and carrying SBOM and provenance.

If a job fails, re-run the failed jobs. To publish the image of an existing release again, run *Publish Docker image* from `main` with the tag; it builds only a tag that points to a commit on `main` with the matching version.

Repository settings this relies on: a ruleset on `main` requiring pull requests, review and passing CI; a tag ruleset blocking updates and deletions, plus immutable releases; and a `dockerhub` environment limited to `main` with required reviewers. See [SECURITY.md](SECURITY.md) for verifying releases.

## Migrating from dexus-vault

- Environment variables, `.env` files, command line options, the client format and behavior are the same; swap the image. The [parity harness](test/parity/README.md) checks this on every pull request and lists the few intended differences (mostly configuration error messages: all invalid settings are reported at once).
- Metric names change prefix: `dexus_vault_*` becomes `dex_idp_manager_*`, with the same names, labels and histogram buckets after it. See [Renamed metrics](#renamed-metrics-dexus_vault_--dex_idp_manager_) for the recording-rule shim and sample alerts.
- The JSON log format uses Go's standard fields (`time`, `level`, `msg`).
- `INTERNAL_METRICS` exports Go runtime and process metrics instead of Python ones.
- There is no PyPI package; use the image or a release binary.

## License

Apache License 2.0, see [LICENSE](LICENSE).
