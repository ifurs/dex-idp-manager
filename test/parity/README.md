# Parity harness: dexus-vault vs dex-idp-manager

dex-idp-manager promises "same environment variables, client format and behavior" as [dexus-vault](https://github.com/ifurs/dexus-vault). This harness checks that promise end to end: it runs the same scenarios through both images against the real Dex, Vault and SSM emulator of [deploy/local](../../deploy/local) and compares what they do.

```bash
test/parity/run.sh                                        # dexus-vault 0.4.1 from PyPI, every package hash-pinned
DEXUS_VAULT_SRC=~/claude/dexus-vault test/parity/run.sh   # dexus-vault built from a checkout
test/parity/run.sh -run 'TestParity/prune'                # extra arguments go to go test
```

It starts the local stack if it is not running (and stops it again), builds `dex-idp-manager:parity` from this checkout and `dexus-vault:parity` (from PyPI with every package pinned by hash in [dexus-vault-requirements.txt](dexus-vault-requirements.txt), exported from dexus-vault's `uv.lock` at 0.4.1), runs `go test -tags parity ./test/parity/` and writes the output to `test/parity/out/report.txt`. CI runs it in the *Parity with dexus-vault* job, with dexus-vault from PyPI because its repository is private.

**It deletes every client in the local Dex** before each run and writes under `secret/parity/` in Vault and `/parity/` in SSM. It refuses to start unless the Dex, Vault and SSM endpoints (`PARITY_DEX_GRPC_URL`, `PARITY_VAULT_ADDR`, `PARITY_SSM_ENDPOINT`) are loopback addresses.

## What is compared

| test | how | compared |
|:---|:---|:---|
| `TestParity` | per scenario and backend: seed the source, reset Dex to the scenario's clients, run each image with `--once` (host network), read every client back with `GetClient` | dexus-vault's exit code and client ids against the scenario's pinned reference outcome first (two implementations agreeing on a broken run is not parity); then the full Dex client state of both (all fields; secrets as a short hash, or `dex-generated` when Dex made one up), the exit codes, and the `NAME: message` lines of `Invalid configuration` |
| `TestHandover` | sync with one implementation (the `create`, `formats` and `update` clients, prune on), then run the other on the state it left; both orders, both backends | the second run changes nothing in Dex and logs no `Done:` operation, so switching over (or back) is a no-op |
| `TestMetricsParity` | run each image as a daemon until its first sync shows on `/metrics` | every series after the `dexus_vault_` → `dex_idp_manager_` swap (name and labels, `le` normalized); values of counters, `clients`, `invalid_secrets`, `build_info` and the histogram count; that [rename-shim.yaml](../../deploy/prometheus/rename-shim.yaml) has a rule for every dexus-vault metric |
| `TestSettingsParity` | dexus-vault: [settings.py](settings.py) introspects its pydantic settings models inside its image (`AliasChoices` included); dex-idp-manager: the `r.str` / `r.integer` / ... calls in `internal/config/config.go`, parsed with `go/ast` | every accepted variable name and alias, required or not, default, allowed values, lower bound |
| `TestFlagsParity` | `--help` of both images | the command line options |

Scenarios (Vault and SSM unless noted): `create` (all client fields, id from the secret name, public client without secret), `formats` (comma-separated and JSON-encoded lists, `"public": "true"`/`"yes"`, camelCase keys, numeric secret, empty id, `client_id`, unknown keys, padding, nulls), `update` (in-place update, secret rotation and clearing a list → recreate, `public` flip, optional fields, list order), `prune-prefix` (with `SYNC_PRUNE_EXCLUDE`), `prune-all`, `prune-guards` (invalid and duplicate ids are not pruned), `prune-empty-source`, `prune-only-invalid`, `duplicates`, `invalid`, `invalid-raw` (SSM only: values that are not a JSON object), `dry-run` (flags), `dry-run-env`, `no-prune-flag`, configuration errors (`config-*`), `config-lowercase-names`, Dex/Vault unreachable, a bad Vault token, and KV v1 settings on a v2 mount.

To add a scenario, append to `scenarios` in [parity_test.go](parity_test.go) with its expected outcome (`want`). When a difference is by design, add it with the reason to `intended` (exit code, state, metrics), `intendedProblems` (configuration errors; dex-idp-manager's exact lines are pinned there, so any further change fails) or `intendedSettings`; anything else that differs fails the test.

The harness was checked against a deliberately broken dex-idp-manager build (camelCase keys ignored): `formats/vault` failed and named the four lost fields.

## Results

Run on 2026-11-24 against dexus-vault 0.4.1, both built from its `origin/main` (0fd6141) and installed from PyPI, and this branch: 40 scenario runs (25 scenarios), each matching its reference outcome, 4 handovers, 26 metric series per backend, 56 settings and 10 options.

- **Same:** the Dex state and exit code of every scenario on both backends; a switch-over in either direction changes nothing; every metric series and value compared; every variable name, alias, default and allowed value; every command line option.
- **Fixed in dex-idp-manager** (found by the harness, with unit tests):
  - `sync_duration_seconds` had Go's default histogram buckets, without dexus-vault's `0.075`, `0.75` and `7.5`, so queries selecting those `le` values broke after the switch. It now uses dexus-vault's buckets.
  - An unknown `SECRETS_BACKEND` also reported `VAULT_MOUNT_POINT: Field required` and `VAULT_CLIENTS_PATH: Field required`, which points at the wrong problem. Now only `SECRETS_BACKEND` is reported, as dexus-vault does.

### Intended differences

| where | dexus-vault | dex-idp-manager | why |
|:---|:---|:---|:---|
| several invalid settings | reports the first settings group with errors only (it validates General, Metrics, Dex, source one after another) | reports every invalid setting at once | one restart instead of several to fix a configuration |
| configuration error wording | `SSM_PATH: Value error, must start with '/'...`, `SYNC_PRUNE: ... boolean, unable to interpret input`, `VAULT_PROXIES: Input should be a valid dictionary` | without pydantic's `Value error, ` and `unable to interpret input`; `VAULT_PROXIES` shows the expected JSON object | messages, same variable names and exit code 2 |
| `METRICS_PORT=-1` | accepted, then fails to listen (exit 1) | configuration error (exit 2) | fail early |

Not compared, and different by design (see the main README, "Migrating from dexus-vault"): log lines and the JSON log fields, `INTERNAL_METRICS` (Go runtime instead of Python metrics), metric `HELP` texts, and the version label of `build_info`.

### Not covered

Vault auth methods other than token (AppRole, Kubernetes, LDAP, certificates), TLS to Dex or Vault, KV v1 mounts, Vault namespaces and proxies, and the long-running loop beyond the first sync (session renewal, shutdown). Unit and integration tests of each project cover these separately.

### Shared behavior worth a look

`prune-only-invalid`: when every secret in the backend is invalid, both implementations prune the Dex clients that are not in the backend. The "no prune on an empty source" guard looks at the number of secrets, not of valid clients. Pruning is still limited by `SYNC_PRUNE_PREFIX`/`SYNC_PRUNE_EXCLUDE`, and the invalid secrets' own ids are protected. Since both behave the same, it is not a parity bug. Whether "no valid client at all" should also block pruning is a separate decision.
