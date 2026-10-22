# dex-idp-manager

Go sidecar that syncs Dex OAuth2 clients over Dex's gRPC API from a secret backend (Vault KV or AWS SSM Parameter Store). The backend is the source of truth. Go successor of dexus-vault: same environment variables, client format and behavior.

## Commands

```bash
go test -race -count=1 ./...                  # unit tests, no network
go vet ./... && gofmt -l .                    # gofmt -l must print nothing
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
deploy/local/start.sh up                      # Dex :5557, Vault :8200 (token root), SSM emulator :5050
go test -tags integration -count=1 ./test/integration/
deploy/local/start.sh down
python3 -m unittest discover -s scripts/agents -p 'test_*.py'   # agent guard tests
```

Go is installed in `~/.local/go/bin` on this machine; put it on PATH if `go` is not found.

## Rules

- IMPORTANT: never log, print or put in errors a secret value. `client.Secret` formats as a mask; validation and config errors list field names only. Tests assert this.
- Dex RPC behavior is not what the proto suggests (empty values in `UpdateClient`, random secrets on create, `UNKNOWN` for not found). Read the `dex-api` skill before touching `internal/dex`, `internal/client`, `internal/syncer` or the fake Dex in `internal/syncer/syncer_test.go`.
- `Syncer.Plan` decides, `apply` executes; dry-run must never reach a mutating Dex call.
- Pruning stays conservative: no prune on partial or empty source data, never for ids of invalid or duplicate secrets.
- Sources return an error from `ReadSecrets` only when they cannot list; a bad single secret is a `source.Entry` with `Err`.
- Environment variable names are dexus-vault's and stay backward compatible (aliases in `internal/config`); every new setting gets a README table row.
- The Dex API module is pinned to the Dex release commit (`go.mod`); upgrade with the `/upgrade-dex-api` skill.
- The fake Dex in the syncer tests and the gRPC test server in `internal/dex` must behave like real Dex; fix them first when Dex is found to behave differently.
- Every behavior change ships with a test; source, Dex or run-loop changes also with an integration test.
- Workflows pin actions to full commit SHAs with a version comment, use least-privilege `permissions`, `persist-credentials: false`, and pass `${{ }}` values to `run:` only through `env:`. `scripts/agents/scan.sh workflows` must stay clean.
- Releases happen only by merging a pull request that bumps `internal/version/version.go`; never create or push tags.
- Do not commit, push or open PRs unless asked.

## Agents and skills

`.claude/agents/`: `dex-researcher` (upstream facts), `dex-developer` (changes), `dex-tester` (tests), `dex-reviewer` (independent review of a diff), `dex-security-auditor` (security audit). Skills in `.claude/skills/`: `dex-api` (Dex semantics reference), `dex-verify` (the verification gate), `/upgrade-dex-api <tag>`, `/security-audit`. Agent hooks: `scripts/agents/guard.py`, scanners: `scripts/agents/scan.sh`.
