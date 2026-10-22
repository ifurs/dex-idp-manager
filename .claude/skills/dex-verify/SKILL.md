---
name: dex-verify
description: The verification gate for dex-idp-manager. Use before claiming any change works, is fixed or is done, before committing, and when reporting results from an agent; lists the exact commands per kind of change and how to report evidence.
---

# Verification gate

No claim that something works, passes or is fixed without output from a command run **in this turn** that shows it. "Should pass", an earlier run, or another agent's report is not evidence.

## Which checks

| change touches | run |
|:---|:---|
| anything Go | `gofmt -l .` (must print nothing), `go vet ./...`, `go test -race -count=1 ./...`, `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...` |
| `internal/source`, `internal/dex`, `internal/syncer`, `internal/app`, `cmd/`, `deploy/local/` | also `deploy/local/start.sh up` then `go test -tags integration -count=1 ./test/integration/` |
| `go.mod`, `go.sum` | also `go mod tidy -diff` and `scripts/agents/scan.sh deps` (govulncheck) |
| `Dockerfile` | also `scripts/agents/scan.sh dockerfile` and `scripts/agents/scan.sh image` |
| CLI behavior or exit codes | also run `go run ./cmd/dex-idp-manager --env-file deploy/local/.env --once` and check the exit code |
| `.github/` | `scripts/agents/scan.sh workflows` (no findings), and verify every new `uses:` SHA exists; CI itself only runs after a push |
| `scripts/agents/` | `python3 -m unittest discover -s scripts/agents -p 'test_*.py'` |

Start the local stack only if it is not running (`docker compose -f deploy/local/docker-compose.yaml ps`), and stop it again if you started it.

## Regression tests must be proven

A test for a bug counts only after a red-green check: run it against the unfixed code and see it fail **for the reported reason**, then pass with the fix. If the fix is already in place, temporarily revert it, run, restore, run.

## Reporting

Quote the command and the decisive output line, for example:

```text
$ go test -race -count=1 ./...
ok  	github.com/ifurs/dex-idp-manager/internal/syncer	1.061s
```

Report skipped suites explicitly (integration tests need the build tag and the stack). If a check could not run, say which and why; never round it up to "passed".
