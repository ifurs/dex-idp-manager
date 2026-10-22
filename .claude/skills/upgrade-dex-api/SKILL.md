---
name: upgrade-dex-api
description: Upgrade the Dex gRPC API module to a new Dex release and adapt dex-idp-manager to it.
disable-model-invocation: true
argument-hint: <dex-tag, e.g. v2.47.0>
---

# Upgrade the Dex API to $ARGUMENTS

1. **Research first.** Ask the dex-researcher agent to diff `api/v2/api.proto` and `server/apiserver/clients.go` between the Dex release currently pinned in `go.mod` (the commit in the `github.com/dexidp/dex/api/v2` pseudo-version, see the `dex-api` skill) and `$ARGUMENTS`, and to report: new or changed `Client`/`UpdateClientReq` fields, presence (`optional`) changes, new RPCs, changed error behavior, and the new `GetVersion().api` number. Also check whether a tagged `api/v2.x` module now contains that release; if so, prefer it over a pseudo-version.
2. **Bump the module** to the release commit: `go get github.com/dexidp/dex/api/v2@$(gh api repos/dexidp/dex/commits/$ARGUMENTS --jq .sha)` then `go mod tidy`.
3. **Adapt the code** with the dex-developer agent, based on the research:
   - new client fields: `internal/client` (`Client`, the `fields` table, `FromProto`, `ToProto`, `ToUpdateRequest`, `ExtendedFields` with a new API version gate if older servers lack them, `ClearableFields` if `UpdateClient` can clear them);
   - new API version: constants and capability methods in `internal/dex`;
   - the fake Dex in `internal/syncer/syncer_test.go` and the gRPC test server in `internal/dex/dex_test.go` updated to the new semantics first.
4. **Update docs**: the `dex-api` skill tables and its "verified against" tag, README client format and Dex version notes.
5. **Bump the test stack**: `dexidp/dex` image tag in `deploy/local/docker-compose.yaml`.
6. **Verify** with the `dex-verify` skill, including integration tests against the new Dex image, and have the dex-reviewer agent review the diff.
