#!/usr/bin/env bash
# Security scanners for dex-idp-manager, with fixed arguments and pinned versions.
# The dex-security-auditor agent may run scanners only through this script.
#
# Usage: scripts/agents/scan.sh deps|workflows|code|secrets|dockerfile|image|all
set -euo pipefail

cd "$(dirname "$0")/../.."

GOVULNCHECK=golang.org/x/vuln/cmd/govulncheck@v1.9.0
GOLANGCI=github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
ZIZMOR=1.31.1
GITLEAKS=zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
HADOLINT=hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d
TRIVY=aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c
AUDIT_IMAGE=dex-idp-manager:audit

deps() {
    # only reports vulnerabilities in code the program can reach
    go run "$GOVULNCHECK" ./...
}

workflows() {
    local token
    # online audits (known-vulnerable actions) need a token, offline otherwise
    token=$(gh auth token 2> /dev/null || true)
    local mode=(--offline)
    [ -n "$token" ] && mode=()
    if command -v uvx > /dev/null; then
        GH_TOKEN=$token uvx "zizmor@$ZIZMOR" "${mode[@]}" --persona auditor .github
    elif command -v pipx > /dev/null; then
        GH_TOKEN=$token pipx run "zizmor==$ZIZMOR" "${mode[@]}" --persona auditor .github
    else
        echo "zizmor needs uvx or pipx" >&2
        return 1
    fi
}

code() {
    # includes gosec, see .golangci.yml
    go run "$GOLANGCI" run ./...
}

secrets() {
    docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS" git /repo --redact --no-banner
}

dockerfile() {
    docker run --rm -i "$HADOLINT" < Dockerfile
}

image() {
    docker build -q -t "$AUDIT_IMAGE" . > /dev/null
    local status=0
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro -v trivy-cache:/root/.cache \
        "$TRIVY" image --quiet --scanners vuln,secret,misconfig "$AUDIT_IMAGE" || status=$?
    echo "--- fixable only:"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro -v trivy-cache:/root/.cache \
        "$TRIVY" image --quiet --scanners vuln --ignore-unfixed --exit-code 1 "$AUDIT_IMAGE" || status=$?
    docker image rm -f "$AUDIT_IMAGE" > /dev/null
    return $status
}

run() {
    echo "=== $1"
    if "$1"; then
        echo "=== $1: ok"
    else
        echo "=== $1: FAILED ($?)"
        return 1
    fi
}

case "${1:-}" in
    deps | workflows | code | secrets | dockerfile | image)
        run "$1"
        ;;
    all)
        failed=0
        for scan in deps workflows code secrets dockerfile image; do
            run "$scan" || failed=1
        done
        exit $failed
        ;;
    *)
        echo "usage: $0 deps|workflows|code|secrets|dockerfile|image|all" >&2
        exit 1
        ;;
esac
