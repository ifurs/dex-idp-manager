#!/usr/bin/env bash
# Parity harness: runs the same scenarios through dexus-vault and
# dex-idp-manager against the local stack and compares the results.
#
#   test/parity/run.sh                         # dexus-vault from PyPI (DEXUS_VAULT_VERSION, default 0.4.1)
#   DEXUS_VAULT_SRC=~/src/dexus-vault test/parity/run.sh   # dexus-vault built from a checkout
#
# It deletes every client in the local Dex and writes under secret/parity in
# Vault and /parity in SSM. It starts deploy/local if it is not running and
# stops it again afterwards. The report is also written to test/parity/out/.
set -euo pipefail
cd "$(dirname "$0")/../.."

compose=(docker compose -f deploy/local/docker-compose.yaml)
started=""
if [ -z "$("${compose[@]}" ps -q dex)" ]; then
    "${compose[@]}" up -d --wait dex vault ssm
    started=yes
fi
status=0
cleanup() {
    if [ "$status" -ne 0 ]; then "${compose[@]}" logs --no-color --tail 200 dex vault ssm; fi
    if [ -n "$started" ]; then "${compose[@]}" down --remove-orphans; fi
}
trap cleanup EXIT

if [ -n "${DEXUS_VAULT_SRC:-}" ]; then
    docker build -q -f "$DEXUS_VAULT_SRC/docker/image/Dockerfile" -t dexus-vault:parity "$DEXUS_VAULT_SRC" >/dev/null
    py_source="$DEXUS_VAULT_SRC at $(git -C "$DEXUS_VAULT_SRC" describe --always --dirty 2>/dev/null || echo unknown)"
else
    version=${DEXUS_VAULT_VERSION:-0.4.1}
    docker build -q --build-arg DEXUS_VAULT_VERSION="$version" -f test/parity/Dockerfile.dexus-vault \
        -t dexus-vault:parity test/parity >/dev/null
    py_source="PyPI dexus-vault==$version"
fi
docker build -q -t dex-idp-manager:parity . >/dev/null

mkdir -p test/parity/out
report=test/parity/out/report.txt
{
    echo "dexus-vault:     $py_source"
    echo "dex-idp-manager: $(git describe --always --dirty)"
    echo
} > "$report"
go test -tags parity -count=1 -v ./test/parity/ "$@" 2>&1 | tee -a "$report" || status=$?
echo "Report: $report"
exit "$status"
