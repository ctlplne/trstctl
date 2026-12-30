#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Keep the DNS fixture and the pinned reference CA in one isolated network
# namespace. No published ports, Docker socket or outside DNS required.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=ghcr.io/letsencrypt/pebble:2.10.1@sha256:ddf230642b1a584f519f32e347de1b05a6e4c1f6c35c1863b33effeab5f78199
work=$(mktemp -d)
cid=
cleanup() {
    if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null; fi
    rm -f "$work/issuer.test" "$work/result.log"
    rmdir "$work"
}
trap cleanup EXIT
arch=$(docker version --format '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$work/issuer.test" ./internal/ca/letsencrypt
dns=127.0.0.1:8053
directory=https://127.0.0.1:14000/dir
trust=/test/certs/pebble.minica.pem
cid=$(docker run -d --network none \
    --mount "type=bind,src=$work/issuer.test,dst=/issuer.test,readonly" \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 -e PEBBLE_AUTHZREUSE=0 \
    "$image" -config test/config/pebble-config.json -dnsserver "$dns")
for _ in {1..60}; do
    if docker logs "$cid" 2>&1 | grep -i 'ACME directory' >/dev/null; then break; fi
    sleep 0.5
done
docker exec \
    -e TRSTCTL_P1_PEBBLE_DIRECTORY="$directory" -e TRSTCTL_P1_PEBBLE_CA_FILE="$trust" -e TRSTCTL_P1_DNS_ADDR="$dns" \
    -e TRSTCTL_N10_PEBBLE_DIRECTORY="$directory" -e TRSTCTL_N10_PEBBLE_CA_FILE="$trust" -e TRSTCTL_N10_DNS_ADDR="$dns" \
    "$cid" /issuer.test -test.v -test.timeout=5m \
    -test.run '^(TestDNSPersistAgainstPebble|TestRevokeWithAuthorizationsAgainstPebbleN10)$' | tee "$work/result.log"
for trial in TestDNSPersistAgainstPebble TestRevokeWithAuthorizationsAgainstPebbleN10; do
    grep -q "^--- PASS: $trial " "$work/result.log" || { echo "Missing $trial result" >&2; exit 1; }
done
