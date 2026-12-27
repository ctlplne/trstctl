#!/usr/bin/env bash
# federation-rehearsal.sh — two installations of the shipped binaries, each with
# its own external NATS: issue and revoke in "east", let "west" import, stop and
# restart west while east goes on, then stop east, promote west and issue there.
#
# Requires: Go, Docker, curl, jq, openssl. Ports default to 61750-61769 on
# loopback; FEDERATION_PORT_BASE moves them.
set -euo pipefail

say() { printf '>> federation-rehearsal: %s\n' "$*"; }
fail() { printf '::error::federation-rehearsal: %s\n' "$*" >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/trstctl-federation.XXXXXX")"
BASE="${FEDERATION_PORT_BASE:-61750}"
EAST_NATS=$BASE WEST_NATS=$((BASE + 1)) EAST_HTTP=$((BASE + 10)) WEST_HTTP=$((BASE + 11))
EAST_PG=$((BASE + 15)) WEST_PG=$((BASE + 16))
NATS_IMAGE="nats:2.11-alpine@sha256:e4bf19f15fd3218814a4e3c9e0064e1334bd8aa20d5984b9f1a0afd084f8cc00"
PREFIX="${FEDERATION_CONTAINER_PREFIX:-trstctl-federation-$$}"
EAST_PID="" WEST_PID=""

cleanup() {
	local status=$?
	for pid in $EAST_PID $WEST_PID; do kill "$pid" 2>/dev/null || true; done
	for pid in $EAST_PID $WEST_PID; do wait "$pid" 2>/dev/null || true; done
	docker rm -fv "$PREFIX-east" "$PREFIX-west" >/dev/null 2>&1 || true
	if [ "$status" -ne 0 ]; then
		for log in "$ROOT"/east.log "$ROOT"/west.log; do
			[ -f "$log" ] && { echo "--- $log" >&2; tail -60 "$log" >&2; }
		done
		echo "kept for inspection: $ROOT" >&2
	else
		rm -rf "${ROOT:?}"
	fi
}
trap cleanup EXIT

command -v docker >/dev/null 2>&1 || fail "Docker is required for the two NATS servers"

say "building the shipped binaries with a throwaway license key"
LICENSE="$ROOT/license.json"
LDFLAGS="$(cd "$REPO_ROOT" && go run ./scripts/ci/federationlicense "$LICENSE")"
mkdir -p "$ROOT/bin"
(cd "$REPO_ROOT" && go build -ldflags "$LDFLAGS" -o "$ROOT/bin/trstctl" ./cmd/trstctl &&
	go build -ldflags "$LDFLAGS" -o "$ROOT/bin/trstctl-signer" ./cmd/trstctl-signer)
BIN="$ROOT/bin/trstctl"

say "starting one NATS server for each region"
docker run -d --name "$PREFIX-east" -p "127.0.0.1:$EAST_NATS:4222" "$NATS_IMAGE" -js -sd /data >/dev/null
docker run -d --name "$PREFIX-west" -p "127.0.0.1:$WEST_NATS:4222" "$NATS_IMAGE" -js -sd /data >/dev/null
sleep 3

write_config() { # $1 = region, $2 = HTTP port, $3 = database port, $4 = NATS port, $5 = federation JSON
	mkdir -p "$ROOT/$1"
	chmod 700 "$ROOT/$1"
	cat >"$ROOT/$1/config.json" <<JSON
{
  "server": {"addr": "127.0.0.1:$2", "tls": {"mode": "disabled", "allow_plaintext_dev": true}},
  "postgres": {"mode": "bundled", "port": $3},
  "nats": {"mode": "external", "url": "nats://127.0.0.1:$4", "replicas": 1, "allow_single_replica": true, "allow_plaintext_dev": true},
  "license": {"file": "$LICENSE"},
  "federation": $5,
  "signer": {"allow_insecure_dev_nonlinux": true},
  "telemetry": {"enabled": false}
}
JSON
}
PASSIVE="{\"enabled\": true, \"cluster_id\": \"west\", \"region\": \"west\", \"interval\": \"1s\", \"peers\": [
  {\"id\": \"east\", \"region\": \"east\", \"nats_url\": \"nats://127.0.0.1:$EAST_NATS\", \"allow_plaintext_dev\": true}]}"
write_config east "$EAST_HTTP" "$EAST_PG" "$EAST_NATS" '{"enabled": false}'
write_config west "$WEST_HTTP" "$WEST_PG" "$WEST_NATS" "$PASSIVE"

# Each region keeps its files under its own working directory.
start() { # $1 = region
	(cd "$ROOT/$1" && exec env TRSTCTL_CONFIG_FILE="$ROOT/$1/config.json" "$BIN" >>"$ROOT/$1.log" 2>&1) &
}
wait_ready() { # $1 = region, $2 = HTTP port, $3 = process id
	for _ in $(seq 1 180); do
		curl -fsS -o /dev/null "http://127.0.0.1:$2/readyz" 2>/dev/null && return 0
		kill -0 "$3" 2>/dev/null || fail "$1 exited before it was ready"
		sleep 1
	done
	fail "$1 was not ready within 180 s"
}
stop() { # $1 = process id
	kill "$1" 2>/dev/null || true
	wait "$1" 2>/dev/null || true
}
token() { # $1 = region, rest = which workspace
	local region="$1"
	shift
	(cd "$ROOT/$region" && env TRSTCTL_CONFIG_FILE="$ROOT/$region/config.json" "$BIN" token create "$@" \
		--scopes owners:read,owners:write,identities:read,identities:write,certs:read,certs:issue,certs:revoke 2>"$ROOT/$region.token.err") ||
		fail "token create in $region: $(cat "$ROOT/$region.token.err")"
}
api() { # $1 = HTTP port, $2 = method, $3 = path, $4 = body
	local out status
	out="$(curl -sS -w '\n%{http_code}' -X "$2" "http://127.0.0.1:$1$3" -H "Authorization: Bearer $TOKEN" \
		-H "Idempotency-Key: federation-$RANDOM-$RANDOM-$RANDOM" -H 'Content-Type: application/json' ${4:+-d "$4"})"
	status="${out##*$'\n'}"
	out="${out%$'\n'*}"
	[ "${status:0:1}" = 2 ] || fail "$2 $3 answered $status: $out"
	printf '%s' "$out"
}
issue() { # $1 = HTTP port, $2 = name; prints the identity id
	local id csr
	id="$(api "$1" POST /api/v1/identities "{\"kind\":\"x509_certificate\",\"name\":\"$2\",\"owner_id\":\"$OWNER\"}" | jq -r .id)"
	csr="$(openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$ROOT/$2.key" \
		-subj "/CN=$2" -addext "subjectAltName=DNS:$2" 2>/dev/null | jq -Rs .)"
	api "$1" POST "/api/v1/identities/$id/transitions" "{\"to\":\"issued\",\"reason\":\"rehearsal\",\"subject_csr_pem\":$csr}" >/dev/null
	printf '%s' "$id"
}
status_of() { # $1 = HTTP port, $2 = identity id
	curl -sS "http://127.0.0.1:$1/api/v1/identities/$2" -H "Authorization: Bearer $TOKEN" | jq -r '.status // "absent"'
}
wait_status() { # $1 = HTTP port, $2 = identity id, $3 = status, $4 = what
	for _ in $(seq 1 90); do
		[ "$(status_of "$1" "$2")" = "$3" ] && return 0
		sleep 1
	done
	fail "$4: identity $2 reads $(status_of "$1" "$2"), want $3"
}

say "east: first start, issue two certificates and revoke one"
start east
EAST_PID=$!
wait_ready east "$EAST_HTTP" "$EAST_PID"
TOKEN="$(token east --claimed)"
TENANT="$(grep -oE '[0-9a-f-]{36}' "$ROOT/east.token.err" | head -1)"
EAST_TOKEN="$TOKEN"
OWNER="$(api "$EAST_HTTP" POST /api/v1/owners '{"kind":"workload","name":"payments"}' | jq -r .id)"
PAY="$(issue "$EAST_HTTP" pay.east.test)"
LEDGER="$(issue "$EAST_HTTP" ledger.east.test)"
wait_status "$EAST_HTTP" "$PAY" issued "east issuance"
wait_status "$EAST_HTTP" "$LEDGER" issued "east issuance"
api "$EAST_HTTP" POST "/api/v1/identities/$LEDGER/transitions" '{"to":"revoked","reason":"superseded"}' >/dev/null

wait_import() { # $1 = west log lines before, $2 = what
	for _ in $(seq 1 90); do
		tail -n "+$1" "$ROOT/west.log" | grep -q 'federation peer import applied' && return 0
		grep -q 'federation peer import is stalled' "$ROOT/west.log" && fail "$2: the import stalled"
		kill -0 "$WEST_PID" 2>/dev/null || fail "$2: west stopped"
		sleep 1
	done
	fail "$2: west imported nothing within 90 s"
}

say "west: blank passive installation imports east"
start west
WEST_PID=$!
wait_ready west "$WEST_HTTP" "$WEST_PID"
wait_import 1 "first import"
sleep 3
TOKEN="$(token west --tenant "$TENANT")"
wait_status "$WEST_HTTP" "$PAY" issued "west after the import"
wait_status "$WEST_HTTP" "$LEDGER" revoked "west after the import"

say "west: stop, let east go on, start again"
stop "$WEST_PID"
WEST_PID=""
TOKEN="$EAST_TOKEN"
LATE="$(issue "$EAST_HTTP" late.east.test)"
wait_status "$EAST_HTTP" "$LATE" issued "east while west is stopped"
BEFORE="$(($(wc -l <"$ROOT/west.log") + 1))"
start west
WEST_PID=$!
wait_ready west "$WEST_HTTP" "$WEST_PID"
wait_import "$BEFORE" "import after a stop"
TOKEN="$(token west --tenant "$TENANT")"
wait_status "$WEST_HTTP" "$LATE" issued "west after the restart"

say "east is lost: promote west and issue there"
stop "$EAST_PID"
EAST_PID=""
stop "$WEST_PID"
WEST_PID=""
write_config west "$WEST_HTTP" "$WEST_PG" "$WEST_NATS" '{"enabled": false}'
start west
WEST_PID=$!
wait_ready west "$WEST_HTTP" "$WEST_PID"
TOKEN="$(token west --tenant "$TENANT")"
wait_status "$WEST_HTTP" "$PAY" issued "promoted west"
wait_status "$WEST_HTTP" "$LEDGER" revoked "promoted west"
NEW="$(issue "$WEST_HTTP" new.west.test)"
wait_status "$WEST_HTTP" "$NEW" issued "issuance in promoted west"
COUNT="$(api "$WEST_HTTP" GET '/api/v1/certificates?limit=100' | jq '.items | length')"
[ "$COUNT" -ge 4 ] || fail "promoted west lists $COUNT certificates, want the three of east and its own"

say "PASS: import, restart, promotion and issuance"
