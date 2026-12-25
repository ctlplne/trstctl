#!/usr/bin/env bash
# restore-rehearsal.sh — OPS-RESTORE-001: prove the shipped binary's full DR
# story end-to-end, every run:
#
#   populated instance A ──--full-backup-dir──▶ artifact dir
#        │                                          │
#        ▼                                          ▼
#   (stopped)                fresh instance B ◀──--full-restore-dir
#                                     │
#                                     ▼
#                    boots healthy, old data readable, NEW issuance works
#
# and the control: a deliberately CORRUPTED backup must make the restore fail
# closed (non-zero) rather than boot a silently-wrong control plane.
#
# Self-contained: digest-pinned external PostgreSQL + NATS containers, TLS
# disabled on loopback (rehearsal only). Full DR intentionally rejects bundled
# datastores because their process lifecycle is owned by the control plane.
# Requires: go toolchain, Docker, curl, jq, python3.
set -euo pipefail

say() { printf '>> restore-rehearsal: %s\n' "$*"; }
fail() { printf '::error::restore-rehearsal: %s\n' "$*" >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/trstctl-restore-rehearsal.XXXXXX")"
SERVER_PID=""
INFRA_IDS=""
cleanup() {
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
	[ -n "$SERVER_PID" ] && wait "$SERVER_PID" 2>/dev/null || true
	for id in $INFRA_IDS; do docker rm -f -v "$id" >/dev/null 2>&1 || true; done
	rm -rf "$ROOT"
}
trap cleanup EXIT

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }

BIN_DIR="$ROOT/bin"
mkdir -p "$BIN_DIR"
if [ -n "${TRSTCTL_REHEARSAL_BIN:-}" ]; then
	cp "$TRSTCTL_REHEARSAL_BIN/trstctl" "$TRSTCTL_REHEARSAL_BIN/trstctl-signer" "$BIN_DIR/"
else
	say "building shipped binaries"
	(cd "$REPO_ROOT" && go build -o "$BIN_DIR/trstctl" ./cmd/trstctl && go build -o "$BIN_DIR/trstctl-signer" ./cmd/trstctl-signer)
fi
BIN="$BIN_DIR/trstctl"

command -v docker >/dev/null 2>&1 || fail "Docker is required for fresh external PostgreSQL/NATS datastores"
POSTGRES_IMAGE="trstctl-postgres-hardened:local"
NATS_IMAGE="trstctl-nats-hardened:local"
POSTGRES_PASSWORD="trstctl-dr-rehearsal-password"

say "building digest-pinned hardened PostgreSQL runtime"
docker build -f "$REPO_ROOT/deploy/docker/Dockerfile.postgres" -t "$POSTGRES_IMAGE" "$REPO_ROOT"
say "building NATS from the same pinned dependency graph as embedded mode"
docker build -f "$REPO_ROOT/deploy/docker/Dockerfile.nats" -t "$NATS_IMAGE" "$REPO_ROOT"

wait_postgres() { # $1 = container id, $2 = published host port
	local id="$1" host_port="$2"
	# Probe the SAME published port token create uses. The container's internal
	# pg_isready can report the temporary init server just before PostgreSQL
	# restarts, while host connections are still reset. Two successful protocol
	# handshakes a second apart establish a stable external listener.
	if python3 "$REPO_ROOT/scripts/ci/restore_postgres_ready.py" "$host_port"; then return 0; fi
	docker logs "$id" >&2 || true
	fail "external PostgreSQL did not become ready on host port $host_port"
}

wait_tcp() { # $1 = loopback port, $2 = label
	local port="$1" label="$2"
	for _ in $(seq 1 60); do
		if python3 - "$port" <<'PY'
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5):
        pass
except OSError:
    raise SystemExit(1)
PY
		then return 0; fi
		sleep 1
	done
	fail "$label did not become ready on 127.0.0.1:$port"
}

start_infra() { # $1 = PostgreSQL loopback port, $2 = NATS loopback port
	local pgport="$1" natsport="$2" pgid natsid
	pgid="$(docker run -d --rm \
		--user postgres \
		-e "POSTGRES_PASSWORD=$POSTGRES_PASSWORD" \
		-p "127.0.0.1:$pgport:5432" "$POSTGRES_IMAGE")" \
		|| fail "start external PostgreSQL container"
	INFRA_IDS="$INFRA_IDS $pgid"
	POSTGRES_ID="$pgid"
	natsid="$(docker run -d --rm \
		-p "127.0.0.1:$natsport:4222" "$NATS_IMAGE" -js -sd /data)" \
		|| fail "start external NATS container"
	INFRA_IDS="$INFRA_IDS $natsid"
	wait_postgres "$pgid" "$pgport"
	wait_tcp "$natsport" "external NATS"
}

write_config() { # $1 = instance dir, $2 = server port, $3 = pg port, $4 = NATS port
	local dir="$1" port="$2" pgport="$3" natsport="$4"
	mkdir -p "$dir"
	cat > "$dir/config.json" <<EOF
{
  "server": {"addr": "127.0.0.1:$port", "tls": {"mode": "disabled", "allow_plaintext_dev": true}},
  "postgres": {"mode": "external", "dsn": "postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:$pgport/postgres?sslmode=disable"},
  "nats": {"mode": "external", "url": "nats://127.0.0.1:$natsport", "replicas": 1, "allow_single_replica": true, "allow_plaintext_dev": true},
  "migrate": {"auto": true},
  "rate_limit": {"enabled": false},
  "telemetry": {"enabled": false},
  "audit": {"signing_key_file": "$dir/audit-signing-key.pem"},
  "secrets": {"enable_api": true, "kek_file": "$dir/secrets-kek.bin"},
  "signer": {"socket": "$dir/signer.sock", "key_store_dir": "$dir/signer-keys", "auth_secret_file": "$dir/signer-auth.bin", "allow_insecure_dev_nonlinux": true},
  "ca": {"cert_file": "$dir/issuing-ca.pem"}
}
EOF
	printf '%s' "$dir/config.json"
}

run_bin() { # $1 = config file, rest = args
	local cfg="$1"; shift
	env TRSTCTL_CONFIG_FILE="$cfg" "$BIN" "$@"
}

start_server() { # $1 = config file, $2 = log file
	env TRSTCTL_CONFIG_FILE="$1" "$BIN" >"$2" 2>&1 &
	SERVER_PID=$!
}

wait_ready() { # $1 = base url, $2 = log file
	for _ in $(seq 1 120); do
		if curl -fsS -o /dev/null "$1/readyz" 2>/dev/null; then return 0; fi
		if ! kill -0 "$SERVER_PID" 2>/dev/null; then
			tail -40 "$2" >&2 || true
			fail "control plane exited before becoming ready"
		fi
		sleep 1
	done
	tail -40 "$2" >&2 || true
	fail "control plane did not become ready within 120s"
}

stop_server() {
	kill "$SERVER_PID" 2>/dev/null || true
	wait "$SERVER_PID" 2>/dev/null || true
	SERVER_PID=""
}

# check_verdict_trust_flow covers both ways the signer comes to trust the control
# plane's AGID verdict key, on the instance's own first boot:
#   1. signer.auto_trust=off keeps the original refusal: the control plane
#      exports only the public half and fails closed, because its signer holds no
#      locally installed verdict trust. The signer RPC never installs trust.
#   2. The default (auto, child topology): the next start has the control plane
#      run the signer's own one-shot command, log that it did, and come up.
# The caller then boots the instance normally; wait_ready proves the automatic path.
check_verdict_trust_flow() { # $1 = instance dir, $2 = config, $3 = log
	local dir="$1" cfg="$2" log="$3"
	local public="$dir/signer-keys/agid-control-plane/reachability-verdict-v1.pub"
	local floor="$dir/signer-keys/agid-reach-verdict-keys/agentid-reach-verdict.der"
	if [ ! -s "$public" ] || [ ! -s "$floor" ]; then
		env TRSTCTL_SIGNER_AUTO_TRUST=off TRSTCTL_CONFIG_FILE="$cfg" "$BIN" >"$log" 2>&1 &
		SERVER_PID=$!
		for _ in $(seq 1 120); do
			if [ -s "$public" ] && ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
			if ! kill -0 "$SERVER_PID" 2>/dev/null; then
				tail -40 "$log" >&2 || true
				fail "control plane exited without exporting the AGID verdict public key"
			fi
			sleep 1
		done
		if ! grep -q 'AGID verdict key must be provisioned locally' "$log"; then
			tail -40 "$log" >&2 || true
			fail "first boot with signer.auto_trust=off did not fail closed on missing signer-local verdict trust"
		fi
		stop_server
		[ -s "$public" ] || fail "control plane did not export the AGID verdict public key"
		[ ! -s "$floor" ] || fail "signer.auto_trust=off still installed verdict trust"
	fi
}

# assert_verdict_trust_auto checks, after a normal (auto) boot became ready, that
# the signer holds trust for the exported verdict key and that the control plane
# said it provisioned it itself.
assert_verdict_trust_auto() { # $1 = instance dir, $2 = log, $3 = whether the log must show the provisioning
	local dir="$1" log="$2" must_log="$3"
	[ -s "$dir/signer-keys/agid-reach-verdict-keys/agentid-reach-verdict.der" ] \
		|| fail "automatic first-boot signer trust did not install the verdict key floor"
	if [ "$must_log" = yes ] && ! grep -q 'signer trust provisioned automatically' "$log"; then
		tail -40 "$log" >&2 || true
		fail "control plane did not report provisioning signer trust automatically"
	fi
}

post() { # $1 = base, $2 = token, $3 = idem key, $4 = path, $5 = body
	# A refused call fails with its problem detail on stderr (not a bare status
	# code, nor lost in a jq pipe). 503 is the control plane's bounded
	# backpressure ("retry"): the same idempotent request is retried a few times.
	local out status attempt
	for attempt in 1 2 3 4 5; do
		out="$(curl -sS -w '\n%{http_code}' -H "Authorization: Bearer $2" -H "Idempotency-Key: $3" \
			-H "Content-Type: application/json" -XPOST "$1$4" -d "$5")" ||
			{ printf 'POST %s: transport error\n' "$4" >&2; return 22; }
		status="${out##*$'\n'}"
		out="${out%$'\n'*}"
		if [ "$status" = 503 ] && [ "$attempt" -lt 5 ]; then
			sleep 2
			continue
		fi
		if [ "${status:0:1}" != 2 ]; then
			printf 'POST %s refused (%s): %s\n' "$4" "$status" "$out" >&2
			return 22
		fi
		printf '%s' "$out"
		return 0
	done
}

# issue_body prints an issue transition carrying a fresh P-256 CSR for $1. A
# bootstrapped tenant starts with control-plane key generation off, so an
# issuance names the key it certifies (subject_csr_pem); the key stays here.
issue_body() { # $1 = common name
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$ROOT/$1.key" -subj "/CN=$1" -addext "subjectAltName=DNS:$1" 2>/dev/null |
		jq -Rs '{to: "issued", subject_csr_pem: .}'
}

# ---------------------------------------------------------------- instance A
A_PORT="$(free_port)"; A_PG="$(free_port)"; A_NATS="$(free_port)"
start_infra "$A_PG" "$A_NATS"
A_PG_ID="$POSTGRES_ID"
A_CFG="$(write_config "$ROOT/a" "$A_PORT" "$A_PG" "$A_NATS")"
A_URL="http://127.0.0.1:$A_PORT"
TENANT="00000000-0000-4000-8000-0000000d0d01"

say "instance A: first-run bootstrap token"
TOKEN="$(run_bin "$A_CFG" token create --tenant "$TENANT" --tenant-name "DR rehearsal" \
	--subject rehearsal-operator \
	--scopes owners:read,owners:write,issuers:read,issuers:write,identities:read,identities:write,certs:read,certs:request,certs:issue \
	| tail -1)"
[ -n "$TOKEN" ] || fail "token create produced nothing"

dr_secret_account() {
	run_bin "$A_CFG" token create --tenant "$TENANT" --subject "$1" --scopes "$2" --expires-in 1h | tail -1
}
PROJECT_OPERATOR="$(dr_secret_account dr-project-operator access:write,secrets:read,secrets:write)"
SECRET_MEMBER="$(dr_secret_account dr-secret-member secrets:read,secrets:write)"
SECRET_OUTSIDER="$(dr_secret_account dr-secret-outsider secrets:read,secrets:write)"
secret_access() {
	DR_PROJECT_OPERATOR="$PROJECT_OPERATOR" DR_SECRET_MEMBER="$SECRET_MEMBER" DR_SECRET_OUTSIDER="$SECRET_OUTSIDER" \
		python3 "$REPO_ROOT/scripts/ci/restore_secret_access.py" "$1" "$2" "$ROOT/secret-digest"
}

say "instance A: boot + seed (owner -> issuer -> identity -> issued cert)"
check_verdict_trust_flow "$ROOT/a" "$A_CFG" "$ROOT/a-first-boot.log"
start_server "$A_CFG" "$ROOT/a.log"
wait_ready "$A_URL" "$ROOT/a.log"
assert_verdict_trust_auto "$ROOT/a" "$ROOT/a.log" yes
secret_access seed "$A_URL"

OWNER="$(post "$A_URL" "$TOKEN" rehearsal-owner /api/v1/owners '{"kind":"workload","name":"dr-rehearsal"}' | jq -r .id)"
[ -n "$OWNER" ] && [ "$OWNER" != "null" ] || fail "owner create failed"
ISSUER="$(post "$A_URL" "$TOKEN" rehearsal-issuer /api/v1/issuers \
	'{"kind":"x509_ca","name":"dr-ca","chain":["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"]}' | jq -r .id)"
[ -n "$ISSUER" ] && [ "$ISSUER" != "null" ] || fail "issuer create failed"
IDENT="$(post "$A_URL" "$TOKEN" rehearsal-ident /api/v1/identities \
	"{\"kind\":\"x509_certificate\",\"name\":\"dr-rehearsal.example\",\"owner_id\":\"$OWNER\",\"issuer_id\":\"$ISSUER\"}" | jq -r .id)"
[ -n "$IDENT" ] && [ "$IDENT" != "null" ] || fail "identity create failed"
post "$A_URL" "$TOKEN" rehearsal-issue "/api/v1/identities/$IDENT/transitions" "$(issue_body dr-rehearsal.example)" >/dev/null || fail "issue transition failed"
CERTS=0
for _ in $(seq 1 30); do
	CERTS="$(curl -fsS -H "Authorization: Bearer $TOKEN" "$A_URL/api/v1/certificates" | jq '[.items[]? | select((.subject // "") | contains("dr-rehearsal.example"))] | length')"
	[ "${CERTS:-0}" -ge 1 ] && break
	sleep 1
done
[ "${CERTS:-0}" -ge 1 ] || fail "instance A minted no certificate within SLA"
say "instance A seeded (owner=$OWNER cert(s)=$CERTS)"
if ! python3 "$REPO_ROOT/scripts/ci/wait_outbox_terminal.py" "$A_PG_ID" "$TENANT" ca.issue; then
	# Say what the delivery was waiting on: the row's closed error class and
	# the server's own warnings. Neither carries payloads or credentials.
	docker exec "$A_PG_ID" psql -XAt -U postgres -d postgres -c \
		"SELECT destination, status, attempts, coalesce(last_error,''), cardinality(receiver_pending_ids), next_attempt_at - now(), coalesce(worker_id,''), lease_until, receiver_pending_ids FROM outbox WHERE tenant_id='$TENANT' ORDER BY id" >&2 || true
	# The server logs JSON by default: match its "level" field as well as the
	# text-handler spellings, or this prints nothing and hides the cause.
	grep -E '"level":"(WARN|ERROR)"|level=(WARN|ERROR)| WARN | ERROR ' "$ROOT/a.log" | cut -c1-600 | tail -40 >&2 || true
	# A delivered row that still holds a receiver token had an earlier attempt
	# that neither completed nor failed visibly (attempts>1, no warning above).
	# Print the server's non-request lines so that attempt shows, and the size of
	# the log so an empty answer is distinguishable from an unwritten log.
	printf 'a.log: %s bytes; non-request lines follow\n' "$(wc -c < "$ROOT/a.log")" >&2
	grep -v '"msg":"http_request"' "$ROOT/a.log" | cut -c1-400 | tail -60 >&2 || true
	fail "instance A CA delivery did not settle before shutdown"
fi
stop_server

# ---------------------------------------------------------------- backup
BACKUP="$ROOT/backup"
KEYFILE="$ROOT/backup.key"
head -c 32 /dev/urandom > "$KEYFILE"
say "full backup from A"
run_bin "$A_CFG" --full-backup-dir "$BACKUP" --backup-encryption-key-file "$KEYFILE" \
	|| fail "--full-backup-dir failed"
[ -d "$BACKUP" ] || fail "backup directory was not created"

# ---------------------------------------------------------------- restore -> B
B_PORT="$(free_port)"; B_PG="$(free_port)"; B_NATS="$(free_port)"
start_infra "$B_PG" "$B_NATS"
B_CFG="$(write_config "$ROOT/b" "$B_PORT" "$B_PG" "$B_NATS")"
B_URL="http://127.0.0.1:$B_PORT"
say "restore independently-held deployment KEK into instance B"
[ -s "$ROOT/a/secrets-kek.bin" ] || fail "instance A deployment KEK is missing"
install -m 0600 "$ROOT/a/secrets-kek.bin" "$ROOT/b/secrets-kek.bin"
say "full restore into fresh instance B"
run_bin "$B_CFG" --full-restore-dir "$BACKUP" --backup-encryption-key-file "$KEYFILE" \
	|| fail "--full-restore-dir failed on a GOOD backup"

say "instance B: boot + verify restored data + NEW issuance"
# B has no hand-provisioned trust either: the restored key store and the default
# auto trust must bring it up. (Whether the restore already carried the trust
# decides if the log line is present, so only the installed floor is asserted.)
start_server "$B_CFG" "$ROOT/b.log"
wait_ready "$B_URL" "$ROOT/b.log"
assert_verdict_trust_auto "$ROOT/b" "$ROOT/b.log" no
secret_access verify "$B_URL"
curl -fsS -H "Authorization: Bearer $TOKEN" "$B_URL/api/v1/owners/$OWNER" >/dev/null \
	|| fail "restored instance cannot read back owner $OWNER"
RESTORED_CERTS="$(curl -fsS -H "Authorization: Bearer $TOKEN" "$B_URL/api/v1/certificates" | jq '[.items[]? | select((.subject // "") | contains("dr-rehearsal.example"))] | length')"
[ "${RESTORED_CERTS:-0}" -ge 1 ] || fail "restored instance lost the issued certificate"
IDENT2="$(post "$B_URL" "$TOKEN" rehearsal-ident2 /api/v1/identities \
	"{\"kind\":\"x509_certificate\",\"name\":\"dr-rehearsal-post-restore.example\",\"owner_id\":\"$OWNER\",\"issuer_id\":\"$ISSUER\"}" | jq -r .id)"
[ -n "$IDENT2" ] && [ "$IDENT2" != "null" ] || fail "restored instance cannot create a new identity"
post "$B_URL" "$TOKEN" rehearsal-issue2 "/api/v1/identities/$IDENT2/transitions" "$(issue_body dr-rehearsal-post-restore.example)" >/dev/null \
	|| fail "restored instance cannot issue"
NEW_CERTS=0
for _ in $(seq 1 30); do
	NEW_CERTS="$(curl -fsS -H "Authorization: Bearer $TOKEN" "$B_URL/api/v1/certificates" | jq '[.items[]? | select((.subject // "") | contains("dr-rehearsal-post-restore.example"))] | length')"
	[ "${NEW_CERTS:-0}" -ge 1 ] && break
	sleep 1
done
[ "${NEW_CERTS:-0}" -ge 1 ] || fail "restored instance minted no NEW certificate within SLA"
say "instance B serves restored data and new issuance"
stop_server

# ------------------------------------------------- control: corrupted backup
say "control: a corrupted backup must fail the restore"
CORRUPT="$ROOT/backup-corrupt"
cp -r "$BACKUP" "$CORRUPT"
# Damage a known required artifact. A random file might be an optional
# attachment or the manifest itself, which would exercise a different check.
TARGET="$CORRUPT/events.jsonl.enc"
[ -s "$TARGET" ] || fail "missing required event log in the backup copy"
python3 - "$TARGET" <<'EOF'
import sys
path = sys.argv[1]
with open(path, "r+b") as f:
    f.seek(32)
    chunk = bytearray(f.read(64))
    if len(chunk) != 64:
        raise SystemExit("required event log too short for the corruption control")
    for i in range(len(chunk)):
        chunk[i] ^= 0xA5
    f.seek(32)
    f.write(chunk)
EOF
C_PORT="$(free_port)"; C_PG="$(free_port)"; C_NATS="$(free_port)"
start_infra "$C_PG" "$C_NATS"
C_CFG="$(write_config "$ROOT/c" "$C_PORT" "$C_PG" "$C_NATS")"
install -m 0600 "$ROOT/a/secrets-kek.bin" "$ROOT/c/secrets-kek.bin"
if run_bin "$C_CFG" --full-restore-dir "$CORRUPT" --backup-encryption-key-file "$KEYFILE" >"$ROOT/c.log" 2>&1; then
	fail "corrupted backup was ACCEPTED by --full-restore-dir"
else
	status=$?
fi
# A missing prerequisite or a process crash would also exit nonzero. Only
# accept the same integrity check that examined the intact copy for B.
if [ "$status" -ne 1 ] || ! grep -Fxq 'trstctl: full restore: full restore artifact set did not verify' "$ROOT/c.log"; then
	fail "restore exited with status $status without the expected artifact integrity refusal"
fi
say "corrupted backup rejected (restore failed closed)"

say "OK — backup -> fresh-binary restore -> boot -> issue -> verify, and the corrupted control failed closed"
