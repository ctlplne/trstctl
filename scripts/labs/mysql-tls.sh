#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Run from the checkout. Only the immutable, locally cached fixture image is used.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
image=mysql@sha256:d36d39a64cd12a5c1cc9e6aa2bfb5f8d4c81a2f6586e0a04a9ae13939db02209
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
case "$arch" in arm64|amd64) ;; *) echo "Unsupported MySQL image architecture: $arch" >&2; exit 1 ;; esac
work=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then docker stop --time 3 "$container" >/dev/null; fi
  rm -f "$work/relay.test"
  rmdir "$work"
}
trap cleanup EXIT
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -tags=trstctl_mysql_lab -c -o "$work/relay.test" ./internal/agent/relay
start_mysql() {
  docker exec --user mysql "$container" mysqld --datadir=/var/lib/mysql \
    --socket=/var/run/mysqld/mysqld.sock --bind-address=127.0.0.1 \
    --ssl-ca=/proof/server-trust.pem --ssl-cert=/proof/live/server.crt --ssl-key=/proof/live/server.key \
    --require-secure-transport=ON --pid-file=/proof/mysql.pid --log-error=/proof/mysqld.log --daemonize
}

restart_mysql() {
  docker exec -i --user mysql "$container" sh -es <<'STOP'
pid=$(cat /proof/mysql.pid)
case "$pid" in ""|*[!0-9]*) exit 1 ;; esac
test "$pid" -gt 1
test "$(cat "/proc/$pid/comm")" = mysqld
kill -TERM "$pid"
attempt=0
while [ -e /proof/mysql.pid ]; do
  attempt=$((attempt+1))
  test "$attempt" -lt 60 || exit 1
  sleep 1
done
STOP
  start_mysql
}

start_database() {
  container=$(docker run --rm -d --pull=never --network none --label trstctl.lab=mysql-tls \
    --add-host db.example.test:127.0.0.1 --cap-add IPC_LOCK --ulimit memlock=-1:-1 \
    --tmpfs /var/lib/mysql:rw,mode=0700,size=512m --tmpfs /proof:rw,exec,mode=0700,size=350m \
    --entrypoint /usr/bin/sleep "$image" infinity)
  docker exec -i "$container" sh -s -- "$1" <<'SETUP'
set -eu
umask 077
cd /proof
mkdir -p live
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=trstctl local database test root' -keyout ca.key -out ca.crt >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:db.example.test' > leaf.ext
if [ "$1" = transition ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=previous lab issuer' -keyout previous.key -out previous.crt >/dev/null 2>&1
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=unrelated lab issuer' -keyout other.key -out other.crt >/dev/null 2>&1
  cp previous.crt server-trust.pem
else
  cp ca.crt server-trust.pem
fi
for name in initial first renewal1 renewal2; do
  issuer=ca
  if [ "$1" = transition ] && [ "$name" = initial ]; then issuer=previous; fi
  openssl req -newkey rsa:2048 -nodes -subj '/CN=db.example.test' -keyout "$name.key" -out "$name.csr" >/dev/null 2>&1
  openssl x509 -req -days 2 -in "$name.csr" -CA "$issuer.crt" -CAkey "$issuer.key" -CAcreateserial -extfile leaf.ext -out "$name.crt" >/dev/null 2>&1
done
rm -f ca.key previous.key other.key
cat > host.json <<'PROFILE'
{
  "allowed_roots": ["/proof/live"],
  "certificate_trust": {
    "pinned_roots_file": "/proof/ca.crt",
    "allowed_dns_names": ["db.example.test"]
  },
  "actions": [{
    "logical_name": "mysql-tls-reload",
    "logical_args": [],
    "command": "/usr/bin/mysql",
    "args": [
      "--defaults-file=/proof/client.cnf",
      "--protocol=SOCKET",
      "--socket=/var/run/mysqld/mysqld.sock",
      "--execute=ALTER INSTANCE RELOAD TLS"
    ],
    "pass_args": false,
    "timeout_seconds": 15
  }]
}
PROFILE
cp initial.crt live/server.crt
cp initial.key live/server.key
chown -R mysql:mysql /proof /var/lib/mysql /var/run/mysqld
chmod 700 /proof /proof/live /var/lib/mysql
mysqld --initialize-insecure --user=mysql --datadir=/var/lib/mysql >/proof/init.log 2>&1
SETUP
  start_mysql
  docker exec -i "$container" sh -es <<'ACCOUNTS'
umask 077
attempt=0
until mysql --user=root --socket=/var/run/mysqld/mysqld.sock --execute='SELECT 1' >/dev/null 2>&1; do
  attempt=$((attempt+1))
  test "$attempt" -lt 60 || exit 2
  sleep 1
done
reload_password=$(openssl rand -hex 24)
root_password=$(openssl rand -hex 28)
printf "CREATE USER 'trstctl_reload'@'localhost' IDENTIFIED BY '%s'; GRANT CONNECTION_ADMIN ON *.* TO 'trstctl_reload'@'localhost'; CREATE USER 'trstctl_reload'@'127.0.0.1' IDENTIFIED BY '%s' REQUIRE SSL; ALTER USER 'root'@'localhost' IDENTIFIED BY '%s';\n" "$reload_password" "$reload_password" "$root_password" | mysql --user=root --socket=/var/run/mysqld/mysqld.sock
printf '[client]\nuser=trstctl_reload\npassword=%s\n' "$reload_password" > /proof/client.cnf
chown mysql:mysql /proof/client.cnf
ACCOUNTS
  docker exec -i "$container" sh -c 'cat > /proof/relay.test && chmod 0755 /proof/relay.test' < "$work/relay.test"
  docker exec "$container" mysqld --version
}

run_case() {
  local name="$1" result
  result=$(docker exec --user mysql "$container" /proof/relay.test -test.v -test.run "^$name\$" -test.timeout=90s) || {
    printf '%s\n' "$result" >&2
    return 1
  }
  printf '%s\n' "$result"
  grep -Fq -- "--- PASS: $name (" <<<"$result"
}

check_previous() {
  local result
  result=$(docker exec --user mysql "$container" mysql --defaults-file=/proof/client.cnf \
    --protocol=TCP --host=db.example.test --ssl-mode=VERIFY_IDENTITY --ssl-ca=/proof/previous.crt \
    --batch --skip-column-names --execute='SELECT 37')
  test "$result" = 37
  echo 'Previous server identity and SQL verified on a fresh connection'
}

start_database steady
run_case TestMySQLNativeRenewalAndRollback
docker stop --time 3 "$container" >/dev/null
container=

# A separate, clean database starts with only the previous CA. Only this lab
# changes the server's trust file. The agent has a distinct, pinned roots file.
start_database transition
check_previous
docker exec --user mysql "$container" mysql --defaults-file=/proof/client.cnf \
  --protocol=SOCKET --socket=/var/run/mysqld/mysqld.sock --batch \
  --execute="SELECT @@GLOBAL.ssl_ca, @@GLOBAL.ssl_capath, @@GLOBAL.ssl_cert, @@GLOBAL.ssl_key; SHOW GLOBAL STATUS LIKE 'Current_tls_%';"
docker exec -i --user mysql "$container" sh -es <<'PREVIOUS'
cd /proof
openssl verify -verify_hostname db.example.test -CAfile server-trust.pem live/server.crt
if openssl verify -verify_hostname db.example.test -CAfile server-trust.pem first.crt >verify.log 2>&1; then
  echo 'Previous issuer accepted incoming certificate unexpectedly' >&2
  exit 1
fi
grep -Eq 'error 20 at 0 depth lookup|error 21 at 0 depth lookup' verify.log
PREVIOUS
run_case TestMySQLNativeIssuerChangeRefusal
check_previous
restart_mysql
check_previous

# Now neither the replacement nor the recovery reload can use this issuer.
docker exec --user mysql "$container" cp /proof/other.crt /proof/server-trust.pem
run_case TestMySQLNativeRecoveryReloadFailure
check_previous

docker exec -i --user mysql "$container" sh -es <<'OVERLAP'
cd /proof
umask 077
cat previous.crt ca.crt > server-trust.new
openssl verify -verify_hostname db.example.test -CAfile server-trust.new live/server.crt first.crt renewal1.crt renewal2.crt
mv server-trust.new server-trust.pem
OVERLAP
run_case TestMySQLNativeRenewalAndRollback

restart_mysql
run_case TestMySQLNativeRestoredListenerAfterRestart
