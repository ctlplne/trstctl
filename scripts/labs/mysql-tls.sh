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
container=$(docker run --rm -d --pull=never --network none --label trstctl.lab=mysql-tls \
  --add-host db.example.test:127.0.0.1 --cap-add IPC_LOCK --ulimit memlock=-1:-1 \
  --tmpfs /var/lib/mysql:rw,mode=0700,size=512m --tmpfs /proof:rw,exec,mode=0700,size=350m \
  --entrypoint /usr/bin/sleep "$image" infinity)
docker exec -i "$container" sh -s <<'SETUP'
set -eu
umask 077
cd /proof
mkdir -p live
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=trstctl local database test root' -keyout ca.key -out ca.crt >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:db.example.test' > leaf.ext
for name in initial first renewal1 renewal2; do
  openssl req -newkey rsa:2048 -nodes -subj '/CN=db.example.test' -keyout "$name.key" -out "$name.csr" >/dev/null 2>&1
  openssl x509 -req -days 2 -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -extfile leaf.ext -out "$name.crt" >/dev/null 2>&1
done
rm -f ca.key
cp initial.crt live/server.crt
cp initial.key live/server.key
chown -R mysql:mysql /proof /var/lib/mysql /var/run/mysqld
chmod 700 /proof /proof/live /var/lib/mysql
mysqld --initialize-insecure --user=mysql --datadir=/var/lib/mysql >/proof/init.log 2>&1
mysqld --user=mysql --datadir=/var/lib/mysql --socket=/var/run/mysqld/mysqld.sock --bind-address=127.0.0.1 --ssl-ca=/proof/ca.crt --ssl-cert=/proof/live/server.crt --ssl-key=/proof/live/server.key --require-secure-transport=ON --log-error=/proof/mysqld.log --daemonize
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
SETUP
docker exec -i "$container" sh -c 'cat > /proof/relay.test && chmod 0755 /proof/relay.test' < "$work/relay.test"
docker exec "$container" mysqld --version
docker exec --user mysql "$container" /proof/relay.test -test.v -test.run '^TestMySQLNativeRenewalAndRollback$' -test.timeout=90s
