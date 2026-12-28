#!/bin/sh
# Starts PostgreSQL as the primary, or, on an empty standby, copies the primary
# first. TLS files are copied to a folder that the postgres account owns.
set -eu
install -d -o postgres -g postgres -m 0700 /var/lib/postgresql/tls "$PGDATA"
install -o postgres -g postgres -m 0600 /run/secrets/postgres.key /var/lib/postgresql/tls/server.key
install -o postgres -g postgres -m 0644 /run/secrets/postgres.crt /var/lib/postgresql/tls/server.crt
install -o postgres -g postgres -m 0644 /run/secrets/ca.pem /var/lib/postgresql/tls/ca.pem
# The first start creates the accounts as the postgres user, which cannot read the secrets.
install -o postgres -g postgres -m 0600 /run/secrets/db-password /run/secrets/replication-password /var/lib/postgresql/tls/
if [ -n "${PRIMARY_HOST:-}" ] && [ ! -s "$PGDATA/PG_VERSION" ]; then
  export PGPASSWORD="$(cat /run/secrets/replication-password)"
  until pg_isready -h "$PRIMARY_HOST" -U replicator >/dev/null 2>&1; do sleep 2; done
  # -R writes the standby settings, with this standby's name for synchronous commits.
  gosu_bin="$(command -v su-exec || command -v gosu)"
  "$gosu_bin" postgres pg_basebackup -D "$PGDATA" -R -X stream \
    -d "host=$PRIMARY_HOST user=replicator password=$PGPASSWORD sslmode=verify-full sslrootcert=/var/lib/postgresql/tls/ca.pem application_name=standby"
  unset PGPASSWORD
fi
install -m 0755 /usr/local/lib/trstctl/postgres-init.sh /docker-entrypoint-initdb.d/10-trstctl.sh
exec docker-entrypoint.sh postgres \
  -c ssl=on -c ssl_cert_file=/var/lib/postgresql/tls/server.crt -c ssl_key_file=/var/lib/postgresql/tls/server.key \
  -c max_connections=200 -c wal_keep_size=1GB -c hot_standby=on
