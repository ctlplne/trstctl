#!/bin/sh
# The first start of the primary: the application and replication accounts, and
# TLS with a password for every connection from the network.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v app="$(cat /var/lib/postgresql/tls/db-password)" -v repl="$(cat /var/lib/postgresql/tls/replication-password)" <<'SQL'
-- trstctl is not a superuser. It needs BYPASSRLS for its own upkeep across organizations; every
-- request of one organization runs as trstctl_app, which row level security binds.
CREATE ROLE trstctl LOGIN CREATEROLE BYPASSRLS PASSWORD :'app';
CREATE ROLE trstctl_app NOLOGIN;
GRANT trstctl_app TO trstctl WITH ADMIN OPTION;
CREATE ROLE replicator LOGIN REPLICATION PASSWORD :'repl';
CREATE DATABASE trstctl OWNER trstctl;
SQL
cat > "$PGDATA/pg_hba.conf" <<'HBA'
local   all             all                 trust
hostssl all             all   0.0.0.0/0     scram-sha-256
hostssl replication     replicator 0.0.0.0/0 scram-sha-256
HBA
