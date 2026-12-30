# Configuration

trstctl resolves its configuration from, in increasing precedence: built-in
defaults, an optional settings file in YAML or JSON (`TRSTCTL_CONFIG_FILE`), and
environment variables. The configuration is validated on boot — a bad combination
**fails fast** rather than starting half-configured.

Inspect the effective configuration at any time (credentials are redacted):

```bash
trstctl -check-config
```

A name in the settings file that is not a setting of this release has no effect.
The check, the server's log at its start and the error of a refused configuration
list each one, with the setting that was probably meant. It does not stop the start,
because the file may be written for a newer release than the one that runs after a
[rollback](runbooks/upgrade-rollback.md).

An environment variable that starts with `TRSTCTL_` and that no trstctl program reads
has no effect either. The check and the server's log at its start name each one, with the
closest name that a program does read, if any is close. The agent, the CLI, the signer,
the installer and the Helm chart count as programs, so their variables are not named
here. A name that the settings file or another variable's value mentions is left alone,
since a setting may name the variable that holds a secret, and so are the variables that
Kubernetes makes for a Service called `trstctl` (`TRSTCTL_SERVICE_HOST` and the like).
It is a warning, never a refusal.

### What needs a restart

The environment variables and settings-file values on this page are read when the
control plane starts. Change one, then restart the control plane, and on every replica.
This includes the protocol settings (`protocols.*`: which protocols run, CMP trust and
renewal paths, SCEP and EST listeners, ACME validation and EAB keys), the agent
channel, notification channels, `ca.default_profile` and `lifecycle.*` such as
`alert_before`. The one setting that is read again on its own is the CMP revocation
file `protocols.cmp_client_crl_file`, which each external enrollment reads. What you
change in the console or through the API takes effect at once: certificate profiles
and rules, owners, policies, approvals, CA authorities and MDM SCEP policies. A
profile that the server binds by name (`ca.default_profile`) is read again on each
request, so a new version of it needs no restart; binding a different name does.

Give each setting once. On startup and during `--check-config`, a repeated setting
stops configuration loading, and the error gives its location. Capitalization or a
JSON escape can still name the same setting. Operator-defined map keys such as role
names keep their case. A YAML file may hold comments; anchors and aliases are refused,
and so is a credential itself, such as `client_secret`: name the file or the stored
secret that holds it.
Use [guided source setup](features/secrets.md#dynamic-secrets-f65-and-pki-as-a-secrets-engine-f67)
to prepare a private configuration. Run `trstctl prepare-source --help` for
command options. The program leaves the current file and service unchanged.
For a manual edit, append the new source to the existing
`secret_integrations.dynamic_providers` array. Keep every earlier entry.

Before upgrading, check the existing file with the new binary as the
service account. For [dynamic sources](features/secrets.md), the offline
check also flags unfinished examples and inspects file references using the
service’s mounts. Credentials are resolved when used. Validate the running
source with a scoped credential after restart.

## Server

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_SERVER_ADDR` | `127.0.0.1:8443` | HTTPS listener. The bare binary accepts only local connections by default. Set a specific interface address and port for remote clients. Compose configures its container listener separately. |
| `TRSTCTL_REHEARSAL_COPY` | `false` | `true`: this is a restored copy that is only looked at, for [a rehearsal](disaster-recovery.md#rehearse-on-a-copy). The console is served on this computer alone, on a free port that the log names; there is no agent channel and no protocol endpoint; no schedule or delivery worker starts and nothing leaves the outbox, also at the stop; no outside system is asked, except to sign in; every page says it is a rehearsal copy; and every change is refused. In a file: `rehearsal_copy.enabled`. |
| `TRSTCTL_REHEARSAL_COPY_ADDR` | empty | Where a rehearsal copy serves the console instead of a free port on this computer. Only for a container, whose own network is separate and whose published port you bind to `127.0.0.1`. In a file: `rehearsal_copy.addr`. |
| `TRSTCTL_METRICS_TOKEN_FILE` | empty | File containing one 64-character lowercase hexadecimal scrape token, with no newline. Empty disables `/metrics`; see [observability](observability.md). |
| `TRSTCTL_SERVER_TLS_MODE` | `internal` | `internal` (self-signed), `file` (operator cert), or `disabled` (plaintext, dev only). |
| `TRSTCTL_SERVER_TLS_CERT_FILE` | — | Server certificate chain (PEM); **required** when `mode=file`. |
| `TRSTCTL_SERVER_TLS_KEY_FILE` | — | Server private key (PEM); **required** when `mode=file`. |
| `TRSTCTL_SERVER_TLS_INTERNAL_STATE_FILE` | `data/tls/internal-server.pem` | Mode-`0600` combined certificate/private-key state used only by `mode=internal`. Keep it on persistent private storage so an inspected evaluation trust pin survives restart. Never distribute this file; capture only the public certificate from the TLS endpoint. |
| `TRSTCTL_SERVER_TLS_INTERNAL_TRUST_FILE` | `data/tls/internal-server.crt` | Certificate-only PEM published by `mode=internal`. Give this file to evaluation clients that must verify the self-signed server. It contains no private key and must never point at the private state file above. |
| `TRSTCTL_SERVER_TLS_INTERNAL_NAMES` | — | Names and IP addresses, separated by commas, that the built-in certificate of `mode=internal` covers besides `localhost` and this machine's name, such as `trstctl.example.internal,10.0.0.5`. When the stored certificate lacks one, the next start renews it for the same key and says so; clients that trust a copy need the new public file. The Helm chart sets the names of its Service. In a file: `server.tls.internal_names`. |
| `TRSTCTL_SERVER_TLS_MIN_VERSION` | `1.3` | Lowest TLS version the served listener negotiates. `1.3` is the default and the only floor for a credential control plane; `1.2` is an explicit opt-in for device-enrollment fleets whose stock EST/SCEP/CMP clients cap at TLS 1.2 (cisco libest does), and offers AEAD suites only. |
| `TRSTCTL_DEV_ALLOW_PLAINTEXT` | `false` | Explicit local-dev override required when `TRSTCTL_SERVER_TLS_MODE=disabled`; `TRSTCTL_SERVER_ADDR` must also bind loopback only. |
| `TRSTCTL_SERVER_TRUSTED_PROXIES` | empty (no proxy trusted) | Comma-separated CIDRs or addresses of the load balancers or reverse proxies in front of the control plane (`server.trusted_proxies`, M1-L1). From a peer inside one, `X-Forwarded-For` names the client: the right-most address that is not itself a trusted proxy. From any other peer it is ignored. Usage networks (M1), EST's and ACME's per-client limits and OIDC sign-in limits count that client. A prefix matching every address (`0.0.0.0/0`, `::/0`) is refused. |
| `TRSTCTL_SERVER_TENANT_PRIVATE_EGRESS_CIDRS` | empty (private destinations denied) | Operator ceiling for tenant-authored `private_egress_cidrs` on discovery, CT logs and submissions, audit feeds, response integrations, certificate DER recovery, and switching watches (`server.tenant_private_egress_cidrs`). Each requested range must fit entirely inside a configured private network; startup refuses loopback ceilings. The API checks the ceiling before saving a grant, and workers check it again before a network call, including discovery follow-up actions. `egress:private` is still required. This ceiling is separate from DNS-01 and private repository clone ceilings. |
| `TRSTCTL_MANAGED_OFFERING_PROVIDER_TENANT_ID` | empty (registration disabled) | Canonical UUID of the Provider tenant allowed to create hosted tenants through `/api/v1/managed-offering/tenants` (`server.managed_offering_provider_tenant_id`). The caller also needs `provider:tenants.provision` and an enabled Provider license. |
| `TRSTCTL_CORS_ALLOWED_ORIGINS` | empty (same-origin only) | Comma-separated exact browser Origins (scheme+host+port, e.g. `https://console.example.com`) allowed to make cross-origin, credentialed requests to the API (SEC-003). Empty means same-origin only: no `Access-Control-Allow-Origin` is emitted, so a cross-origin XHR is blocked by the browser. `*` is deliberately not honored for a credentialed API. |
| `TRSTCTL_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error`. |
| `TRSTCTL_LOG_FORMAT` | `json` | `json` or `text`. |

### Transport encryption (TLS)

The control plane serves over **TLS by default** so no credential, token, or
session ever travels in cleartext.

- **`internal`** (default) — the control plane creates a self-signed certificate
  once and reloads it from `server.tls.internal_state_file` on later starts. The
  certificate covers `localhost`, `127.0.0.1`, the first-boot hostname, and the
  Compose service name `trstctl`. Existing malformed, expired, or group/world-
  readable state fails closed instead of rotating trust silently. The server
  atomically publishes the matching certificate-only PEM at
  `server.tls.internal_trust_file`; clients verify with that file instead of
  disabling TLS checks. This is suitable for evaluation and tightly controlled internal or
  air-gapped use. Public deployments must use `server.tls.mode=file` with an
  operator-provided certificate chain from your CA; do not expose the eval
  self-signed certificate to public clients.
- **`file`** — the control plane presents an operator-provided certificate and
  key. Use this in production with a certificate from your CA. A missing or
  malformed file fails fast at startup rather than falling back to plaintext.
- **`disabled`** — plaintext HTTP. **Local development only** and mechanically
  bounded: startup fails unless `TRSTCTL_DEV_ALLOW_PLAINTEXT=true` and
  `TRSTCTL_SERVER_ADDR` is loopback-only (`localhost`, `127.0.0.1`, or `::1`).
  Production TLS termination should use `server.tls.mode=file` at trstctl or a
  TLS-terminating proxy in front of a TLS-enabled trstctl listener; disabled mode
  is not the production proxy pattern.

The control-plane↔signer channel (the private keys live in a separate, isolated
process) is independent of this setting. The
**default** (single-binary `child` mode, and `external` mode with `signer.socket`)
is a **peer-authenticated Unix domain socket** — a `0600` socket in a `0700`
directory, restricted to the signer's own uid via `SO_PEERCRED` on Linux — not a
TLS channel. For a **separately-hosted signer across nodes**, set
`signer.mtls_address` (with the `signer.mtls_*` certificate material): the control
plane then reaches the signer over **mTLS** — TLS 1.3, AEAD-only, with the control
plane and the signer each **pinning** the other's certificate (an untrusted or
merely CA-signed-but-unpinned peer is rejected, fail-closed). Exactly one of
`signer.socket` or `signer.mtls_address` is used in `external` mode; a partial mTLS
block fails closed at startup.

## Datastores

trstctl stores its read state in **PostgreSQL** (the source-of-truth event log
lives in **NATS JetStream**). PostgreSQL is the datastore in every deployment mode
— there is no SQLite path.

!!! important "Datastores: bundled single-node for eval, external for production"
    The serving binary (`trstctl`, via `server.Run`) can run a single-node eval
    stack: bundled PostgreSQL (`TRSTCTL_POSTGRES_MODE=bundled`, the default — the
    binary starts and supervises an embedded single-node Postgres with data under
    `TRSTCTL_POSTGRES_DATA_DIR` on a private Unix socket, number 5432 by default) and
    embedded NATS (`TRSTCTL_NATS_MODE=embedded`, the default — in-process
    file-backed JetStream). Bundled PostgreSQL is available only for host archives
    with committed runtime pins in `deploy/supply-chain/embedded-postgres.json`
    (summarized in [Supply chain](supply-chain.md)):
    currently `linux-amd64`, `linux-arm64v8`, `darwin-amd64`, and `darwin-arm64v8`. It downloads
    that pinned PostgreSQL runtime once on first use, verifies the cached archive
    before execution, and fails closed if the host archive is unsupported, unpinned,
    or hash-mismatched. For **production**, use `external` for both:
    `TRSTCTL_POSTGRES_MODE=external` with `TRSTCTL_POSTGRES_DSN` and
    `TRSTCTL_NATS_MODE=external` with `TRSTCTL_NATS_URL`, which the Compose stack
    and Helm chart wire up. There is **no silently-failing default**: an invalid
    mode — or `external` without a DSN — fails fast at startup. (External mode
    never downloads anything. `--migrate` / `--backup` target a managed datastore
    and require `external`.)

Bundled PostgreSQL accepts control-plane connections through a fresh private
Unix socket directory owned by the service account. PostgreSQL checks that
account's OS peer identity and rejects TCP connections. At each start the
control plane disables password login for the bundled bootstrap role, including
when it opens an existing evaluation database; data remains in the configured
data directory. The socket directory is removed after a clean stop.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_POSTGRES_MODE` | `bundled` | `bundled` (embedded single-node eval on a manifest-pinned host archive; downloads once and fails closed if unpinned) or `external` (managed cluster; recommended for production). |
| `TRSTCTL_POSTGRES_DSN` | — | Connection string; **required** when mode is `external`. A host that is not loopback or a Unix socket must use `sslmode=require` or stronger (`verify-full` with `sslrootcert` is recommended): `disable`, `allow`, `prefer` and a DSN with no `sslmode` (which means `prefer`) let an on-path attacker force a plaintext session, so startup refuses them. The database account needs `BYPASSRLS` (or superuser): the migrations and the upkeep across organizations fail without it. |
| `TRSTCTL_POSTGRES_ALLOW_PLAINTEXT` | `false` | Evaluation only. Lets an external DSN keep a weaker `sslmode` against a non-loopback host (the Compose evaluation stacks set it). Never set it in production. JSON: `postgres.allow_plaintext`. |
| `TRSTCTL_POSTGRES_REWRAP_OLD_LOGIN_ROLE` | — | Login role used by the retired control-plane build before tenant or deployment key rewrap. The owner disables LOGIN and drains its sessions before the rewrap. |
| `TRSTCTL_POSTGRES_REWRAP_NEW_LOGIN_ROLE` | — | Distinct login role used by the current control-plane build. It must equal PostgreSQL `session_user`; both login roles must explicitly belong to `trstctl_app`. |
| `TRSTCTL_POSTGRES_REWRAP_MAINTENANCE_ATTESTATION` | — | Owner's non-secret maintenance acknowledgement for the old-login shutdown. Rewrap refuses an absent acknowledgement, an old role that can log in, a live old session, or any application-role session without this build's exact PostgreSQL application label. These fields correspond to `postgres.rewrap_*` in JSON. |
| `TRSTCTL_POSTGRES_DATA_DIR` | `data/postgres` | Data directory for the **bundled** datastore; eval data persists here across restarts. |
| `TRSTCTL_BUNDLED_PG_ARCHIVE_DIR` | `trstctl-pg-bin` under the cache root | Optional directory holding the bundled PostgreSQL's pinned archive, read before any download. The archive is authenticated against the committed SHA-256 and copied into the verified cache; nothing in the directory is trusted, so it may be a read-only mount another user owns (an air-gapped install's pre-seeded copy, or the DoD runner's view of the CI cache). |
| `TRSTCTL_BUNDLED_PG_CACHE_ROOT` | process temporary directory for manual startup, `evaluation` for the installed `trstctl-eval` launcher | Optional root for the bundled PostgreSQL's manifest-verified executable archive cache. Use an existing, owned, private, executable directory, or a trusted sticky temporary directory. Startup checks ownership, mode, and symlinks before using it and refuses an unsafe root. The isolated DoD runner uses its owned executable tmpfs because its host receipt bind mount is not a safe cache anchor. When this is unset and another local user already holds the cache name in a shared temporary directory, the cache moves to `trstctl` under the service user's cache directory instead of failing the start. |
| `TRSTCTL_POSTGRES_PORT` | `5432` | Private Unix socket number for the **bundled** datastore. Bundled mode does not listen on TCP. |
| `TRSTCTL_POSTGRES_STATEMENT_TIMEOUT` | `60s` | Server-side deadline applied to every statement (OPS-TIMEOUTS-001), so a stuck query fails closed instead of holding a connection indefinitely. DR rebuild/restore transactions widen this explicitly. |
| `TRSTCTL_POSTGRES_ACQUIRE_TIMEOUT` | `10s` | How long a request may wait for a pooled PostgreSQL connection before failing closed with a structured `503`. |
| `TRSTCTL_POSTGRES_MAX_CONNS` | `16` | Request pool: connections for client commands and their transactions (`postgres.max_conns`). |
| `TRSTCTL_POSTGRES_PROBE_CONNS` | `2` | Probe pool: the readiness `db` check, never request work (`postgres.probe_conns`). |
| `TRSTCTL_POSTGRES_RESERVED_CONNS` | `2` | Reserved pool: the durable projection tail's apply and checkpoint statements (`postgres.reserved_conns`). |
| `TRSTCTL_POSTGRES_BOOKKEEPING_CONNS` | `4` | Bookkeeping pool: idempotency claim, record and release statements (`postgres.bookkeeping_conns`). |
| `TRSTCTL_POSTGRES_LOCK_CONNS` | `8` | Lock pool: sessions holding the projection advisory lock while a command runs (`postgres.lock_conns`). |
| `TRSTCTL_POSTGRES_RESTORE_CONNS` | `8` | Restore admission sessions for mutations, projection, backup and maintenance (`postgres.restore_conns`). The server needs at least two connections in this pool so it can record shutdown independently of worker queries. The six pools total 40 connections per replica by default. See the connection budget in [operations](operations.md). |
| `TRSTCTL_NATS_MODE` | `embedded` | `embedded` (in-process file-backed JetStream for single-node eval) or `external` (NATS cluster; recommended for production). |
| `TRSTCTL_NATS_URL` | — | External NATS endpoints; production requires `tls://` with verified server identity. URL credentials are rejected. |
| `TRSTCTL_NATS_TLS_CA_FILE` | — | Optional private CA bundle for the broker TLS certificate. |
| `TRSTCTL_NATS_TLS_CERT_FILE`, `TRSTCTL_NATS_TLS_KEY_FILE` | — | Client certificate and key for mTLS; both paths are required together. |
| `TRSTCTL_NATS_CREDENTIALS_FILE`, `TRSTCTL_NATS_NKEY_SEED_FILE` | — | Exactly one client identity file for external NATS, unless mTLS is used. Mount it as a protected Secret. |
| `TRSTCTL_NATS_EVENT_AUTH_KEY_FILE` | — | Stable 32-byte event-envelope MAC key, separate from the broker identity. Required for production external NATS; all control-plane replicas and trusted federation readers need the same key. Losing it makes retained events unreadable. |
| `TRSTCTL_NATS_ALLOW_PLAINTEXT_DEV` | `false` | Explicit evaluation escape hatch for a plaintext or anonymous external broker. Never enable in production. |
| `TRSTCTL_NATS_STORE_DIR` | `data/nats` | JetStream store directory for the embedded datastore. |
| `TRSTCTL_NATS_REPLICAS` | `3` in external, `1` embedded | Required JetStream replicas for the source-of-truth event stream. External startup/readiness fail if NATS cannot honor the requested count. |
| `TRSTCTL_NATS_ALLOW_SINGLE_REPLICA` | `false` | Eval-only opt-in that permits `TRSTCTL_NATS_REPLICAS=1` in external mode. Do not enable it for production HA/RPO. |
| `TRSTCTL_NATS_SYNC_INTERVAL` | `1s` | How often the **embedded** JetStream fsyncs the stream to stable storage (RESIL-001). nats-server's own default is ~2 minutes; trstctl tightens it so a single-node power loss loses at most ~1s of acked events. Only affects embedded mode; an external cluster manages its own durability. |
| `TRSTCTL_NATS_SYNC_ALWAYS` | `false` | Fsyncs the **embedded** JetStream on every append (`O_SYNC`) instead of on the interval, for a near-zero single-node RPO at a throughput cost. Only affects embedded mode. |

### Offline bundled PostgreSQL

On a connected machine, open the release's [PostgreSQL archive manifest](https://github.com/ctlplne/trstctl/blob/main/deploy/supply-chain/embedded-postgres.json) at the same tag as the binary. Choose the row for the evaluation host. Download its `jarUrl`, verify the JAR against `jar_sha256`, and extract the `txz_name` member. Verify the extracted bytes against `txz_sha256`. The following filenames apply to PostgreSQL 16.16.0.

| Evaluation host | Member inside the JAR | Filename trstctl looks for |
| --- | --- | --- |
| Linux x86-64 | `postgres-linux-x86_64.txz` | `embedded-postgres-binaries-linux-amd64-16.16.0.txz` |
| Linux ARM64 | `postgres-linux-arm_64.txz` | `embedded-postgres-binaries-linux-arm64v8-16.16.0.txz` |
| macOS Intel | `postgres-darwin-x86_64.txz` | `embedded-postgres-binaries-darwin-amd64-16.16.0.txz` |
| macOS Apple silicon | `postgres-darwin-arm_64.txz` | `embedded-postgres-binaries-darwin-arm64v8-16.16.0.txz` |

The Linux packages keep the archive in `/var/cache/trstctl` (the unit's `CacheDirectory`), so only the first start downloads it and later starts work without internet. Without internet at the first start, copy the verified file as the `trstctl` user to `/var/cache/trstctl/trstctl-pg-bin/`, under the name in the last column, before you start the service. Without the packages, copy the verified file to the evaluation machine under the name in the last column, and set `TRSTCTL_BUNDLED_PG_ARCHIVE_DIR` to its containing directory. The service user must be able to traverse that directory and read the file. For a private cache, create a separate directory you own with mode `0700` on an executable filesystem and set `TRSTCTL_BUNDLED_PG_CACHE_ROOT` to it. Start trstctl as that user. The server checks the archive digest before extracting or executing PostgreSQL.

During [standalone upgrade checks](disaster-recovery.md#offline-evaluation-backup),
trstctl first checks the private restore for the pinned archive. If absent,
it reads the explicit archive directory when set. Otherwise it checks the
local cache for this platform, version and digest, then the older
`trstctl-pg-bin` location. When no archive is on the computer, as after 0.7.5,
which kept none, and you named no directory, the check downloads it as the
first start of the service does. With `TRSTCTL_BUNDLED_PG_ARCHIVE_DIR` set it
never downloads. Either way it verifies the bytes and copies them only into the
private restore.

### External datastores

To point trstctl at managed PostgreSQL and NATS, switch both to external mode and
supply their connection strings:

```bash
export TRSTCTL_POSTGRES_MODE=external
export TRSTCTL_POSTGRES_DSN='postgres://user:pass@db.internal:5432/trstctl?sslmode=verify-full&sslrootcert=/etc/trstctl/pg-ca.pem'
export TRSTCTL_NATS_MODE=external
export TRSTCTL_NATS_URL='tls://nats.internal:4222'
export TRSTCTL_NATS_NKEY_SEED_FILE=/etc/trstctl/nats/nkey.seed
export TRSTCTL_NATS_EVENT_AUTH_KEY_FILE=/etc/trstctl/nats/event-auth.key
export TRSTCTL_NATS_REPLICAS=3
```

Create the event authentication key once, outside the broker, with 32 random
bytes and owner-only file permissions. For example, run
`(umask 077; openssl rand -out /etc/trstctl/nats/event-auth.key 32)` on a
trusted provisioning host, then place the same key in the control-plane Secret
for every replica. Keep a separately protected recovery copy with the datastore
backup. The NATS broker needs the client identity, but must never receive this
event key. A key change makes old events fail authentication.

An existing stream written before event authentication has unsigned history.
Adding a new key to that stream makes startup stop at the first unsigned event;
it does not rewrite or delete the history. Do not switch a live cluster to the
new key until a trusted-history migration is prepared. Review and preserve an
independently verified backup of the old stream first: applying a MAC to
unreviewed old history would give any prior forgery a false seal of trust.

When a mode is `external`, its connection string is mandatory; trstctl refuses to
start without it. PostgreSQL TLS checks the peer's CA chain against `sslrootcert`
or system roots even when the DSN says `prefer` or `require`; use `verify-full`
to check the server name as well. With `prefer`, a failed TLS verification or
distrusted CA cannot fall back to plaintext. A server that explicitly refuses
the PostgreSQL SSL request can still cause plaintext fallback, so use
`verify-full` for external production databases. External NATS also refuses to
serve under-replicated: the event
stream defaults to three replicas, startup fails on a non-clustered single NATS
server, and `/readyz` reports degraded if the observed stream later has fewer
replicas than configured. The Docker Compose eval stack uses the same external code
path but explicitly sets `TRSTCTL_NATS_REPLICAS=1` and
`TRSTCTL_NATS_ALLOW_SINGLE_REPLICA=true`; keep that opt-in out of production.

The control plane also creates a file-backed `TRSTCTL_EVENT_IDS_<epoch>`
JetStream stream for exact event-ID recovery. It uses the same replica count as
the source event stream. Give the control-plane NATS account permission to
create, list, read, publish to, and delete these streams and their
`trstctl_event_ids.>` subjects. Startup rebuilds a missing index from the
retained event log before serving; privacy rewrites, physical deletion, and
authenticated restore discard old generations. An index that has not covered
the current event head refuses to report an ID absent; each request advances
at most 1,024 events and a retry resumes from its durable cursor. Retain the
source event log for rebuilds. The index is derived state, not a backup of the
source.

### Schema migrations

trstctl embeds its PostgreSQL schema as versioned SQL migrations and applies them
itself; there is no separate migration binary.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_MIGRATE_AUTO` | `true` | Applies pending schema migrations automatically on startup, serialized across replicas by the same PostgreSQL advisory lock leader election uses. Set `false` for a production posture where migrations are an explicit, backed-up step: a control plane that finds pending migrations then fails fast with guidance instead of changing the schema. |

`trstctl --migrate` applies pending migrations under the advisory lock and exits;
`trstctl --migrate-status` lists the pending plan (dry run) and exits;
`trstctl --upgrade-preflight` checks an upgrade without changing anything (what
it applies, what blocks it, how to roll it back) and exits 1 when it is blocked;
`--upgrade-preflight-format json` prints that verdict as JSON for a pipeline (A246-L1). See
[Database migrations & upgrades](migrations.md) for the full upgrade/rollback runbook.

### High availability (leader election and snapshots)

trstctl is safe to run as more than one control-plane replica against one shared
external PostgreSQL and NATS (RESIL-002 / RESIL-004). With the defaults, a single
replica behaves exactly as before; adding replicas needs no extra configuration
beyond pointing them at the same datastores.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_HA_LEADER_ELECTION` | `true` (unset defaults on) | Gates the continuous background workers — the projector tailer, outbox dispatcher, GC sweeps, CRL scheduler, audit-retention worker, and snapshot worker — behind a PostgreSQL session-scoped advisory lock so exactly one replica runs them; every replica still serves reads. Leave it on for any multi-replica deployment: turning it off with more than one replica reintroduces double-projection. The leader frees the lock automatically on crash, so a follower fails over with no lease tuning. |
| `TRSTCTL_HA_LEADER_CAMPAIGN_INTERVAL` | `3s` | How often a follower retries to acquire leadership, and how often the leader re-checks it still holds the lock. Shorter gives faster failover at the cost of more try-lock probes. |
| `TRSTCTL_HA_SNAPSHOT_INTERVAL` | `5m` | How often the leader persists a read-model snapshot at the current projection checkpoint (SPINE-007), so a later cold boot / DR restore replays only the tail instead of the full event log. A large installation takes them less often or not at all ([details](performance-capacity.md#read-model-snapshots)). Set `0` to disable periodic snapshots (boot then does a full checkpoint catch-up; the log stays the source of truth). |

### Cross-cluster federation

<!-- edition-ledger:begin paid-ha_support -->
> **Needs an Enterprise license:** HA support (`ha_support`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, federation goes on replicating and the support catalog is shown read-only.
<!-- edition-ledger:end paid-ha_support -->

Federation is disabled by default. When enabled on a passive cluster, the leader
worker imports a peer's event log into the local event log, advances a durable peer
cursor, and projects the imported events locally. The passive region therefore serves
from its own PostgreSQL and NATS after failover; it does not read the primary region's
PostgreSQL tables.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_FEDERATION_ENABLED` | `false` | Enable the leader-only peer import worker. |
| `TRSTCTL_FEDERATION_CLUSTER_ID` | — | Stable id for this cluster, for example `us-west-passive`; required when enabled. |
| `TRSTCTL_FEDERATION_REGION` | — | Human/operator region label for this cluster. |
| `TRSTCTL_FEDERATION_PEER_ID` | — | Stable id of the source cluster; required for env-configured single-peer federation. |
| `TRSTCTL_FEDERATION_PEER_REGION` | — | Human/operator region label for the source cluster. |
| `TRSTCTL_FEDERATION_PEER_NATS_URL` | — | Source cluster NATS URL. The source must expose its trstctl event stream over external NATS. |
| `TRSTCTL_FEDERATION_PEER_TENANTS` | — | Comma-separated tenant ids this peer may supply events for (`federation.peers[].tenants` in JSON). An event the peer serves for any other tenant is not imported, and each pass that passes one over logs `federation peer events outside its tenant list were not imported`. Unset imports every tenant the peer serves. |
| `TRSTCTL_FEDERATION_INTERVAL` | `1s` | How often the passive cluster polls the peer log. This is the main operator-tuned RPO knob. |
| `TRSTCTL_FEDERATION_RPO` | `5s` | Operator target for maximum accepted replication lag. Use this in runbooks and monitoring. |
| `TRSTCTL_FEDERATION_RTO` | `30s` | Operator target for passive-region promotion after traffic moves. |

Federation needs the Enterprise build and a license with the `ha_support`
feature. With `federation.enabled=true` and no such license the control plane
does not start.

The environment variables above configure one peer. JSON configuration can list
several under `federation.peers`. These are all the keys of a peer:

| Key | Variable | Meaning |
| --- | --- | --- |
| `id` | `TRSTCTL_FEDERATION_PEER_ID` | Stable name of the source cluster. Required. Not this cluster's `cluster_id`. |
| `region` | `TRSTCTL_FEDERATION_PEER_REGION` | Label shown in the log. |
| `nats_url` | `TRSTCTL_FEDERATION_PEER_NATS_URL` | The source cluster's external NATS, `tls://host:port`. Required. |
| `nats_tls_ca_file` | `TRSTCTL_FEDERATION_PEER_NATS_TLS_CA_FILE` | CA that signed the source server certificate. |
| `nats_credentials_file` | `TRSTCTL_FEDERATION_PEER_NATS_CREDENTIALS_FILE` | NATS credentials file. Use one of this, the NKey seed, or the client certificate. |
| `nats_nkey_seed_file` | `TRSTCTL_FEDERATION_PEER_NATS_NKEY_SEED_FILE` | NKey seed file. |
| `nats_tls_cert_file`, `nats_tls_key_file` | `TRSTCTL_FEDERATION_PEER_NATS_TLS_CERT_FILE`, `..._KEY_FILE` | Client certificate and key, together. |
| `nats_event_auth_key_file` | `TRSTCTL_FEDERATION_PEER_NATS_EVENT_AUTH_KEY_FILE` | The source cluster's event authentication key. Required outside evaluation. |
| `allow_plaintext_dev` | `TRSTCTL_FEDERATION_PEER_ALLOW_PLAINTEXT_DEV` | Evaluation only: accept `nats://` without identity or event key. |
| `tenants` | `TRSTCTL_FEDERATION_PEER_TENANTS` | Organizations this peer may supply. Empty means all. |

Keep `ha.leader_election` on so one replica owns imports while all replicas serve
the replicated read state.

A tenant that turns on event-field protection seals its events under a key only its
own cluster holds. The importing cluster cannot open them. It does not stop: it
holds that one tenant from its first sealed event, records the hold beside the peer
cursor, and keeps importing every other tenant. Nothing of a held tenant from that
event on is on the importing cluster, so a failover does not carry it. A hold is
retried every 30 seconds and is released, with the tenant's passed-over events
imported in order, once they can be read. Watch `trstctl_federation_tenants_held`
and the `federation_import` readiness check; a cluster started with both federation
and event-field protection configured logs a warning that says the same.

## Lifecycle

How far ahead of expiry trstctl renews and alerts. Values are Go durations.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_LIFECYCLE_RENEW_BEFORE` | `720h` (30 days) | Renew this far before expiry. |
| `TRSTCTL_LIFECYCLE_ALERT_BEFORE` | `336h` (14 days) | Alert this far before expiry. A certificate trstctl renews by itself warns only when its renewal is late, not at this window; see **Alert before expiry** in [Lifecycle](features/lifecycle-and-pqc.md). Any other certificate warns at this window as set. A certificate that its own client renews (EST, SCEP, CMP, ACME, Kubernetes) warns only when that client stops asking for a new one, in the last quarter of its lifetime or within this window of its end, whichever is shorter; a certificate that an attested workload or a brokered agent credential got never warns. |
| `TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW` | `5m` | How far before issuance every certificate trstctl signs starts (`lifecycle.not_before_skew`), so clients with a slow clock accept it at once. Values from `30s` through `1h`. A profile's maximum validity includes this backdate: an eight-minute profile leaves about three minutes after issuance. |
| `TRSTCTL_LIFECYCLE_LEAF_VALIDITY` | `2160h` (90 days) | Reference leaf lifetime the **CA calendar** measures each authority's remaining horizon against, so the scheduler can say "this authority can no longer issue a full-length leaf" and the console can show a renew/re-key-by date. A yardstick for horizon reporting only — it caps nothing. |
| `TRSTCTL_LIFECYCLE_OWNERSHIP_ATTESTATION_CADENCE` | `2160h` (90 days) | How long the confirmation of an owner record holds. Values must be from `1h` through `8760h`. After its end, the first deployment of a new certificate for that owner waits until somebody confirms the record again or the identity has an active exception. What happens to certificates in service is the next setting. trstctl asks for the confirmation 14 days before its end (earlier than that when the confirmation holds for less than 84 days: a sixth of its time), again at its end, and then every week. |
| `TRSTCTL_LIFECYCLE_OWNERSHIP_LAPSE` | `renew`; `stop` when `ca.governance_mode` is `regulated` | What happens to certificates in service when nobody confirmed their owner record in time. `renew`: they are renewed, and each renewal event says that the confirmation was missing. `stop`: trstctl starts no renewal for that owner until somebody confirms the record, so the certificates run towards their end. |

## Native connector and external-CA assembly

The 25 native deployment connectors and 14 external-CA drivers are compiled into
`trstctl`, but start deny-by-default: the operator chooses the exact integrations to
construct. The connector allowlist and its shared network policy — which native
connectors may be constructed, the shared HTTP timeout, private-CIDR grants, and the
loopback-only insecure-HTTP escape hatch — are flattened into the environment
variables below.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_CONNECTORS_ENABLED` | unset (none) | Comma-separated allowlist of native connector names to construct, drawn from the closed set compiled into the binary (`nginx`, `apache`, `caddy`, `envoy`, `iis`, `haproxy`, `f5`, `netscaler`, `a10`, `kemp`, `cisco`, `fortigate`, `paloalto`, `postfix`, `traefik`, `aws-acm`, `azure-keyvault`, `gcp-certificate-manager`, `java-keystore`, `postgresql`, `mysql`, `rabbitmq`, `elasticsearch`, `tomcat`). Names left out of the list construct no target. |
| `TRSTCTL_CONNECTORS_HTTP_TIMEOUT` | `15s` | HTTP timeout applied to connector calls, for example the `right_size` PATCH/GET cycle. Must be a positive Go duration. |
| `TRSTCTL_CONNECTORS_ALLOW_PRIVATE_CIDRS` | unset | Comma-separated CIDRs explicitly granted to connector HTTP endpoints that resolve to a private address. |
| `TRSTCTL_CONNECTORS_ALLOW_INSECURE_HTTP` | `false` | Loopback-only development escape hatch permitting an `http://` connector endpoint (for example a local `right_size` emulator); it cannot authorize plaintext to a non-loopback host. |
| `TRSTCTL_CONNECTORS_ISOLATION` | `wasm` | Where the control plane runs the shipped connector families: `wasm` runs every connector operation in a fresh instance of the embedded connector module inside the WASM sandbox, where its only effects are the operations its grant allows; `in_process` runs them as trusted code in the control-plane process. |

The **tenant-bound structured bindings** — `connectors.local_profiles` (local
execution profiles), `connectors.right_size` (tenant-to-endpoint bindings), and every
`external_cas` entry — remain JSON/YAML config-file only, because they carry
tenant/provider associations where a parallel-list typo could cross a security
boundary.

A local connector needs both an enabled driver and an operator-owned execution
profile. Tenant target JSON can then select that profile, but cannot invent a command
or escape its allowed roots:

```json
{
  "connectors": {
    "enabled": ["nginx", "f5"],
    "http_timeout": "15s",
    "allow_private_cidrs": ["10.40.0.0/16"],
    "local_profiles": {
      "nginx-prod": {
        "allowed_roots": ["/etc/nginx/tls"],
        "actions": [{
          "logical_name": "nginx",
          "command": "/usr/sbin/nginx",
          "pass_args": true,
          "timeout": "15s"
        }]
      }
    },
    "right_size": [{
      "tenant_id": "11111111-1111-4111-8111-111111111111",
      "connector": "least-privilege",
      "endpoint": "https://entitlements.internal",
      "token_ref": "secret://connectors/right-size-token",
      "executor": "network"
    }]
  }
}
```

When a Linux service runs as a different account, the operator can set
`service_read_groups` in the selected local profile or in the agent's host
profile. This optional list gives a dedicated group read access to a specific
HAProxy, NGINX or Apache file. Files default to `0600`. A selected file uses
`0640` and remains owned by the executor. On Linux an existing group-readable
HAProxy bundle requires an explicit entry before replacement. Follow the
[separate service account setup](features/deployment-connectors.md#let-a-separate-linux-service-read-the-replacement)
and verify the listener after a restart.

Local action commands must be absolute, executable, regular non-symlink files.
Unix shell interpreters are rejected. The one native-administration exception is
IIS PowerShell: its profile must pin the complete connector `logical_args`, set a
separate complete operator-owned `args` list, and leave `pass_args` false. The
runtime compares the connector request with that fixed logical argv and executes
only the fixed operator argv, so target data never becomes PowerShell source text.

`connectors.right_size` binds one tenant plus the playbook's connector name to an
operator endpoint and a same-tenant encrypted-secret reference. The durable
`connector.right_size` worker sends an idempotent `PATCH`, verifies the vendor's
mutation receipt, performs an authenticated `GET` readback, and only then records a
delivered connector receipt. Store the referenced token through the tenant secrets
surface (`secrets.enable_api=true`) before enabling the binding. An unconfigured
tenant/connector pair fails closed. `executor` is empty or `control_plane` by
default; `network` hands each operation to an enrolled network relay in that
tenant, which redeems the token for one attempt, runs the same mutation and
readback from inside its segment, and signs the evidence. For that, enable
`connector.right_size` in `agent_channel.claimable_job_kinds`; until a relay
claims it the operation stays queued rather than running on the control plane.

External-CA credentials use `file:/absolute/path` references. Files are loaded into
locked memory for one outbox attempt and wiped afterward. Network policy, private
CIDRs, custom roots, and mTLS identities are operator-owned. Every entry requires
the non-zero UUID of the one tenant allowed to use that upstream identity. Create
a separate entry and credential or account for each tenant:

```json
{
  "external_cas": [{
    "id": "aws-pca-prod",
    "type": "awspca",
    "name": "Production AWS Private CA",
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "endpoint": "https://acm-pca.us-east-1.amazonaws.com",
    "region": "us-east-1",
    "certificate_authority_arn": "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/UUID",
    "access_key_id": "AKIA...",
    "secret_access_key_ref": "file:/run/secrets/aws-pca-secret",
    "network": {"timeout": "15s"}
  }, {
    "id": "azure-managed-hsm-ca",
    "type": "azurekv",
    "name": "Azure Managed HSM Issuing CA",
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "endpoint": "https://production.managedhsm.azure.net",
    "managed_key_ref": "https://production.managedhsm.azure.net/keys/issuing-ca/0123456789abcdef",
    "ca_cert_file": "/etc/trstctl/azure-issuing-ca-chain.pem",
    "network": {"timeout": "15s"}
  }, {
    "id": "entrust-prod",
    "type": "entrust",
    "name": "Entrust CA Gateway",
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "endpoint": "https://entrust-ca.internal",
    "ca_id": "production-ca",
    "entrust_gateway_v1": true,
    "profile_id": "tls-server",
    "network": {
      "root_ca_file": "/etc/trstctl/entrust-server-ca.pem",
      "client_cert_file": "/etc/trstctl/entrust-client.pem",
      "client_key_file": "/run/secrets/entrust-client-key.pem",
      "server_name": "entrust-ca.internal",
      "timeout": "15s"
    }
  }, {
    "id": "letsencrypt-prod",
    "type": "letsencrypt",
    "name": "Let's Encrypt",
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory"
  }, {
    "id": "harica-tcs",
    "type": "letsencrypt",
    "name": "HARICA (GÉANT TCS)",
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "directory_url": "https://acme.harica.gr/acme/directory",
    "eab_key_id": "kid-issued-by-the-ca",
    "eab_hmac_key_ref": "file:/run/secrets/harica-eab-hmac",
    "acme_profile": "tcs-ov",
    "ari_issuer_key_ids": ["<hex subject key identifier of the issuing intermediate>"]
  }, {
    "id": "shell-ca-prod",
    "type": "shellca",
    "name": "Isolated Shell CA",
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "command": "/usr/local/libexec/trstctl-shell-ca",
    "args": ["--profile", "production"],
    "env_refs": {"CA_TOKEN": "file:/run/secrets/shell-ca-token"},
    "network": {"timeout": "15s"}
  }]
}
```

External-CA endpoints require HTTPS. The separate
`network.allow_insecure_http` escape hatch is accepted only for an HTTP
`localhost`, `127/8`, or `::1` development emulator; the runtime client also
refuses any non-loopback resolution or cross-origin/scheme-changing redirect.
`allow_private_endpoint` and private CIDR grants never authorize plaintext.

The Azure CA block carries only routing and public trust material. `tenant_id`
binds the authority to one tenant, `managed_key_ref` is the opaque HTTPS key id
returned by that tenant's managed-key lifecycle, and `ca_cert_file` is the public
issuer chain whose leaf public key must match the managed key. Do not put an Azure
bearer token, `key_name`, or `key_version` in `external_cas`: Azure credentials and
private-key operations live in the isolated signer's `managed_keys` backend.

Let's Encrypt account JWS signatures also cross the signer transport. The control
plane derives a stable account handle from the external-CA id and directory URL,
but it receives only the public key and signatures; the ECDSA account private key
never enters the HTTP process.

Entrust always requires the complete `network` mTLS identity shown above. The
client pins `root_ca_file`, verifies `server_name`, and presents the paired client
certificate/key. Missing, partial, or untrusted client material fails before an
Entrust enrollment request is sent; plaintext HTTP is not an Entrust mode.

For `shellca`, each `env_refs` key is a logical credential name, not a secret-valued
environment variable. The child sees `CA_TOKEN_FD=<number>` and reads the exact
credential bytes from that inherited anonymous pipe. It never receives `CA_TOKEN`,
and trstctl consumes and wipes the byte buffer after the one child attempt. No
credential pathname or filesystem-backed secret copy is created for the child.

For `adcs`, Web Enrollment authenticates with Basic over HTTPS (`username`,
`password_ref`) or with Kerberos: set `kerberos_realm` (the upper-case realm),
`kerberos_principal` (the account name without the realm), `kerberos_kdcs`
(domain controllers as `host:port`; DNS discovery is off) and
`kerberos_keytab_ref` (`file:/absolute/path` to the account's keytab, exported
with `ktpass` or `ktutil`); `kerberos_spn` overrides the default `HTTP/<endpoint
host>`. Kerberos and `password_ref` are mutually exclusive. To revoke this
issuer's certificates through trstctl, set `revocation_relay` to the enrolled
common name of a domain-joined network relay (with `tenant_id`, because the relay
is one tenant's agent): trstctl hands each revocation to that relay, which runs
`certutil -config <ca_config> -revoke`, publishes a new CRL with `certutil -CRL`
and reads the row back. `ca_config` names the CA by host name (`HOST\CA-Name`); an IP
address is refused. The relay's account needs the CA's Issue and Manage
Certificates and Manage CA rights, and `adcs.revoke` must be claimable. Until the
relay reports, the certificate stays active and the revocation waits; the
Revocation center (and `GET /api/v1/revocation/relay-waits`) shows each waiting
revocation and why, such as a relay that has never connected. The same
relay approves (`certutil -resubmit`) or denies held requests after trstctl's own
approval (N1); `adcs.request.decide` must be claimable for that.

For an `azurekv` issuer, the requester keeps the leaf private key and sends a
certificate signing request (CSR). trstctl builds the certificate and its
isolated signer asks [Azure Keys to sign the digest](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/sign/sign?view=rest-keyvault-keys-2025-07-01)
with the managed CA key. The issuer capability is `requester_csr`.

The separate [Key Vault Certificates workflow](https://learn.microsoft.com/en-us/azure/key-vault/certificates/create-certificate-signing-request)
creates a CSR in the vault and merges a signed certificate. The library's
legacy certificate gateway accepts a caller CSR through an extension.
The configured issuer uses the Keys operation.

The native Azure issuer signs with the tenant profile revision admitted for the
request. The signed leaf carries the requested extended key usages within that
profile, or the profile defaults when the caller requests none. An omitted TTL
uses the shorter of the issuer default and the profile maximum, including
backdating in the signed validity limit. Its subject can carry a common name
that matches a profile-checked identifier. Extra subject attributes are refused.
When a policy decision refuses a request, the API returns HTTP 422 before queuing
a signing job.

On an `azurekv` entry, set `crl_distribution_points`, `ocsp_servers`, and
`issuing_certificate_urls` to arrays of URLs published for that issuer.
The signer embeds these pointers in the leaf. The operator runs the named
status and chain services. A queued pre-upgrade Azure request with a named
profile and no retained revision cannot start a new signature. Check its
issuance record and resubmit under a new idempotency key if it still needs a
certificate.

Supported `type` values are `adcs`, `awspca`, `azurekv`, `digicert`, `ejbca`,
`entrust`, `gcpcas`, `globalsign`, `letsencrypt`, `sectigo`, `shellca`,
`smallstep`, `vaultpki`, and `venafi`. `trstctl -check-config` validates every
provider's required fields before the server accepts traffic. The exact connector
target schemas are listed in [Deployment connectors](features/deployment-connectors.md).

For Entrust CA Gateway v1, select `type: entrust` and set `entrust_gateway_v1`
to `true`. Use the CA identifier assigned to your account and a TLS server
profile that accepts `cn` and DNS subject alternative names. The example above
uses `tls-server`. Replace it with the profile name from your CA administrator.
The requester keeps its private key. trstctl submits the public CSR and checks
the returned certificate's public key, DNS names, lifetime and issuer chain.
Gateway v1.8 documents synchronous issuance. If it reports a pending order,
check the enrollment on the CA before resubmitting. The vendor reserves the
list-enrollments and list-subjects endpoints for a future version. For estate
import today, start from an exported certificate report containing SHA-256
fingerprints or the public certificates.

To revoke an inventory certificate, select the certificate and a permanent
revocation reason. trstctl first reads the same public certificate from that
CA, then submits the action. The job finishes when a second account read
shows the exact certificate revoked with the selected reason. The gateway
must return the public bytes in `certificateData` for this check. A pending
action stays unconfirmed. Existing custom Entrust gateways retain their
enrollment format and use the Entrust console for revocation. The native
contract has been exercised against a local CA Gateway stand-in.
[Entrust CA Gateway API](https://api.managed.entrust.com/doc/)

For a GlobalSign Atlas account, set `type` to `globalsign` and `endpoint`
to your regional HTTPS origin, for example `https://emea.api.hvca.globalsign.com:8443`.
Supply `api_key_ref` and `api_secret_ref` as credential references. Under
`network`, set `client_cert_file`, `client_key_file` and `root_ca_file` for
mutual TLS. Atlas checks the client certificate. trstctl exchanges the two
account credentials for a bearer token for each issuance or revocation and discards it
after that operation. The public Atlas hostname selects this protocol
automatically. For a private service implementing the same v2 protocol,
add `"atlas_v2": true` to its authority entry. Existing custom header-based
gateways keep their configured protocol.

Atlas returns an order location when it accepts the public CSR. trstctl waits
for that serial, checks the delivered key and DNS names against the order, and checks the
signatures in the chain returned by the account. A positive lifetime limits the
returned expiry. Omitting the lifetime uses the account policy. An order awaiting collection
cannot be recorded as an issued certificate. [Atlas certificate management API](https://api.docs.globalsign.com/docs/hvca/globalsign-atlas-certificate-management)

To revoke an Atlas-issued certificate, open its inventory record, select
**Revoke**, and choose the reason. Atlas accepts `unspecified`, `keyCompromise`,
`affiliationChanged`, `superseded`, or `cessationOfOperation`. The worker checks
the account's copy against the retained public certificate before sending the
request. It then reads the certificate again and confirms both its revoked
status and that exact reason. Custom header-based gateways use their own
revocation procedure. [Atlas revocation API](https://api.docs.globalsign.com/docs/hvca/revoke-certificate-with-reason)

A `venafi` authority revokes by the certificate's SHA-1 thumbprint. For a Venafi
policy that revokes only by the certificate object's DN, set `revoke_by:
certificate_dn` (OD-7): a revocation then finds the object whose current certificate
has that thumbprint (`GET /vedsdk/Certificates/?Thumbprint=`) and revokes it by that
DN. An object that has since moved on to another certificate is refused rather than
revoked, because revoking by DN revokes the object's current certificate; so is a
thumbprint more than one object holds. The token then also needs read access to the
policy folder's certificate objects. `revoke_by` (`thumbprint`, the default, or
`certificate_dn`) is refused on any other authority type, and the external CA list
(`revoke_by`) and the console's issuer revocation picker show it.

### Certificate lifetime by kind of CA

The certificate rule sets the lifetime. This is what reaches each kind of CA. In
every case trstctl reads the signed certificate and refuses one that lives longer
than the rule allows.

| `type` | The lifetime of the rule | What the CA decides |
| --- | --- | --- |
| `letsencrypt` (any ACME directory) | not sent | the CA's own lifetime, or the one of `acme_profile` |
| `smallstep` | sent exactly | refused before the order if the provisioner allows less |
| `vaultpki` | sent in seconds, rounded down, with room for the issuer's backdating | the role and issuer may shorten it |
| `awspca` | sent exactly (whole days, or the end time) | the CA's template and policy |
| `gcpcas` | sent in seconds | the CA pool's policy may shorten it |
| `azurekv` | used exactly (trstctl builds the certificate, the managed key signs it) | nothing |
| `digicert` | rounded down to whole days; under one day is refused before the order | the product's longest validity |
| `sectigo` | rounded down to whole days; under one day is refused before the order | the terms that the certificate type offers |
| `globalsign` with `atlas_v2` | sent as start and end | the account's validation policy |
| `globalsign` without `atlas_v2` | not sent | the account's policy |
| `entrust` with `entrust_gateway_v1` | sent as start and end | the profile's longest validity |
| `entrust` without it | not sent | the profile |
| `ejbca` | not sent | the certificate profile |
| `venafi` | not sent | the policy folder |
| `adcs` | not sent | the certificate template |
| `shellca` | not passed to the command | your command |

### step-ca: connect a stock installation

`step ca init` creates one JWK provisioner with an EC P-256 key. Its private key
is kept encrypted by the CA, and the password that you gave at `step ca init`
opens it. trstctl signs its requests with that key. Run these on a machine where
the `step` command is set up for your CA:

```sh
# The provisioner's encrypted key, exactly as step-ca publishes it.
step ca provisioner list |
  jq -r '.[] | select(.type=="JWK") | .encryptedKey' > stepca-provisioner.jwe
# The root that signs step-ca's own HTTPS certificate.
step ca root stepca-root.crt
# The provisioner password, without a trailing line break.
( umask 077; printf '%s' 'THE PROVISIONER PASSWORD' > stepca-provisioner.password )
```

If the CA has more than one JWK provisioner, select yours by name:
`select(.name=="admin")`. Copy the three files to the trstctl host, readable
only by the account that runs trstctl. Then add this entry:

```json
{"external_cas": [{
  "id": "step-ca",
  "type": "smallstep",
  "name": "step-ca",
  "tenant_id": "YOUR TENANT ID",
  "endpoint": "https://ca.corp.example:9000",
  "provisioner_name": "admin",
  "provisioner_key_ref": "file:/etc/trstctl/stepca-provisioner.jwe",
  "provisioner_password_ref": "file:/etc/trstctl/stepca-provisioner.password",
  "network": {
    "root_ca_file": "/etc/trstctl/stepca-root.crt",
    "allow_private_endpoint": true,
    "private_egress_cidrs": ["10.20.0.15/32"]
  }
}]}
```

- `endpoint` must use one of the names in `dnsNames` of step-ca's `ca.json`.
  step-ca refuses a token that was made for another name.
- `provisioner_name` is the name that `step ca provisioner list` shows.
- `provisioner_key_ref` also takes a private key file (PEM or JWK), and the
  shared secret of a symmetric provisioner. trstctl follows the key: ES256,
  ES384, RS256, EdDSA or HS256. An unencrypted key needs no password reference.
- `allow_private_endpoint` with `private_egress_cidrs` is needed only when the
  CA has a private address. Name that address and no more.
- trstctl asks step-ca for the lifetime of your certificate rule. step-ca allows
  5 minutes to 24 hours unless the provisioner's claims say otherwise
  (`step ca provisioner update admin --x509-max-dur=2160h`).

Check the settings, restart the control plane, and test the connection:

```sh
TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config --expect-external-ca step-ca
trstctl-cli external-cas check step-ca
```

#### An ACME CA with a private root on a private address

An internal ACME server (your own CA, or a lab) needs its root and its address
named, and a DNS zone trstctl can write for validation:

```json
{"external_cas": [{
  "id": "corp-acme",
  "type": "letsencrypt",
  "name": "Corporate ACME CA",
  "tenant_id": "YOUR TENANT ID",
  "directory_url": "https://acme.corp.example:14000/dir",
  "upstream_dns01": true,
  "caa_issuer_domain": "corp.example",
  "acme_profile": "server",
  "network": {
    "root_ca_file": "/etc/trstctl/corp-acme-root.pem",
    "allow_private_endpoint": true,
    "private_egress_cidrs": ["10.20.0.16/32"]
  }
}]}
```

- `network.root_ca_file` is the root that signed the ACME server's own HTTPS
  certificate.
- `upstream_dns01` publishes the challenge record through a DNS-01 provider
  configuration that has `allow_upstream_dv`. Upstream HTTP-01 is not served.
- `caa_issuer_domain` is the CA's CAA identifier. trstctl refuses an order when
  the domain's CAA records name another issuer.
- `acme_profile` chooses the certificate rule for each order. Leave it empty
  to accept the CA's default, which can give a short lifetime. Before setting
  it, run `trstctl-cli external-cas check corp-acme` to see the public choices.
  A CA that advertises `meta.credentialProfileSelection` can also accept a
  private profile through external account binding. Only an authenticated
  order confirms access to it. If the order omits or changes the requested
  profile, trstctl stops before submitting the signing request. Check the
  name and account binding with the CA before retrying.
- A private DNS server for validation goes in
  `protocols.acme_validation.resolver`. It must be recursive: it follows a CNAME
  delegation and returns the TXT record at the target.

**When trstctl reads the renewal window (ARI).** It asks the CA's renewal
information for each certificate it issued and again after the time the CA's
`Retry-After` names, at most 24 hours later, and at most a twenty-fourth of the
certificate's lifetime later when that is shorter. A CA can move a window at any
time. To read it now, use **Ask the CA now** on the certificate, or
`trstctl-cli acme ari refresh <certificate id>`. A window that moves to now is
notified, with the CA's explanation link.

### Vault PKI: keep the existing signing authority

Start with [the complete Vault configuration example](examples/vault-external-ca.json).
Merge its `external_cas` row into the settings file (`TRSTCTL_CONFIG_FILE`);
keep your other configured authorities and settings. Replace these example values:

- `tenant_id` must be the UUID of the workspace that will use this issuer.
  In **Certificates → Certificate authorities → Add authority**, choose the Vault PKI
  configuration and use **Copy Vault configuration** to include the current workspace ID automatically.
  If using the example from disk, replace its sample UUID. Check the ID against
  the intended workspace before restarting. Keep the Vault token on the host.
- `id`: the stable registry ID that tenant lifecycle plans will select.
- `endpoint`: the HTTPS address of the real Vault server, without `/v1` or the PKI path.
- `mount` and `role`: the existing PKI mount and signing role. For the example,
  trstctl sends CSRs to `/v1/pki/sign/web-certs`.
- `bearer_token_ref`: an operator-owned file containing only the Vault token. Give
  that token `update` permission on the selected signing path; add `update` on
  `pki/revoke` only if this integration should revoke certificates. Keep the file
  readable only by the service account and mount it read-only into the control plane.
- `network.root_ca_file`: the public CA certificate that verifies Vault's HTTPS
  server. This is transport trust; it need not be the CA that signs workload CSRs.
- `network.private_egress_cidrs`: the exact private address ranges Vault resolves
  to. The example grants one host, `10.40.0.15/32`; replace it with your inspected
  address. Keep `allow_private_endpoint: true` for a private Vault endpoint. Neither
  setting permits plaintext or disables TLS verification.

Match `not_before_duration` to the [Vault signing role](https://developer.hashicorp.com/vault/api-docs/secret/pki).
The default is `30s`. Use `0s` if the role disables backdating. Use whole seconds.
For a seven-day profile, trstctl asks for at most 604770 seconds when the
role starts the certificate 30 seconds early. The entire signed interval must
fit within 604800 seconds. A role change does not rewrite queued requests.

Before restarting, use the service account, its mounted files and its actual
configuration path. Replace `vault-prod` with the exact registry ID.

```sh
TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config --expect-external-ca vault-prod
```

This offline check verifies the selected ID, local credential files and TLS
configuration. It cannot prove the token has signing rights or read the role.
Restart the control plane, then confirm `trstctl-cli external-cas list` returns your exact ID and
`type: vaultpki`. With the evaluation Compose stack, recreate `trstctl` and
`oidc-loopback` together so the sign-in companion joins the replacement network
namespace; keep the existing data and TLS volumes.

The console's **Configure Vault PKI** action explains these operator steps. It does
not create a metadata-only issuer row as a substitute for the connection. Never
paste the Vault token into a tenant form.

#### When Vault signing stalls

In **Approvals**, an approved request has permission to proceed. Vault still
has to sign it. Use **Check signing status** to read the existing attempt.
This does not submit a certificate signing request (CSR) or consume a retry.

Check the exact role against the public CSR. For example, a role that
requires RSA with a 2048-bit key can reject an EC P-256 request even if the
DNS name is allowed. Use the role intended for that key and service. Keep
the original key policy in force.

| Signing diagnosis | What to check |
| --- | --- |
| `external_ca_vault_request_refused` | Compare the CSR key type, size, DNS names and requested lifetime with the role. A refusal alone cannot identify which field caused it. |
| `external_ca_vault_access_denied` | Check the referenced token's validity and its permission on the exact signing path. |
| `external_ca_vault_route_missing` | Check the configured endpoint, mount and role with the Vault operator. |
| `external_ca_profile_refused` | The CA returned a certificate that failed the approved profile. Do not deploy it or submit another request. Match the CSR public key and serial at the CA, revoke the rejected leaf there, verify revocation and correct the role or profile mismatch. Check the full signed dates including backdating. |
| `external_ca_vault_result_unconfirmed` | Vault may have issued a certificate. Match the original request and public key against Vault's records before considering any new request. |

Never treat a missing local certificate as proof that signing failed.
If the reply was lost, preserve the original request and reconcile it with
the issuer. A diagnosis never authorizes a second signature.

For an approved request with a Vault signing error, open **Approvals** and
look under **Certificate signing needs attention**. Send the displayed
`X-Correlation-Id` to the administrator of the selected Vault issuer.
The same lookup value appears in `vault_audit_reference` on the approved
request. It identifies the signing operation without disclosing a token,
subject name or tenant ID.

1. On the original Vault cluster, look for that header on the expected
   PKI mount and signing role. Check the authenticated caller. Pair the
   request and response by Vault request ID.
2. For a signed result, verify the serial against that response using the
   same audit device. Compare the certificate, issuer, public key and names
   with the approved request. Identical requests can yield different serials.
3. If the record is absent, ambiguous or incomplete, leave the operation
   unresolved. Older versions may omit the header. Even a matching header
   is only a search aid. Keep credentials and raw audit logs out of tickets.

### Recover a signed Vault certificate after a lost reply

Use this procedure when an approved first issuance failed locally and
Vault's original file audit device recorded a successful signature. It
recovers the signed certificate without another signing call. For an explicit
refusal, follow [the separate retry procedure](#retry-one-vault-signing-request-after-a-verified-refusal).
An incomplete audit log or unavailable issuer blocks verification.

**Prepare the issuer.** Use a separate receipt directory for each issuer.
Only the Vault administrator can populate it. Mount it read-only for the
control plane and keep the full log off that host. Vault hashes individual
fields. Those hashes cannot prove that someone supplied a complete log or
kept the records together. Never accept a receipt from a certificate requester.

Use the same Vault cluster, root namespace, PKI mount, signing role and audit
device as the original request. The device must record the correlation
header and hash the signing fields and token accessor. The PKI role must
retain issued certificates. See [Vault audit fields](https://developer.hashicorp.com/vault/docs/audit/schema),
[device-specific hashes](https://developer.hashicorp.com/vault/api-docs/system/audit-hash)
and [PKI certificate reads](https://developer.hashicorp.com/vault/api-docs/secret/pki).

Pin the original signing token's **accessor** using the original audit
device. With an authorized administrator session, compare the accessor from
trusted token administration records with the audit entry. For device
`file`, pass only the accessor through standard input.

```sh
printf '%s' "$ORIGINAL_ACCESSOR" | vault write -field=hash sys/audit-hash/file input=-
```

Add the following object under the original `external_cas` entry. Replace
the placeholder with the returned `hmac-sha256:` value and 64 lowercase
hexadecimal digits. Never paste a Vault token into this field. Use a bare
HTTPS origin for the endpoint and a mount and role without leading or
trailing slashes.

```json
{
  "vault_recovery": {
    "directory": "/etc/trstctl/receipts/orders",
    "audit_device": "file",
    "signing_accessor_hmac": "hmac-sha256:REPLACE_WITH_THE_ORIGINAL_ACCESSOR_DIGEST"
  }
}
```

The configured issuer credential also needs `read` on the specific
`pki/cert/<serial>` and `pki/cert/ca_chain` paths and `update` on
`sys/audit-hash/file`. The last permission can check guesses against
protected log fields. Limit it to this device and recovery window.
Keep it away from tenant users. If that permission is unacceptable, leave
recovery disabled. Run `trstctl -check-config` and restart after changing
the configuration.

**Prepare one receipt.** On the administrator's machine, take a closed,
complete snapshot of the original audit window, including rotated files
in order. Use one JSON object per line with a final newline, at most
1 MiB per line and 1 GiB total. Keep the source private (mode 0600).
Compare the serial of the matching response with Vault's inventory. If
necessary, use `vault list pki/certs` as an authorized administrator, then
compare `vault write -field=hash sys/audit-hash/file input="$SERIAL"`
with the response's `data.serial_number`. Use lowercase colon-separated
bytes. Never pick the newest certificate based on its name.

```sh
umask 077
mkdir -p "$HOME/receipts/orders"
trstctl vault-recovery \
  --audit-log "$HOME/private/vault-window.jsonl" \
  --directory "$HOME/receipts/orders" \
  --reference "$CORRELATION_ID" --mount pki --role web-certs \
  --accessor-hmac "$SIGNING_ACCESSOR_HMAC" --serial "$SERIAL"
```

The offline command selects exactly one request and response, removes
unrelated fields and writes `$CORRELATION_ID.jsonl` with mode 0600.
It refuses to overwrite an existing receipt. Publish just that file through
your trusted configuration delivery process. Allow the service to read it,
for example with a dedicated group and mode 0640. Keep the directory and
file free of group and public write permissions. Do not use symlinks.

**Recover in Approvals.** Open **Certificate signing needs attention**,
select **Check recovery evidence**, enter the reason and request one
recovery attempt. A queued request is still pending. The worker checks the
original signing inputs, serial, certificate and issuer against the original
audit device. It also checks the public key, names, validity, chain and
revocation status. A changed receipt or failed verification stops recovery.
Keep the evidence in place until verification finishes. Confirm **issued**
on the same request under **Decision lifecycle and history**, then check
deployment and the certificate served by the listener separately.

### Retry one Vault signing request after a verified refusal

A failed connection can hide a successful signature. Use this path only
when the original Vault audit device recorded an explicit refusal before
signing. It supports a denied signing permission and a role requiring an
RSA or EC key of a different type. A timeout, a missing record, a status
code alone and other errors do not qualify.

1. Check the existing request under **Approvals**. Give the displayed
   audit reference to the Vault administrator. Use the same protected
   device, original caller, complete log window and receipt directory
   described above. Verify the request and response against the selected
   mount and role. If Vault signed, use the serial procedure above.
2. Correct the configuration problem within your approved policy. For
   example, restore a mistakenly removed permission on the original
   signing path. If the policy deliberately excludes this key or service,
   stop. Follow the approval process for a replacement. Do not broaden
   the role, substitute another issuer or silently change the request.
3. On the Vault administrator's machine, stage a private refusal receipt.
   Choose exactly one of `--refusal` and `--serial`.

```sh
trstctl vault-recovery \
  --audit-log "$HOME/private/vault-window.jsonl" \
  --directory "$HOME/receipts/orders" \
  --reference "$CORRELATION_ID" --mount pki --role web-certs \
  --accessor-hmac "$SIGNING_ACCESSOR_HMAC" --refusal
```

4. Publish only that receipt as described above. In **Approvals**, select
   **Check recovery evidence**. An operator with `certs:read`, `certs:issue`
   and `identities:write` can review it, enter a reason, confirm the repair
   and select **Authorize one signing attempt**. The worker verifies the
   original CSR, common name, alternate names, lifetime and refusal with
   the device before it can send the same request to the same issuer.
5. Wait for **issued** on the original approval. An accepted retry only
   means that verification was queued. If Vault never receives the retry,
   check the receipt and audit device. If the new reply is lost, look up
   the **new** audit reference on the same approval. Recover a signed
   result using its own serial. If the second attempt was refused, stop
   and reconcile with your issuer. No third signing call is available.

For automation, read the original issuance result. A qualifying refusal
returns `retry.vault_refusal_sha256`. To authorize a new signature, include
that exact digest as `vault_refusal_sha256` alongside `request_key` and
`reason` in the issuance retry request. Keep the same body and
`Idempotency-Key` if the acknowledgement is lost. A changed receipt needs
fresh review. A certificate readback never uses the refusal field.

Continue with [Keep your existing CA](journeys/preserve-existing-ca.md): use the
configured registry ID in the lifecycle preview, and verify actual issuance,
product deployment and the listener separately. A registry row alone proves none
of those outcomes.

## Authority agreement

Authority agreement compares the certificate inventory with the internal CA's
issuance ledger. It helps identify certificates present on only one side or with
different revocation states. The Posture panel and
`GET /api/v1/reconcile/agreement` require `certs:read` and return only the
authenticated tenant's authorities, counts, resolution metrics and schedule status.

Add a schedule to the control plane's configuration file, using the tenant's
actual ID, then restart the control plane:

```json
{
  "reconcile": {
    "schedules": [{
      "tenant_id": "YOUR_TENANT_ID",
      "cadence": "1h",
      "jitter": "5m",
      "liveness": "24h",
      "authorities": [
        {"authority_id": "trstctl-self"},
        {"authority_id": "trstctl-ca"}
      ]
    }]
  }
}
```

`trstctl-self` reads captured certificates in the inventory; `trstctl-ca` reads
the internal CA ledger. Both compare certificates within that tenant's internal
CA jurisdiction. External-CA certificates and inventory entries without captured
certificate bytes do not participate in this comparison. This schedule does not
configure a connection to an external CA.

An external HashiCorp Vault or OpenBao server joins a round as its own authority
when the authority entry carries a `source` block:

```json
{"authority_id": "vault-prod", "source": {
  "kind": "vault",
  "address": "https://vault.internal:8200",
  "token_file": "/run/secrets/vault-observe-token",
  "namespace": "",
  "kv_mounts": ["secret"],
  "pki_mounts": ["pki"],
  "transit_mounts": ["transit"],
  "private_endpoint_cidrs": ["10.40.0.0/16"]
}}
```

The token is read from `token_file` at each observation and needs only list and
read rights on the metadata paths. The source observes KV v2 secret metadata
(path, current version, created and deleted times; the data path is never
requested), the certificates a PKI mount issued (issuer and serial, key
algorithm, validity, subject, revocation standing) and Transit key metadata.
List only the mounts whose universe the paired authority also observes: a
round compares whatever each authority asserts, so a KV-only Vault authority
paired with the certificate inventory witnesses presence divergence by
construction. Plain `http://` addresses and loopback dialing need
`"allow_insecure_loopback": true`; `private_endpoint_cidrs` widens the
SSRF-safe dialer to operator-owned ranges. Any authority id may carry a vault
source (`vault-prod`, `vault-dr` are separate authorities).

A KMIP server joins a round the same way, with a `kmip` source:

```json
{"authority_id": "kmip-hsm", "source": {
  "kind": "kmip",
  "address": "kmip.internal:5696",
  "server_name": "kmip.internal",
  "ca_file": "/run/secrets/kmip/ca.pem",
  "client_cert_file": "/run/secrets/kmip/observer.pem",
  "client_key_file": "/run/secrets/kmip/observer-key.pem",
  "max_objects": 10000
}}
```

The source speaks KMIP 1.4 over TLS with that client certificate and trusts only
`ca_file`; `server_name` defaults to the address host. Each observation opens one
connection, lists the objects the server shows that client with Locate (paged
with Maximum Items and Offset Items), reads each object's type, algorithm,
length, state and dates with Get Attributes, and reads a certificate's issuer and
serial from its value. Keys and secret objects are never fetched, so give the
certificate an account that can only locate objects and read their attributes.
An observation that cannot be complete fails rather than report part of the
server: more objects than `max_objects` (default 10000), or a server that does
not page with Offset Items. Templates and other object types that have no
reconciliation record are skipped. The TLS floor is 1.3; `"allow_tls12": true`
accepts a server whose TLS stops at 1.2, with AEAD suites only.
`allow_insecure_loopback` permits a loopback address (TLS is still used), and
`private_endpoint_cidrs` widens the SSRF-safe dialer as it does for Vault. An
authority id with no source block, such as `cloud-kms`, fails observation closed.

An external CA's issuance ledger joins a round as its own authority. Pair it with
an `inventory` authority: the certificate inventory scoped to the same CAs. Both
read only the CAs whose certificates are in `issuer_certificates_file` (a PEM
bundle) and only certificates unexpired at the observation, and both assert each
certificate's issuer and serial, read from its DER, and whether it is revoked:

```json
{"tenant_id": "YOUR_TENANT_ID", "cadence": "1h", "authorities": [
  {"authority_id": "inventory-ejbca", "source": {
    "kind": "inventory",
    "issuer_certificates_file": "/etc/trstctl/ejbca-issuing-ca.pem"
  }},
  {"authority_id": "ejbca-prod", "source": {
    "kind": "ejbca",
    "address": "https://ejbca.internal:8443",
    "server_name": "ejbca.internal",
    "ca_file": "/run/secrets/ejbca/server-ca.pem",
    "client_cert_file": "/run/secrets/ejbca/observer.pem",
    "client_key_file": "/run/secrets/ejbca/observer-key.pem",
    "issuer_certificates_file": "/etc/trstctl/ejbca-issuing-ca.pem",
    "ca_names": ["IssuingCA"],
    "private_endpoint_cidrs": ["10.40.0.0/16"]
  }}
]}
```

An `ejbca` source uses EJBCA's REST v2 certificate search: enable the **REST
Certificate Management V2** protocol and put the client certificate in an EJBCA
role that may view certificates. `address` is EJBCA's base URL; the source adds
`/ejbca/ejbca-rest-api` unless the URL already has a path. `ca_names` narrows the
search to those EJBCA CA names. The search covers active and revoked certificates
issued before the observation and expiring after it; on hold counts as revoked.
The source reads the count first, then pages in expiry order (`page_size`,
default 500; EJBCA allows up to 1000 once its Maximum Query Count is raised).
If the pages do not add up to the count, or there are more than `max_objects`
certificates (default 20000), the observation fails and the next round tries
again; a partial ledger never reads as drift. The TLS floor is 1.3 unless
`"allow_tls12": true`.

A `stepca` source reads step-ca's PostgreSQL database, because step-ca has no API
that lists what it issued:

```json
{"authority_id": "stepca-prod", "source": {
  "kind": "stepca",
  "dsn_file": "/run/secrets/stepca/observer.dsn",
  "issuer_certificates_file": "/etc/trstctl/stepca-intermediate.pem",
  "private_endpoint_cidrs": ["10.40.0.0/16"]
}}
```

`dsn_file` holds a PostgreSQL connection string. It is read at each observation
and is not kept. Use a role that has `SELECT` on step-ca's `x509_certs` and
`revoked_x509_certs` tables only. The source reads both tables in one read-only,
repeatable-read transaction, and fails past `max_objects` rows (default 20000).
step-ca's file backends (Badger, BoltDB) and its MySQL backend are not read. For
both kinds, `allow_insecure_loopback` permits a loopback address, and
`private_endpoint_cidrs` widens the SSRF-safe dialer as it does for Vault. The
store-backed ids `trstctl-self` and `trstctl-ca` take no source block.

An AWS KMS account joins a round with an `awskms` source, paired with a
`managed_keys` authority: the tenant's managed keys at that provider, from
trstctl's own record (A168):

```json
{"tenant_id": "YOUR_TENANT_ID", "cadence": "1h", "authorities": [
  {"authority_id": "managed-keys-aws", "source": {"kind": "managed_keys", "provider": "aws-kms"}},
  {"authority_id": "aws-kms-prod", "source": {
    "kind": "awskms",
    "region": "us-east-1",
    "access_key_id_file": "/run/secrets/aws/observer-access-key-id",
    "secret_access_key_file": "/run/secrets/aws/observer-secret-access-key",
    "max_objects": 10000
  }}
]}
```

The `awskms` source calls `kms:ListKeys`, `kms:DescribeKey`, `kms:ListResourceTags`
and `kms:GetKeyRotationStatus` and nothing else; give the credentials a policy with
exactly those. The files are read at each observation and wiped once the request
is signed; `session_token_file` adds a session token. By default the source
asserts only the keys trstctl tagged as its own when it created them
(`trstctl-managed-key-operation`); `"all_customer_keys": true` asserts every
customer-managed key, and AWS-managed keys are never asserted. A key trstctl
creates also records its tenant (`trstctl-tenant`), so in an account several
tenants share, a tenant's round never asserts a key tagged as another tenant's
(keys created before the tag existed carry none and are asserted as before). Each key is
asserted by its KeyId with its key spec, its state (enabled, disabled, or
scheduled for deletion) and, for symmetric keys, its rotation standing. The
`managed_keys` authority asserts what trstctl's record says the provider should
show: active and superseded keys enabled, revoked keys disabled, keys whose
deletion trstctl scheduled as scheduled for deletion until the provider's
longest waiting period has passed. A round then witnesses a key only the
account holds, a key only trstctl's record holds, and a key whose state differs.
Creation and deletion dates are compared when every cloud KMS source and
`managed_keys` authority in the round sets the same `"key_dates_since"` (an RFC
3339 time; A168-L3): for each key the provider created at or after it, the source
asserts the provider's own creation date and, once deletion is scheduled, its
deletion date, and the `managed_keys` authority the provider dates trstctl's
lifecycle results recorded (to the second on both sides) — so a deletion
rescheduled at the provider, or a covered key whose record has no provider date, is
witnessed as an attribute conflict. A key created before that moment is compared
without dates. Set it no earlier than the upgrade that records provider dates;
trstctl's own completion time is never compared, because it lags the provider's
creation by seconds. Config validation refuses a round where only some of those
authorities set it, or set different moments. A key only the account holds that
trstctl's own managed-key operation created — a generate or rotate still queued, or
failed after the provider acted, so trstctl never recorded the key — is witnessed
with a note naming that operation, its action and state, and
`GET /api/v1/managed-keys/operations/{operation_id}` to read it (A168-L4): every
provider adapter stamps the keys it creates with one digest of the operation (the
AWS `trstctl-managed-key-operation` tag, carried in the record's provenance; the
GCP and Azure key name), and the witness matches it against the tenant's
unfinished operations. `address` overrides the
regional endpoint (a VPC endpoint); `allow_insecure_loopback` and
`private_endpoint_cidrs` behave as they do for Vault. One account should hold
one tenant's managed keys: a round is scoped to a tenant, so another tenant's
keys in the same account read as keys only the account holds.

A Google Cloud KMS key ring and an Azure Key Vault vault join rounds the same
way (A168-L1): a `gcpkms` or `azurekv` source paired with a `managed_keys`
authority whose `provider` is `gcp-kms` or `azure-key-vault`:

```json
{"tenant_id": "YOUR_TENANT_ID", "cadence": "1h", "authorities": [
  {"authority_id": "managed-keys-gcp", "source": {"kind": "managed_keys", "provider": "gcp-kms"}},
  {"authority_id": "gcp-kms-prod", "source": {
    "kind": "gcpkms",
    "key_ring": "projects/acme-prod/locations/us-east1/keyRings/trstctl",
    "token_file": "/run/secrets/gcp/kms-observer-token"
  }}
]}
```

```json
{"tenant_id": "YOUR_TENANT_ID", "cadence": "1h", "authorities": [
  {"authority_id": "managed-keys-azure", "source": {"kind": "managed_keys", "provider": "azure-key-vault"}},
  {"authority_id": "azure-kv-prod", "source": {
    "kind": "azurekv",
    "address": "https://acme-prod.vault.azure.net",
    "token_file": "/run/secrets/azure/kv-observer-token"
  }}
]}
```

The `gcpkms` source lists the ring's crypto keys and each key's versions
(`cloudkms.cryptoKeys.list` and `cloudkms.cryptoKeyVersions.list`; the Cloud KMS
Viewer role grants them) and nothing else, following every page; `address`
overrides `https://cloudkms.googleapis.com`. The `azurekv` source lists the
vault's keys, each key's versions and its deleted keys, and reads each asserted
version's public key for its type (Key Vault's key list, get and list-deleted
permissions; nothing that signs, decrypts or changes a key), following
`nextLink` only on the vault's own host. Both read their bearer token from
`token_file` at each observation and wipe it afterwards. By default they assert
only the keys trstctl created, which they know by name: Cloud KMS key IDs
beginning `trstctl-g-` or `trstctl-r-`, Key Vault key names beginning
`trstctl-generate-` or `trstctl-rotate-`; `"all_customer_keys": true` asserts every
key. trstctl now labels (Cloud KMS) or tags (Key Vault) each key it creates with
its tenant (`trstctl-tenant`), so a tenant's round never asserts another
tenant's key, and keys created before the label carry none and are asserted as
before. Each key version is asserted under the identity trstctl's record uses —
the Cloud KMS version's resource name, or `keys/{name}/{version}` relative to
the vault — with its algorithm, its state (enabled, disabled, or awaiting
destruction or purge; a destroyed Cloud KMS version is gone) and, for Cloud KMS,
whether its key rotates on a schedule. The `managed_keys` authority asserts what
trstctl's record says each provider should show, as for AWS, and `key_dates_since`
compares the version's creation time and its scheduled destruction (Cloud KMS
`createTime`/`destroyTime`) or purge (Key Vault `created`/`scheduledPurgeDate`) the
same way.

### Quarantine release

When a round finds two authorities disagreeing, the authority the policy names is
quarantined and the tenant's orchestrated issuance is refused until the quarantine
is released. A quarantine is released on its own when a later round, run after it
was entered, finds every authority its witness compared in agreement; the release
event carries reason `converged` and that round's id. `GET
/api/v1/reconcile/quarantines` (`certs:read`) lists the tenant's open quarantines,
the authorities each witness compared, and whether an operator override can be
accepted.

When the cause is understood but the authorities will not converge, an operator
releases the quarantine with an override signed by a configured key. List each key
by the `key_id` an override presents and its PEM public key file:

```json
{
  "reconcile": {
    "quarantine_override_keys": [
      {"key_id": "ops-2026", "public_key_file": "/etc/trstctl/quarantine-override.pub.pem"}
    ]
  }
}
```

`POST /api/v1/reconcile/quarantines/release` (`policy:write`, with an
`Idempotency-Key`) takes the override: `tenant_id`, `authority_id`, `witness_id`
(from the list), `justification_ref`, `operator_id`, `key_id`, `signed_at` (Unix
seconds), `release_reason_text`, the signer's `algorithm` and `public_key_der`
(base64), and `signature` (base64): the key's SHA-256 signature over the compact
JSON object of the eight named fields in that order, with surrounding whitespace
trimmed. The route refuses an override for another tenant, one whose key or
signature does not match a configured key, and one that does not name an open
quarantine's current witness. With no key configured it accepts no override. A key
file that cannot be read or parsed stops the control plane at startup.

## Workload-held PCAS co-signers

An identity whose predecessor key lives in a workload agent (not in the isolated
signer) is registered with `predecessor_custody: "workload"`, the agent key's
public half and its proof of possession (`trstctl-agent --workload-genesis-proof`
with `--workload-tenant`, `--workload-identity`, `--workload-deployment` and
`--workload-predecessor-key` prints the request body; the proof is the key's
signature over that tenant, identity and deployment scope), and the agent serves the co-sign RPC with
`trstctl-agent --workload-cosign-listen`. The listener also requires
`--workload-cosign-approval-authority /path/to/authority-public.pem` and
`--workload-cosign-approval-state-dir /path/to/agent-only-state` to verify
independent request-bound approval and persist spent nonces, and
`--workload-cosign-signer-attestation-key /path/to/signer-attestation-public.pem`
to pin the isolated signer's successor-attestation public key (read it on the
signer host with `trstctl-signer --pcas-successor-attestation-key`; see the PCAS
operations runbook). The control plane reaches it through one entry per identity:

```json
{
  "pcas": {
    "workload_cosigners": [{
      "tenant_id": "YOUR_TENANT_ID",
      "identity_id": "spiffe://example.org/payments/api",
      "address": "payments-api.internal:9447",
      "tls_cert_file": "/etc/trstctl/cosign-client.crt",
      "tls_key_file": "/etc/trstctl/cosign-client.key",
      "peer_ca_file": "/etc/trstctl/cosign-agent-ca.pem",
      "peer_pin_hex": "<hex SHA-256 of the agent listener's SPKI>",
      "server_name": "payments-api.internal"
    }]
  }
}
```

A `host:port` endpoint needs all five TLS fields: the same pinned mutual TLS the
agent requires of its caller. `"address": "unix:/run/trstctl/cosign.sock"` reaches a
co-located agent over its owner-only socket and needs none. The identity's first
succession request runs the co-sign flow through this endpoint; after it the
successor key is in the signer and later successions need no agent.

An empty schedule list compares nothing. Each schedule needs a tenant ID and at
least two authority entries with nonempty IDs; use the two distinct authorities
above. Missing, invalid or nonpositive duration values use defaults: one hour for
cadence, five minutes for jitter and 24 hours for liveness. An authority's optional
`liveness` value inherits the schedule value when omitted.

`collecting` indicates that this tenant has a configured schedule. It does not
prove that collection succeeded. Check control-plane logs for `xrec round failed`
when investigating a failed comparison. `replay_watermark` is the last event
sequence consumed for this tenant; it is not the time of the last comparison.
Zero open witnesses alone do not establish agreement or current authority health.

## Notifications

### Slack app (`slack_app`, N8, A277)

Register an app at Slack with the bot scopes `chat:write`, `channels:read`,
`groups:read`, `channels:history` and `groups:history` (the last two let a retried
approval post find the first instead of posting twice, N8-L1; an install made before
they were asked for checks nothing until it is installed again), a `/trstctl` slash
command, interactivity, and the redirect URL
`<public_url>/integrations/slack/oauth/callback` (the installing member's browser follows
it; Slack never calls it).

Recommended — **Socket Mode** (A277): turn on Socket Mode in the app, create an app-level
token with `connections:write`, and give it as `app_token_ref`. trstctl opens the
connection itself (an outbound WebSocket), and Slack delivers slash commands and button
presses over it, so no Slack endpoint is served and nothing reaches the control plane from
the internet:

```json
{"slack_app": {"client_id": "1234.5678", "client_secret_ref": "env:TRSTCTL_SLACK_CLIENT_SECRET",
  "app_token_ref": "env:TRSTCTL_SLACK_APP_TOKEN", "public_url": "https://trstctl.example.com"}}
```

Alternatively, request URLs (N8): give `signing_secret_ref` instead of `app_token_ref` and
point interactivity at `<public_url>/integrations/slack/interactions` and the slash command
at `<public_url>/integrations/slack/commands`; those two endpoints are then served, and
every request on them must carry Slack's signature. The two modes are exclusive.

`api_base` (default `https://slack.com`) with `allow_private_api` and
`private_egress_cidrs` points at a private stand-in. Startup refuses a partial block.
Tenants install the app themselves (see approvals in
[policy and governance](features/policy-and-governance.md)).

A notice that has no channel to go to yet is not a failure. It waits without using up
attempts, goes out as soon as a channel is saved or the control plane starts with one in
its settings, and ends as failed after 14 days with
`notification_no_channel_expired`; after you add a channel, queue it again from the inbox or
with `trstctl-cli notifications requeue`. Until then `trstctl-cli notifications list` shows it
as pending with `notification_receiver_not_configured`.

Notification channels are off until an operator configures them. When enabled, lifecycle
expiry alerts are written to the `notification.*` outbox first, then delivered by the
registered channel workers. Tenant-scoped routing policy authoring and channel-test
delivery are served from the console. Tenant-authored channel credentials must use
canonical `secret://name` references in that tenant's secret store; a channel row
cannot name a control-plane file or environment variable. Process-configured
bootstrap channels can still use operator-managed secret files.

A tenant can deliver to a private HTTPS receiver after the deployment operator
adds a grant for that tenant. This grants network reachability; the receiver's
certificate must still chain to a trusted CA. Tenants can save their endpoint
and credential reference, but cannot create or widen the grant.

Set the grant in deployment configuration, then restart the control plane:

```json
{
  "notifications": {
    "tenant_private_egress": [
      {
        "tenant_id": "11111111-1111-1111-1111-111111111111",
        "cidrs": ["10.40.0.9/32"],
        "reason": "Tenant alert receiver"
      }
    ]
  }
}
```

The default is no grant. Each tenant has at most one entry, with one or more
exact private network CIDRs; prefer a `/32` or `/128` for one receiver.
Startup rejects an invalid or empty tenant UUID, duplicate tenant entries,
wildcards, host bits, ranges extending into public space, loopback, link-local
and metadata ranges. Neither a grant nor a tenant channel enables HTTP.
Removing a grant blocks the next delivery after restart, including an endpoint
saved earlier. DNS answers are checked at each socket dial, redirects keep the
same origin, and air-gap destination rules also apply. A delivery receipt proves
receiver acceptance, not downstream incident handling.

A tenant baseline, and a Provider tenant template built from one, may name a
webhook at a private address (A223-L1). Recording it accepts any address an
operator could grant (RFC 1918 or unique-local; never loopback, link-local, CGNAT
or a metadata address). Applying it to a tenant checks that tenant's grant: a
tenant without one gets that channel refused with the reason and the rest of the
baseline applied.

The Alerts and delivery console lets an operator edit or delete saved tenant channels
and routing policies from their cards. A channel update replaces the entire channel.
The API hides configured endpoint URLs and credential references on readback, so the
edit form requires the operator to re-enter those write-only values when present;
leaving them blank must not silently erase a working destination. Deletion shows the
exact channel or policy ID, explains the routing consequence, and requires its display
name before the API call. Read the channel and policy lists again after a change;
the console cache alone is not delivery proof.
When editing a routing policy, the console carries through existing severity mappings
that its form does not display and the saved digest timezone in both the preview and
replacement request.

### Set up and verify Slack

1. Open **Alerts and delivery → Channels & test** and inspect the current Slack
   destination. A shared server destination can receive tests from several
   workspaces. Keep the subject free of confidential information.
2. Use **Add channel** for a new workspace setting or **Edit** for an existing
   one. Choose Slack and enter the HTTPS incoming webhook URL for the intended
   conversation. Protect the URL like a password. Leave the credential reference
   blank for a new Slack destination. Save with **enabled** checked.
3. Select the destination, enter a unique test subject and use **Queue test**
   once. **Check delivery** reads the same job without sending another message.
   A matching receipt records receiver acceptance. Confirm the subject in the
   intended conversation and have the responder acknowledge the actual alert.
4. If the destination changed, review the new settings and queue a fresh test.
   Each queued test records its source and a revision. Workspace channels
   use the saved revision. Built-in server channels use a keyed identifier
   derived from the configured destination. Restarting with the same settings
   can resume the original test. A change of source, saved workspace revision,
   server address or routing key requires a new test. An older test without a
   verifiable destination also stops with `notification_test_destination_changed`.
   The worker stops retrying at that point. The requeue API returns HTTP 409
   for that obsolete test even if the previous address is later restored.
   Custom channels without a stable identifier require a fresh test on restart.

A saved workspace setting takes priority for its channel family, including
for ordinary alerts and scheduled report notifications. Turning it off pauses
that family in the workspace. **Deleting it can resume delivery through the
shared server destination immediately.** Review the confirmation first.
The channel API reports this fallback as `server_fallback_configured` without
exposing an address. Other workspaces and separate personal notices retain
their own settings.

### Why a mail did not go out

A mail that cannot be delivered stays queued and retries. **Last error** (and
`last_error` in the API and `notifications list`) names where the exchange stopped, in
one of these classes. The relay's own text is never stored.

| Class | What to check |
| --- | --- |
| `notification_mail_unreachable` | No route, or the relay refused the connection. Check the relay's address and port, and that it runs. |
| `notification_mail_name_not_found` | The relay's name does not resolve. Check it for typing mistakes and DNS on the control plane. |
| `notification_mail_tls_refused` | The relay offers no STARTTLS or its certificate is not trusted. |
| `notification_mail_sign_in_refused` | The relay refused the user name or password, or offers no sign-in. |
| `notification_mail_recipient_refused` | The relay refused the recipient's address. |
| `notification_mail_refused` | The relay refused the sender or the message. |
| `external_delivery_timeout` | The relay did not answer in time. |

A notice for a chat, ticket, webhook or collector channel uses the same idea:
`notification_channel_unreachable` (the address did not answer),
`notification_channel_name_not_found` (the host name did not resolve),
`notification_channel_tls_refused` (the secure connection failed),
`notification_channel_sign_in_refused` (the receiver answered 401 or 403) and
`notification_channel_refused` (any other error status).

The log line `outbox delivery failed`, **Last error**, and the channel's card on
**Notifications** also give the channel, the host and port that the installation is set to
use, and the receiver's short code (`SMTP 550` or `HTTP 503`). They never show the address of
a webhook, a token, a password or the body of an answer.

### When a channel delivers nothing

A channel counts as failing when it has failed three times in a row, or when a notice has
waited for it for five minutes. Home then says so with the channel's name, since when, how many
notices wait and a link to **Notifications**, and the card of the channel shows the reason.
The line goes away with the first delivery. An address that the mail server refuses for one person
does not count: the notice itself shows it. On the third failure the installation also reports
the failure through any other channel it has: once for an outage, and once a day while it lasts.
With only one channel, Home and the log are the only places that say so, so set up a second
channel (for example Slack beside mail) to learn when the first one stops.

**Test** on a channel shows the same reason, host and port as soon as the first attempt fails.

### Recover a blocked alert

In **Alerts and delivery**, open **Review details** on the failed warning.
A missing receiver means the route needs a channel. **Destination blocked**
means the server refused a connection under local outbound policy. Check the
receiver address, the deployment allowlist and the private network grant for
that channel. Use a trusted HTTPS endpoint in production.

A webhook receiver on the control plane's own machine, such as a Slack emulator
at `http://127.0.0.1`, needs two settings together, in addition to the enabled
channel and its URL. For Slack they are
`TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_INSECURE_HTTP=true`, which permits the
development HTTP scheme, and
`TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_PRIVATE_CIDRS=127.0.0.1/32`, which permits that
exact address. Either one alone leaves the request blocked and the notice reads
"Destination blocked". Teams, SMS and SIEM have the same pair under their own
names (`TRSTCTL_NOTIFICATIONS_<CHANNEL>_ALLOW_INSECURE_HTTP` and
`TRSTCTL_NOTIFICATIONS_<CHANNEL>_ALLOW_PRIVATE_CIDRS`). Restart the control plane after
changing these settings. Tenant-authored channels still require HTTPS and cannot
target loopback.

Under **Channels & test**, queue a test and confirm its arrival at the receiver.
**History** keeps every test. A queued or successful test does not count as a
critical incident. A failed attempt still needs attention. For an exhausted
warning, select **Retry delivery** on the original alert and verify its own
receipt. Check the affected certificate on the live endpoint before declaring
the incident resolved.

### Renewal and email delivery

Renewal-failure alerts link to the exact identity and retain its owner name and
contact at the failure. When a completed deployment or rollback receipt exists,
the alert also captures that certificate's fingerprint, serial, expiry, receipt
ID and receipt time. The console labels this as the last recorded deployment:
it does not prove what a listener serves now. An issued but uninstalled successor
cannot supply that deadline. Missing receipt or certificate metadata remains
unknown, and older alerts are not backfilled from today's inventory.

Retries after a rolled-back database transaction retain the original alert
snapshot. Automatic routing is resolved when delivery runs; an absent policy ID
in the alert is not proof that no routing policy was used. Owner contact metadata
does not change the configured channel's recipient list.

Native SMTP delivery bounds the entire connection and protocol exchange to ten
seconds, including the greeting, STARTTLS, authentication, message acceptance and
QUIT. A shorter caller deadline takes precedence; normal notification fanout gives
each channel five seconds. Cancellation closes the connection. If the relay offers
STARTTLS, its certificate must pass system-root and exact-hostname verification.
An acknowledgment lost after message submission can cause a duplicate on retry;
email delivery is at least once.

Email subjects name the alert condition and affected subject, capped at 160
Unicode characters. The full alert, including certificate, owner, deadline and
diagnostic detail, remains in the plain-text UTF-8 body. Long or non-ASCII subjects
use folded MIME encoded words; the body uses quoted-printable encoding.

Each message includes a UTC `Date` recording when that attempt was rendered and
a `Message-ID` bound to the exact outbox command, payload, sender and recipients.
Retries retain that ID across process restarts; separate commands with identical
text receive different IDs. A stable ID helps receivers recognize duplicate
copies but does not guarantee that they suppress them. Direct notification SDK
calls without an outbox envelope use the full alert as their identity, so callers
must provide distinct operation IDs to distinguish otherwise identical alerts.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED` | `false` | Enable SMTP email delivery. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR` | empty | SMTP relay `host:port`. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_FROM` | empty | RFC 5322 From address. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_TO` | empty | Comma-separated recipient addresses. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_USERNAME` | empty | Optional SMTP username. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_PASSWORD` / `TRSTCTL_NOTIFICATIONS_EMAIL_PASSWORD_FILE` | empty | Optional SMTP password as bytes or a file. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_REQUIRE_TLS` | `false` | Refuse an SMTP relay that does not offer STARTTLS (a relay on the loopback interface is exempt), so the relay password and the mail never cross the network in the clear (N0209). The ACME email relay has the same switch, `protocols.acme_email.relay_require_tls`. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS` | `false` | Let the email channel address one person (A258-L2): an emergency grant's notice to each approver by name goes to that approver's own address, from the tenant's member records, instead of the recipient list. A bare address only; anything else is refused and nothing is sent. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_OWNER_NOTICES` | `false` | Send a separate expiry email to one eligible owner or designated backup. Requires email and named recipients. Configure permitted domains before enabling this. See [personal expiry email](features/policy-and-governance.md#personal-expiry-email). |
| `TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_RESPONSE_WINDOW` | `24h` | Time for each personal recipient to accept before the next escalation. Set a duration from `1m` to `168h`. A new deadline never exceeds an equal share of the time that is left, for this person, each remaining backup and the team. When the certificate shortens it, the message and the page say so and name the time the certificate ends. |
| `TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENT_DOMAINS` | empty | Comma-separated mail domains a named notice may go to (exact domain match, no subdomains). When set, a member outside these domains cannot receive a named notice, so tenant-written addresses cannot aim the relay at arbitrary recipients. Empty allows every address. |
| `TRSTCTL_NOTIFICATIONS_SLACK_ENABLED` | `false` | Enable Slack incoming-webhook delivery. |
| `TRSTCTL_NOTIFICATIONS_SLACK_WEBHOOK_URL` | empty | Slack incoming-webhook URL. |
| `TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_PRIVATE_CIDRS` | empty | Comma-separated exact private CIDRs the Slack webhook may resolve into (an internal relay or proxy); everything else stays behind the SSRF guard. |
| `TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_INSECURE_HTTP` | `false` | Loopback-only `http://` for a development emulator; never plaintext to a non-loopback host. |
| `TRSTCTL_NOTIFICATIONS_TEAMS_ENABLED` | `false` | Enable Microsoft Teams incoming-webhook delivery. |
| `TRSTCTL_NOTIFICATIONS_TEAMS_WEBHOOK_URL` | empty | Teams webhook URL. |
| `TRSTCTL_NOTIFICATIONS_TEAMS_ALLOW_PRIVATE_CIDRS` | empty | Exact private CIDRs the Teams webhook may resolve into. |
| `TRSTCTL_NOTIFICATIONS_TEAMS_ALLOW_INSECURE_HTTP` | `false` | Loopback-only `http://` for a development emulator. |
| `TRSTCTL_NOTIFICATIONS_SMS_ENABLED` | `false` | Enable SMS gateway delivery. |
| `TRSTCTL_NOTIFICATIONS_SMS_ENDPOINT` | empty | HTTPS endpoint for the operator SMS gateway. |
| `TRSTCTL_NOTIFICATIONS_SMS_FROM` | empty | Optional sender label or number. |
| `TRSTCTL_NOTIFICATIONS_SMS_TO` | empty | Comma-separated SMS recipients. |
| `TRSTCTL_NOTIFICATIONS_SMS_TOKEN` / `TRSTCTL_NOTIFICATIONS_SMS_TOKEN_FILE` | empty | Optional gateway bearer token as bytes or a file. |
| `TRSTCTL_NOTIFICATIONS_SMS_ALLOW_PRIVATE_CIDRS` | empty | Exact private CIDRs the SMS gateway may resolve into. |
| `TRSTCTL_NOTIFICATIONS_SMS_ALLOW_INSECURE_HTTP` | `false` | Loopback-only `http://` for a development emulator. |
| `TRSTCTL_NOTIFICATIONS_SIEM_ENABLED` | `false` | Enable SIEM collector delivery. |
| `TRSTCTL_NOTIFICATIONS_SIEM_ENDPOINT` | empty | HTTPS endpoint for the SIEM collector or forwarding gateway. |
| `TRSTCTL_NOTIFICATIONS_SIEM_TOKEN` / `TRSTCTL_NOTIFICATIONS_SIEM_TOKEN_FILE` | empty | Optional collector bearer token as bytes or a file. |
| `TRSTCTL_NOTIFICATIONS_SIEM_SOURCE` | `trstctl` | Source label in SIEM events. |
| `TRSTCTL_NOTIFICATIONS_SIEM_ALLOW_PRIVATE_CIDRS` | empty | Exact private CIDRs the SIEM collector may resolve into (the usual case: a collector on the operator's own network). |
| `TRSTCTL_NOTIFICATIONS_SIEM_ALLOW_INSECURE_HTTP` | `false` | Loopback-only `http://` for a development emulator. |
| `TRSTCTL_NOTIFICATIONS_PAGERDUTY_ENABLED` | `false` | Enable native PagerDuty Events API v2 delivery. |
| `TRSTCTL_NOTIFICATIONS_PAGERDUTY_ENDPOINT` | PagerDuty public Events v2 endpoint | Override the enqueue URL; production endpoints must use HTTPS. |
| `TRSTCTL_NOTIFICATIONS_PAGERDUTY_ROUTING_KEY` / `TRSTCTL_NOTIFICATIONS_PAGERDUTY_ROUTING_KEY_FILE` | empty | PagerDuty integration routing key. Set exactly one when enabled; the file form keeps the key out of the environment. |
| `TRSTCTL_NOTIFICATIONS_PAGERDUTY_TIMEOUT` | `10s` | Bounded Events API request deadline. |
| `TRSTCTL_NOTIFICATIONS_PAGERDUTY_ALLOW_PRIVATE_CIDRS` | empty | Comma-separated exact private CIDRs allowed by the SSRF-safe client for an operator-run gateway. |
| `TRSTCTL_NOTIFICATIONS_OPSGENIE_ENABLED` | `false` | Enable native OpsGenie Alert API v2 delivery. |
| `TRSTCTL_NOTIFICATIONS_OPSGENIE_ENDPOINT` | OpsGenie public Alert API endpoint | Override the create-alert URL; production endpoints must use HTTPS. |
| `TRSTCTL_NOTIFICATIONS_OPSGENIE_API_KEY` / `TRSTCTL_NOTIFICATIONS_OPSGENIE_API_KEY_FILE` | empty | OpsGenie API key. Set exactly one when enabled; the file form keeps the key out of the environment. |
| `TRSTCTL_NOTIFICATIONS_OPSGENIE_TIMEOUT` | `10s` | Bounded Alert API request deadline. |
| `TRSTCTL_NOTIFICATIONS_OPSGENIE_ALLOW_PRIVATE_CIDRS` | empty | Comma-separated exact private CIDRs allowed by the SSRF-safe client for an operator-run gateway. |

PagerDuty and OpsGenie credentials are copied into locked, non-dumpable memory at
startup and wiped on shutdown. Both integrations send deterministic vendor idempotency
identifiers, require the vendor's exact acceptance receipt, and redact remote error
bodies. `*_ALLOW_INSECURE_HTTP` exists only for a loopback development emulator; even
when set, it cannot enable cleartext delivery to a non-loopback host.

The same private-egress policy applies to the Slack, Teams, SMS, and SIEM channels:
`*_ALLOW_PRIVATE_CIDRS` names the exact private ranges that one channel may resolve
into, entries are validated at config load (no wildcard, no host bits), and the
channel then uses the same bounded SSRF-safe client as the incident channels, with
the air-gap guard wrapped when air-gap mode is on. A channel with no policy keeps the
public-HTTPS-only default. Tenant-authored channels never inherit any of these
allowances; they remain public-HTTPS-only.

## Code signing

The shipped code-signing routes stay fail-closed until `code_signing.enabled` is true.
Tenant-to-key and tenant-to-OIDC associations are structured JSON only: putting these
parallel lists in environment variables increase the risk of attaching one tenant's
trust to another tenant. A minimal key-backed plus GitHub Actions keyless configuration
looks like this:

```json
{
  "code_signing": {
    "enabled": true,
    "keys": [{
      "tenant_id": "tenant-acme",
      "id": "release-key",
      "handle": "acme-release-code-signing",
      "algorithm": "ecdsa-p256",
      "create_if_missing": true
    }],
    "github_oidc_tenants": [{
      "tenant_id": "tenant-acme",
      "issuer": "https://token.actions.githubusercontent.com",
      "audience": "sigstore",
      "jwks_file": "/run/trstctl/github-actions-jwks.json",
      "allowed_owners": ["acme"],
      "allowed_owner_ids": ["123"],
      "allowed_repository_ids": ["456"]
    }],
    "ephemeral_algorithm": "ecdsa-p256",
    "rekor": {
      "endpoint": "https://rekor.example.com/api/v1/log/entries",
      "timeout": "10s",
      "log_public_key_file": "/run/trstctl/rekor-log-public-key.pem"
    }
  }
}
```

Use ID strings from the configured issuer. When both arrays contain IDs, the
token must match an entry in each. `allowed_owners` optionally checks the
owner's display name in addition to the IDs. A previously configured tenant
entry with only owner names is omitted from GitHub keyless verification and
produces an operator warning at startup. Add IDs in the tenant's configuration
and restart all affected control-plane processes during the
[GitHub OIDC cutover](runbooks/upgrade-rollback.md#github-oidc-trust-pins).

`create_if_missing` provisions a `code-sign`-purpose-constrained handle inside the
separate signer process; the control plane never receives the private key.
`allowed_issuer_sha256` (optional) lists SHA-256 fingerprints of the CA certificates a
chain attached through the API may come from; with it set, a chain that holds none of
them above its leaf is refused.
`certificate_chain_file` (optional) names a PEM chain, leaf first, that a CA issued
for the key; startup refuses a chain whose leaf does not carry the key's public key
or lacks the `codeSigning` extended key usage. trstctl serves it at
`GET /api/v1/code-signing/keys/{key_id}/certificate` for stock signing tools, and
`POST /api/v1/code-signing/keys/{key_id}/csr` returns a certificate request the key
signs inside the signer. A changed file takes effect at the next start; a chain
attached through the API (`PUT /api/v1/code-signing/keys/{key_id}/certificate`, P9-L1)
takes effect at once on every replica and wins over the file.
`managed_key_provider` and `managed_key_id` bind a code-signing key held in an HSM or
cloud KMS — an Enterprise managed key created with `POST /api/v1/managed-keys` — instead
of a signer handle, and cannot be combined with `handle`, `create_if_missing` or
`require_dual_control`. Startup checks the key is active and of `algorithm`. The signer
needs its managed-key providers (`--managed-keys-config`) and an independent sign
authorizer (`signer.auth_token_command`): every signature runs in the HSM or KMS through
the isolated signer, which journals it by the signing command so a retried command gets
the same signature. Keyless
requests also create and destroy their one-use key inside that signer. Pin the Rekor
log public key from the Rekor operator's authenticated distribution channel. Startup
fails if this trust anchor is absent or malformed, and every outbox delivery verifies
the returned signed-entry timestamp against it before acknowledging the row.

Code signing uses the shared live policy controls rather than a decorative, code-only
allow list. With `ca.policy.enabled=true`, OPA receives action `code_sign`, the
authenticated actor, the configured key ID (or `keyless:<verified-san>`), and
`attrs.digest_sha256`; evaluation errors and policy-pool saturation fail closed. With
`ca.policy.require_approval=true`, the first request is refused (`403`) with
`approval_required:codesign:<sha256> request_id=<id> intent_digest=<digest>`, and an
immutable approval request is recorded. A distinct `certs:issue` approver grants it with
`POST /api/v1/approval-requests/{id}/approvals` (`{"intent_digest": "<digest>"}`) or refuses
it with `POST /api/v1/approval-requests/{id}/denials` (with a `reason`). Repeating the same
request with the same `Idempotency-Key` then signs once and consumes the approval; the
resource hash binds tenant, authenticated requester, key/keyless identity, artifact type
(which carries the signing mechanism), exact digest and the idempotency key, so a changed
artifact, another signer, key or mechanism, a new key or another tenant needs its own
approval, and an expired request cannot be granted. The signing clients in
`clients/signing` hold a pending request open for up to `TRSTCTL_APPROVAL_WAIT` (default
`10m`).

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_CODE_SIGNING_ENABLED` | `false` | Enable production assembly of the served key-backed and keyless routes. |
| `TRSTCTL_CODE_SIGNING_EPHEMERAL_ALGORITHM` | `ecdsa-p256` | Algorithm for isolated one-use keyless keys; currently only P-256 is accepted. |
| `TRSTCTL_CODE_SIGNING_TRANSPARENCY` | `required` | Also `code_signing.transparency`. `required` publishes every signature to the Rekor log. `off` is for installations without any log: each signature is recorded as not logged. `ca.governance_mode=regulated` refuses `off`, and `off` cannot be combined with a Rekor endpoint or log key. |
| `TRSTCTL_CODE_SIGNING_REKOR_ENDPOINT` | Sigstore public Rekor v1 endpoint | HashedRekord create endpoint. Production endpoints must use HTTPS. |
| `TRSTCTL_CODE_SIGNING_REKOR_TIMEOUT` | `10s` | Bounded create/readback deadline. |
| `TRSTCTL_CODE_SIGNING_REKOR_LOG_PUBLIC_KEY_FILE` | empty | Required PEM PKIX public key used to verify Rekor signed-entry timestamps. |
| `TRSTCTL_CODE_SIGNING_REKOR_ALLOW_PRIVATE_CIDRS` | empty | Also `code_signing.rekor.allow_private_cidrs`. Comma-separated exact private CIDRs allowed for an operator-run Rekor deployment. |

`TRSTCTL_CODE_SIGNING_REKOR_ALLOW_INSECURE_HTTP` is accepted only for a loopback
development emulator. It cannot relax transport security for a remote Rekor service.

### Without a transparency log

A transparency log is a public, append-only list of what was signed, so that anyone can
check later that a signature was not made in secret. A closed network may have none. Set
`code_signing.transparency` to `off` then. trstctl logs a warning once at each start, and
every signature says that it is not logged: in the API and command-line answers, in the
`codesign.completed_not_logged` event that evidence exports carry, and on the Software
Trust page.
Nothing is queued for publication, and a signature made this way has no Rekor bundle.

### Your own log

A log on this machine or on a private network has a private address, and trstctl does not
connect to one unless you allow its range. For a log on this machine, set
`TRSTCTL_CODE_SIGNING_REKOR_ALLOW_PRIVATE_CIDRS=127.0.0.0/8` as well as
`TRSTCTL_CODE_SIGNING_REKOR_ALLOW_INSECURE_HTTP=true`. When the log is refused, the
signing operation stays `pending` and says why in `transparency_error` and
`transparency_hint`, which `trstctl-cli code-signing identities` and the Software Trust
page show: `rekor_address_private` (the address is private and not allowed),
`rekor_connection_failed` (nothing answered), `rekor_answer_refused` (the log answered
with an error status) or `rekor_receipt_not_matched` (the receipt does not match the
signature or the pinned log key). trstctl tries again until the cause is fixed.

## Telemetry

Telemetry is **off by default** and never sends anything unless you opt in. When
enabled, it sends only coarse, anonymized, non-PII data to a collector you name.
The project operates no public telemetry collector, so there is no default
endpoint: enabling telemetry without `TRSTCTL_TELEMETRY_ENDPOINT` is a
configuration error and trstctl refuses to start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_TELEMETRY_ENABLED` | `false` | Set `true` to opt in. A malformed value is ignored (stays off). |
| `TRSTCTL_TELEMETRY_ENDPOINT` | empty | Required when telemetry is enabled; must be an absolute `https` URL for a collector you operate. There is no default. |
| `TRSTCTL_TELEMETRY_INTERVAL` | `24h` | Reporting interval. |
| `TRSTCTL_TELEMETRY_INSTANCE_ID_FILE` | `data/telemetry/instance-id` | Local file holding the random anonymous instance ID. Required when telemetry is enabled. |

See [Telemetry](telemetry.md) for exactly what is and is not collected.

## Air-gap and outbound egress

Air-gap mode arms the no-phone-home outbound HTTP(S) guard. It is off by default;
when enabled, public destinations are blocked unless you explicitly allow a host
or CIDR. It is intended for disconnected networks and is paired with the Helm
`values-airgap.yaml` overlay described in [Air-gapped install](airgap.md).

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AIRGAP_ENABLED` | `false` | Set `true` to deny public outbound HTTP(S) unless a host or CIDR is allowlisted. |
| `TRSTCTL_AIRGAP_ALLOW_PRIVATE` | `true` | Allows loopback, private, and link-local IP destinations. Leave true for private PostgreSQL/NATS/OTLP/local model endpoints. |
| `TRSTCTL_AIRGAP_ALLOW_HOSTS` | — | Comma-separated host allowlist for operator-owned local services such as `otel-collector.observability.svc`. Hosts only; URLs are rejected. |
| `TRSTCTL_AIRGAP_ALLOW_CIDRS` | — | Comma-separated CIDR allowlist for private service ranges, e.g. `10.0.0.0/8,172.16.0.0/12`. Invalid CIDRs fail startup. |
| `TRSTCTL_TRUST_DISTRUST_FILE` | — | Optional JSON file with the entries to add (format and example: [weak keys](security/weak-keys.md#adding-a-ca-to-the-distrust-list)). Its entries extend the runtime distrust list used by HTTP transports, core and Enterprise directory binds, verified-TCP/SMTP clients, the control-plane and step-ca PostgreSQL connections, and Redis/PostgreSQL/MongoDB/MySQL gateway sign-ins. Other non-HTTP TLS clients are not yet covered, so this file is not a universal credential-exposure kill switch. The shipped entries always apply and cannot be removed here; a malformed file fails startup. |
| `TRSTCTL_TRUST_WEAK_KEY_BLOCKLIST_FILES` | — | Comma-separated operator-supplied blocklists of known-compromised RSA keys in Debian's `openssl-blacklist` format (for example the 2008 Debian OpenSSL lists); the weak-key checks flag any key on them. trstctl ships no list. A missing, empty or malformed file fails startup. See [Weak keys](security/weak-keys.md). |
| `TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS` | — | JSON array of env credential bindings (see [Outbound env credential bindings](#outbound-env-credential-bindings)): each `env:NAME` reference that API-authored discovery sources, cloud machine changes, audit feeds and response integrations may name, bound to one tenant, its integration kinds and exact destination origins. The API refuses an unbound reference before any event or outbox row (exactly for Azure and Google workload identities, AWS cloud machine entitlements and cloud changes, audit feeds and response integrations; best-effort for the other discovery kinds), and the worker always refuses it. Malformed JSON fails startup. |
| `TRSTCTL_OUTBOUND_ENV_CREDENTIAL_REFS` | — | Retired. The old comma-separated, process-wide list approves nothing: startup names each entry no binding covers (an entry that is not a well-formed env name is only counted), and every use of a reference no binding covers is refused. |

When `TRSTCTL_AIRGAP_ENABLED=true`, trstctl rejects
`TRSTCTL_TELEMETRY_ENABLED=true` and `TRSTCTL_AI_MODEL_MODE=cloud` at startup.
Local OTLP collectors and local AI runtimes are still allowed when their hosts or
CIDRs are private or explicitly allowlisted.

### Outbound env credential bindings

Some integrations a tenant configures through the API send a credential that only
the operator holds: a cloud reader token file, an AWS STS session, a Vault, Splunk or
Jira token. The tenant names it by an `env:NAME` reference; the control-plane process
holds the value. A binding says which one tenant may name that reference, for which
integration kinds, and the exact origins its value may be sent to, so no tenant can
point another tenant's credential, or its own, at a collector the operator never
approved.

The worker is what guarantees this. Each integration resolves a reference only for the
tenant and the integration kind it runs for, checks the binding immediately before it
reads the environment variable, and pins every HTTP client it hands the value to: a
request to any origin the binding does not name, a redirect or a token service a
provider points to included, is refused before it is dialed. A declaration stored
before the operator changed a binding, or by any path that skipped the API's check,
therefore sends nothing outside its binding; its run fails with the same reason.

The API also checks a declaration before it writes an event. For Azure and Google
workload identities, AWS cloud machine entitlements and cloud changes, audit feeds and
response integrations the check is exact: the tenant, the integration kind and the
origin of every endpoint the reference is sent to, the provider's defaults included,
must be covered by the tenant's bindings for that reference and integration. For the other discovery kinds it is best-effort: it reads
`*_ref` keys in their exact case and takes destinations only from sibling endpoint and
URL keys, while the worker reads keys in any case and derives some destinations from
other fields (an AWS endpoint from the Region, a provider's default when `endpoint` is
empty). Such a declaration can be stored, and the worker's pin refuses its run.

| Field | Meaning |
| --- | --- |
| `ref` | The `env:NAME` reference (`NAME`: letters, digits and `_`, not starting with a digit). |
| `tenant_id` | The UUID of the one tenant that may name it. There is no wildcard; to share a reference with a second tenant, add a second binding that names that tenant. |
| `integrations` | The integration kinds that may use it: a discovery source kind (`azure_machine_identity`, `gcp_machine_identity`, `cloud_machine_entitlement`, `cloud_certificate`, `cloud_secret`, `secret_store`, `cloud_access_key`, `cloud_kms_key`, `load_balancer_tls`, `cloud_network_path`, `oauth_grant`), a secret scan's `secret_third_party` or `secret_repo` connection, `cloud_machine_change` (the writer session of a reviewed cloud change), `audit_feed` or `response_integration`. |
| `origins` | Every origin the value may be sent to, as `scheme://host[:port]` with no path: `https`, `http`, `syslog+tls` or `relp+tls`. A scheme's default port (443, 80, 6514) may be left out. Name the provider's default endpoints too when the integration uses them, for example `https://graph.microsoft.com` and `https://management.azure.com` for Azure workload identities or `https://secretmanager.googleapis.com` for Google Secret Manager. |

Origins by provider. Bind each origin the integration sends to; when a declaration
sets an endpoint field, bind that origin instead of the default.

| Provider | Origins |
| --- | --- |
| AWS | `https://iam.amazonaws.com`; per Region `https://secretsmanager.<region>.amazonaws.com`, `https://acm.<region>.amazonaws.com`, `https://kms.<region>.amazonaws.com`, `https://ec2.<region>.amazonaws.com` and `https://elasticloadbalancing.<region>.amazonaws.com` (an attack-path source reads both) |
| Google Cloud | `https://iam.googleapis.com`, `https://cloudresourcemanager.googleapis.com`, `https://logging.googleapis.com` (workload identities with an activity lookback), `https://policyanalyzer.googleapis.com` (a service-account key's last use), `https://secretmanager.googleapis.com`, `https://certificatemanager.googleapis.com`, `https://compute.googleapis.com` |
| Microsoft | `https://graph.microsoft.com`, `https://management.azure.com` |
| Code hosts and secret stores | `https://api.github.com`, `https://gitlab.com`, `https://app.infisical.com`, `https://api.akeyless.io`, `https://api.doppler.com`; Bitwarden `https://api.bitwarden.com` and `https://identity.bitwarden.com`, which receives the access token's client secret |
| Container registries | The registry's origin and the origin of the token service its challenge names |
| No default | The endpoint the declaration names: Azure Key Vault and HashiCorp Vault `vault_url` (the Key Vault write path too), Conjur and 1Password Connect `endpoint`, BIG-IP `endpoint`, the OAuth admin `base_url`, secret-scan collection and annotation `base_url`, Splunk and Jira `endpoint_url`, an audit feed's `endpoint_url` (a `relp+tls` origin always names its port; `syslog+tls` defaults to 6514) |

A binding limits where a credential goes, not which certificate that origin presents:
a declaration's `ca_pem` replaces the trust its client uses for the bound origin. A
binding names the tenant by the UUID its API responses carry as `tenant_id`. Bindings
load only at startup: a change takes effect after a restart, and every replica of a
highly available deployment must carry the same bindings.

Bindings live in `outbound_env_credential_bindings` in the configuration file or,
as the same JSON array, in `TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS`, which replaces
the file's list. For example:

```json
"outbound_env_credential_bindings": [
  {"ref": "env:TRSTCTL_ACME_GRAPH_TOKEN_FILE", "tenant_id": "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f",
   "integrations": ["azure_machine_identity"], "origins": ["https://graph.microsoft.com"]},
  {"ref": "env:TRSTCTL_ACME_SPLUNK_TOKEN", "tenant_id": "6f0c7d5e-2a8b-4c1d-9e3f-5a6b7c8d9e0f",
   "integrations": ["audit_feed", "response_integration"], "origins": ["https://splunk.acme.example:8088"]}
]
```

A binding with a missing or malformed field fails startup with its index. A request
that names an unbound reference gets `400` naming the field and either the integration
it is not bound for or the refused origin; the message is the same whether or not
another tenant holds a binding for that reference. A run whose stored declaration names one fails with the same reason,
and nothing is sent. The retired `outbound_env_credential_refs` list
(`TRSTCTL_OUTBOUND_ENV_CREDENTIAL_REFS`) is still parsed so an upgrade starts, but it
approves nothing: startup logs one warning listing the references no binding covers,
and every integration that names one fails until the operator binds it. ServiceNow
ticket destinations keep their own [ITSM bindings](#itsm-and-servicenow-bindings).

Upgrading without bindings stops work that is already queued, and nothing is sent with
an unbound credential: a queued cloud machine change fails at its writer check; a
`replace_key` needs both its writer (`cloud_machine_change`) and its role source's
reader (`cloud_machine_entitlement`) bound. If one is missing, the change fails and
nothing more is sent; that attempt does not retire the old key. The replacement is
published by a separate rotation command, named by the change's
`result.replacement_command_id`. A change stopped while still queued has not recorded
it: its command is the newest in `GET /api/v1/secrets/rotations?key=<intent.replacement_role>`
whose `expected_version` is the change's `intent.replacement_expected_version`, and if
there is none, nothing was published. Once the change has failed, a rotation still
queued fails, a staged lease is revoked and a cutover rolls back, but a rotation that had
passed verification still completes, and a rollback whose restore fails leaves the
replacement current (`rollback_failed`). So bind the references, read the rotation with
`GET /api/v1/secrets/rotations/{id}` until it is terminal, and propose a `revoke_key` only
if its `phase` is `completed` and the consumer adopted that version: the change's
`adoption` receipt, when present, is bound to the consumer's subject; otherwise
`GET /api/v1/secrets/deliveries?name=<intent.replacement_role>` must list the change's
`intent.consumer` with a `verified_version` of at least that command's `result_version`
(`intent.replacement_expected_version` + 1), although that list names a consumer by its
label, not by who reported. Otherwise propose the `replace_key` again. The change record
itself is not updated after it fails, so it cannot tell you how the rotation ended. Queued security actions fail
and must be requested again once bound: OAuth provider revoke, block and unblock,
access-key deactivation, Key Vault disable (retried, then dead-lettered after 10
attempts) and scan annotations; a revoke, deactivation or disable that failed leaves
its credential active.
Response dispatches dead-letter after 10 attempts; audit feeds retry, then fail, and
resume from their delivered cursor once bound; scheduled discovery runs fail until
bound. ServiceNow, the Slack app and Provider-plane integrations are unaffected. Bind
first, or let queued cloud changes and security actions finish before the upgrade.

### Scheduled Splunk HEC and Sentinel audit feeds

Audit-feed schedules are tenant configuration, not process-global environment
settings. Review the exact candidate first with `POST
/api/v1/audit/feeds/{id}/preview`, `trstctl-cli audit feeds preview`, or the Audit
console. Preview runs the same server validator as save but creates no event, feed
row, idempotency record, outbox row, or network call. Save only after the review
shows the expected collector host, non-secret credential reference, permission,
durable writes, later external effect, proof, and recovery steps. Saving uses `PUT
/api/v1/audit/feeds/{id}`, `trstctl-cli audit feeds set`, or the Audit console.
Each request chooses `splunk-hec` or `sentinel`, an absolute endpoint URL, an
interval of 60 to 86400 seconds (one day), and an exact maximum batch size from 1
through 500. A feed that an earlier release saved with a longer interval is sent once
a day. Where a second person decides, every change of a feed that is on, except its name
and a shorter interval, waits for that person.

The request stores only an `env:NAME` pointer. Bind that pointer to the tenant, the
`audit_feed` integration and the collector's origin in
[outbound env credential bindings](#outbound-env-credential-bindings), then inject
the named environment variable into the control-plane process. The secret value is
read only by the delivery worker; it never enters the configuration event,
projection, API response, log, or collector error receipt. Public HTTPS is the default. A private endpoint also
requires the caller's private-egress permission plus exact `private_egress_cidrs`;
the SSRF-safe client rejects addresses outside that tenant configuration.

The scheduler does no network I/O. It commits `audit.feed.batch.queued`, the exact
sequence range and record IDs, the destination projection, and one deterministic
outbox intent before a worker can call the collector. A retry or restart therefore
uses the same batch ID and bytes. `GET /api/v1/audit/feeds` exposes the delivered
cursor, persistent record-count lag, attempts, next retry, terminal error code,
and collector request ID without exposing response bodies or credentials.
A failed delivery keeps the delivered cursor. One batch is tried up to 10 times
with the same batch ID and bytes. After that the feed shows `failed` and tries the
records again by itself, as a new batch, with a pause that doubles from the feed's
interval up to one hour (or the interval, where that is longer), without end. The
cursor advances only after the collector accepts a batch. Saving the feed starts it
again with the new settings within a minute, and a batch queued with the earlier
settings is not sent. Disable the feed to stop scheduling new batches while
retaining failure and delivery evidence.

The console, `audit feeds list` (`last_error_code`) and the server log name the
reason, never the credential:

| `last_error_code` | What to check |
| --- | --- |
| `receiver_ca_unreadable` | The value behind a syslog feed's `token_ref` is not a PEM CA certificate. |
| `client_certificate_unreadable` | The value behind `client_cert_ref` is not a certificate and key in PEM form. |
| `credential_unavailable` | The reference has no value, or is not bound to this feed's address. |
| `receiver_name_not_found` | DNS does not know the receiver's name. |
| `receiver_refused_connection` | Nothing listens at that address and port. |
| `receiver_certificate_untrusted` | The receiver's certificate does not chain to the CA, or does not carry the name. |
| `tls_handshake_failed` | TLS failed for another reason, such as a required client certificate. |
| `endpoint_refused` | The address is not allowed for outgoing connections. |
| `collector_http_error`, `collector_rejected_records` | The collector answered with an error. |
| `collector_timeout`, `collector_transport_error` | The network path to the receiver. |
| `collector_source_unavailable` | The queued records could not be read from the log, for example after an erasure. The next batch reads them again. |

### What a feed sends, and how to check the copy

For a `syslog` feed, `token_ref` names no password: its value is the CA
certificate, in PEM form, that the receiver's certificate is checked against.
Leave `token_ref` empty to use the system's roots.

A feed sends every record of the log except its own delivery records
(`audit.feed.batch.*` and `audit.feed.schedule.*`), which would otherwise cause the
next delivery without end. Each record carries the same `chain_hash` as in a signed
export. Each batch ends with a trailer that names `after_sequence`, `end_sequence`,
`prev_hash` (the `chain_head` of the batch before), `chain_head` and `omitted`, the
ranges of record numbers that were left out. A lost batch therefore shows.

To compare what the collector holds with the log, save a signed export and the
audit keys, then run:

```sh
trstctl-cli audit feeds compare --received siem.log --export audit.json --audit-jwks audit.jwks.json
```

It names what is missing, doubled or changed, and exits with status 1 if anything
is. Where personal data in the log is protected, the collector holds each record in two
forms: the signed one and a readable copy for people. The command compares the signed
one with the export, and the number, ID, type, time and hash of the readable copy with the
signed one. It cannot check what the copy says about people, and it tells you for how many
records. An erasure rewrites records of the log and with them the later hashes; the
command says so for an export that holds an erasure.

## ITSM and ServiceNow bindings

ServiceNow ticket creation is fail-closed until an operator pre-registers the
destination URL and credential reference. Requests to
`/api/v1/itsm/servicenow/tickets` and ServiceNow response-dispatch destinations must
match that binding exactly; callers cannot send the ServiceNow token to an arbitrary
`instance_url` or opt into a private endpoint unless the binding permits it.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_SERVICENOW_INSTANCE_URL` | — | Approved ServiceNow instance base URL, for example `https://example.service-now.com`. |
| `TRSTCTL_SERVICENOW_TENANT_ID` | — | Required with an instance URL: the UUID of the one tenant that may use the binding. No other tenant can aim the ticket credential at this instance. Startup fails when it is missing; to let a second tenant use the same instance, add a binding for it under `itsm.servicenow.bindings` in the config file. |
| `TRSTCTL_SERVICENOW_TOKEN_REF` | `env:TRSTCTL_SERVICENOW_TOKEN` when an instance URL is set | Credential reference resolved by the outbox worker. This is a reference, not the token value. |
| `TRSTCTL_SERVICENOW_ALLOW_PRIVATE_ENDPOINT` | `false` | Allows an approved `http://` or private endpoint binding for lab/private ServiceNow gateways. Leave false for normal hosted ServiceNow. |
| `TRSTCTL_SERVICENOW_PRIVATE_EGRESS_CIDRS` | — | Comma-separated CIDR grants for a private ServiceNow binding. Required when `TRSTCTL_SERVICENOW_ALLOW_PRIVATE_ENDPOINT=true`. |

JSON config supports the same policy as `itsm.servicenow.bindings[]` with
`instance_url`, `token_ref`, `relay_only`, `allow_private_endpoint`,
`private_egress_cidrs`, and a required `tenant_id`: the UUID of the one tenant
that may use the binding. A binding with no `tenant_id` stops startup with an
error that names it. Ticket and response-dispatch bindings use `env:NAME` and
`relay_only: false`; private endpoint requests also require the caller to hold
the dedicated `egress:private` permission.

Ownership CMDB reconciliation uses the same approved binding but a different
credential path: its `token_ref` must be a `secret://` reference redeemable by the
enrolled network relay, and its schedule sets `execution: "relay"` and
`allow_private_endpoint: false`. For this path, register the exact URL and
`secret://` reference with `relay_only: true` and
`allow_private_endpoint: false` in `itsm.servicenow.bindings[]` before
configuring the tenant schedule through the Ownership console, API or CLI.
That binding cannot authorize a control-plane ticket or response dispatch.
For ownership reads, the relay polls the CMDB. The legacy `env:` default
above is for ticket dispatch and cannot activate ownership reconciliation.

[Continuous certificate reconciliation](features/servicenow-sync.md) is a
separate Free Core workflow. Its control-plane worker uses a dedicated
write credential and instance settings. For an old instance without
independent approval, choose **Switch off** first. Preview the destination
and fields, give a reason, obtain independent approval and enable writes.

To resolve a ticket that trstctl opened, press **Close ticket** where the console shows it, or
run `trstctl-cli itsm tickets close <id> -f close.json` with `{"reason":"..."}` (for ServiceNow,
`itsm servicenow tickets close` with `{"close_notes":"..."}` does the same). `<id>` is the `id`
that creating the ticket returned, or one from `trstctl-cli itsm tickets list`. The close goes
through the outbox to the instance, table and credential that the ticket was opened with, and
changes only the record whose `sys_id` ServiceNow returned then, whatever correlation ID other
records carry. A ticket that somebody already resolved or closed stays as it is. Closing a ticket
again with the same notes changes nothing.

A ticket opened before trstctl kept record IDs is looked up by its exact correlation ID and the
time it was asked for, and closed only when exactly one record matches. Otherwise the ticket
shows that you have to close it in ServiceNow. A correlation ID cannot hold `^` (it joins
conditions in a ServiceNow query) or line breaks, and has at most 100 characters.

For tickets that open and close by themselves, set up a [ticket channel](#ticket-channels).

Each binding serves the tenant it names and no other: a second tenant that
tickets into the same instance needs its own binding. A queued ticket or incident
closure is matched again against the current bindings when it is delivered, as the
API matched it: a binding withdrawn, made relay-only, made private or public, or
naming another token stops it with nothing sent, and a private row reaches only the
CIDRs its binding grants at that moment.

Organizations that share one ServiceNow instance also share what its account may do there.
trstctl closes and reads only the records it opened for the organization that asks, but a person
who may open tickets writes into the shared instance with that account. Where organizations must
not reach each other's records at all, give each its own account and its own binding, or its own
instance.

## Ticket channels

A notification channel of type `servicenow` or `jira` keeps one ticket for one case:

| Case | Opened by | Note added when | Closed when |
| --- | --- | --- | --- |
| A certificate is ending | the first expiry warning | a later warning is more urgent | the certificate is replaced or revoked, and no site still serves it |
| A renewal fails | the first failed attempt | a further attempt fails | the identity is deployed again, or retired |
| An endpoint serves the wrong certificate, or cannot be reached | the first such check | the alert becomes more severe | a later check from the same place finds it right |

Other notices do not become tickets. trstctl checks for ended cases on the same schedule as its
expiry warnings. It reads the state of each open ticket about once an hour. A retry, a restart or
a second notice of the same case never opens a second ticket: each ticket carries a marker, and
trstctl looks for it before it creates one. Closing a ticket yourself does not stop the
watching: if the case gets worse, a new ticket opens.

**Set up the account.** Store its token in the workspace's secrets, then name it as
`secret://name`. A value with a colon (`user:password`, or a Jira Cloud `email:api-token`) is
sent as basic authentication; anything else is sent as a bearer token.

- ServiceNow: an account that may create, read and update records of the table (the `itil` role
  covers `incident`). The channel address is the instance, such as
  `https://example.service-now.com`; end it in `/api/now/table/change_request` or
  `/api/now/table/sc_task` for another table.
- Jira Cloud (REST API 3): an account with **Browse projects**, **Create issues**, **Transition
  issues** and **Add comments** in the project. The channel address is the project's address,
  such as `https://your-site.atlassian.net/projects/SEC`; add `?issuetype=Incident` for another
  issue type than Task. The issue type needs the **Labels** field on its create screen.

The address must be HTTPS and public, or inside a private range that the operator granted to the
workspace, as for every workspace channel.

**What the ticket looks like.** The title is `trstctl: ` and the notice, such as
`trstctl: Certificate expiring: CN=pay.example.com`. The description is the whole notice.
ServiceNow gets category `security`, urgency and impact from the severity, and the marker in
`correlation_id` and `correlation_display`. Jira gets the marker as a label.

**Try it.** Add the channel on **Notifications**, then send its test message. It opens one
ticket named `trstctl test ticket` and closes it right away, which proves the address, the
credential and the right to close. A failure shows on the channel like any other delivery
failure.

Jira's search can lag a few seconds behind a create. After a create with no answer, trstctl waits
15 seconds before it creates again.

## Application ticket bridge

This optional connection lets an operator read or update an existing
change ticket from an application review. It starts disabled. Use a
bridge that implements the protocol below. A ServiceNow Table API endpoint
or a CMDB export binding alone cannot handle this exchange.

```json
{
  "itsm": {
    "application_tickets": [
      {
        "tenant_id": "11111111-1111-1111-1111-111111111111",
        "application_id": "commerce",
        "system": "operations",
        "enabled": true,
        "endpoint": "https://tickets.example.org/application-changes",
        "token_ref": "secret://tickets/commerce"
      }
    ]
  }
}
```

Use one entry per tenant UUID, application and ticket system. Match
`system` to the service's change plan. Use 1–64 lowercase letters, digits,
underscores or hyphens, starting with a letter or digit. Supply a `file:`
or `secret://` bearer token reference. Use an absolute HTTPS URL without
credentials, query or fragment. Redirects are refused. Private destinations
also require `allow_private_endpoint` set to true, explicit
`private_egress_cidrs` and the caller's `egress:private` permission.

The [operator procedure](features/lifecycle-and-pqc.md#application-coverage)
uses `POST /api/v1/cbom/application/tickets` with `Idempotency-Key` and
`GET /api/v1/cbom/application/tickets?request_id=…`. Both require
`identities:read`, `owners:read`, `certs:read`, `connectors:read` and
`risk:read`. Queuing any operation, including a refresh that saves a new
review, also requires `identities:write`, `owners:write` and `incidents:write`.

### Receiver contract

1. Accept HTTPS requests with bearer authentication. Both methods send
   `case_id` and `ticket_id` as query parameters. Bind the caller to the
   tenant, system and application. Refuse unknown cases.
2. GET returns HTTP 200 with a JSON object of at most 32 KiB. Include
   `tenant_id`, `application_id`, `system`, `case_id`, `ticket_id` and the
   current `report` from the service change plan. Use a fresh `reported_at`
   and unexpired `valid_until`. The strong `ETag` must quote `report.revision`
   exactly, for example `"rev-42"`. A revision consists of 1–128 ASCII
   letters, digits, periods, underscores, colons or hyphens.
3. For a write, trstctl reads first, checks the active service list again,
   then sends PATCH with `If-Match` and an `Idempotency-Key` equal to the
   request ID. The JSON object contains `tenant_id`, `application_id`,
   `system`, `ticket_id`, `case_id`, `review_id`, `scope_digest`, `revision`,
   `action` and, for `reassign` only, `assignee`.
4. Check the revision and record the operation atomically. Apply a given
   request ID at most once. Return HTTP 409 or 412 on conflict. For `reopen`,
   set status to `open`. For `reassign`, change only the assignee. For
   `review` or `confirm`, record the request for a human decision. Preserve
   approvals and exceptions. Return 200 or 204 after committing the update.
5. The next GET must include `last_operation` (the request ID), `last_action`,
   `scope_digest` and a report with a new revision, later timestamp and
   the expected facts. The worker checks this readback even after a lost
   response. An acknowledgment alone cannot produce an observed review.
   A `refresh` operation sends only GET to the bridge.

## OpenTelemetry export

OTLP export is **off by default** and sends data only to the collector endpoint you
configure. It is separate from product telemetry: use it to feed your own
OpenTelemetry Collector, Splunk, Datadog, or SIEM pipeline with served HTTP traces
and audit-event log records.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_OTLP_ENABLED` | `false` | Set `true` to enable OTLP/HTTP protobuf export. |
| `TRSTCTL_OTLP_ENDPOINT` | — | Absolute collector URL. HTTPS is required unless `TRSTCTL_OTLP_INSECURE=true`; the exporter posts to `/v1/traces` and `/v1/logs` under this base. |
| `TRSTCTL_OTLP_INSECURE` | `false` | Allows plaintext `http://` collector endpoints for local or private-network deployments. |
| `TRSTCTL_OTLP_BEARER_TOKEN` | — | Optional collector bearer token. Prefer the file setting for production secret mounts. |
| `TRSTCTL_OTLP_BEARER_TOKEN_FILE` | — | Optional file containing the collector bearer token. Mutually exclusive with `TRSTCTL_OTLP_BEARER_TOKEN`. |
| `TRSTCTL_OTLP_TIMEOUT` | `5s` | Per-export HTTP timeout. |
| `TRSTCTL_OTLP_QUEUE_SIZE` | `1024` | Bounded trace-export queue size. Full queues drop spans rather than slowing served API requests. |
| `TRSTCTL_OTLP_SERVICE_NAME` | `trstctl` | `service.name` resource attribute sent to the collector. |

In air-gap mode, point OTLP at an operator-owned collector on a private address or
add the collector host to `TRSTCTL_AIRGAP_ALLOW_HOSTS`; public collector SaaS
endpoints are blocked by the egress guard.

## Audit

The audit trail is a projection of the event log; these settings govern its
evidence **export** and **retention** policy. Plain signed export stays core;
timestamp anchoring, retention and compliance packaging require Enterprise audit
compliance (also inherited by Provider). Without that feature, retention settings
do not start a worker or advance existing checkpoints. See [Audit trail &
compliance](compliance.md) for the trust model and what trstctl enables vs. what
you must operate.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AUDIT_SIGNING_KEY_FILE` | `data/audit/signing-key.pem` | **Upgrade migration path only.** If this historical PEM exists, the isolated `trstctl-signer` imports it into the sealed, purpose-constrained `audit-export` handle and deletes the plaintext after durable persistence. Fresh deployments never create this file. In external-signer mode, mount the legacy PEM into the signer only, never on a volume the control plane can write (Helm: `signer.legacyAuditKeyMigration.existingSecret`; Docker Compose: the one-time `deploy/docker/docker-compose.legacy-audit-key.yml` override, which bind-mounts a file you name read-only into the signer only), and pass `--legacy-audit-key`; a read-only mount is left in place and you delete its Secret after the import (C0204). The control plane refuses to rotate around a leftover PEM. |
| `TRSTCTL_AUDIT_RETENTION` | — (indefinite) | Served audit-view window, a Go duration (e.g. `8760h`). Empty means **indefinite** (the default). When set **and** an archive target is configured (`TRSTCTL_AUDIT_ARCHIVE_DIR` or `TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE`), a background worker archives older records to signed bundles, reads back and verifies what it stored, and advances a replayable tenant checkpoint so those records leave the live query view. Their underlying AN-2 event envelopes remain retained for projection rebuild, disaster recovery, and authorized privacy rewrite. |
| `TRSTCTL_AUDIT_ARCHIVE_DIR` | — | Private mounted 0700 directory for signed audit archive bundles (`<dir>/<tenant>/audit-<seq>.jws`, `0600`) and scheduled report artifacts (`<dir>/reports/<tenant>/<run>/<sha256>.json`, `0600`). Required to advance the served audit-view retention floor and to enable signed report schedules. Back it up with PostgreSQL and the event log; protect access and apply retention/erasure policy to report files. See [Audit retention and archive lifecycle](compliance.md#audit-retention-and-archive-lifecycle). |
| `TRSTCTL_AUDIT_ANCHOR_INTERVAL` | `1h` | Continuous audit anchoring cadence (Enterprise audit compliance with `protocols.tsa` enabled): the leader timestamps each tenant's full audit chain that grew since its last anchor and appends the anchor to that tenant's audit log, so an offline verifier can require every record to be covered within the cadence. `0s` turns it off; otherwise 1m–24h. Equivalent config key: `audit.anchor_interval`. |
| `TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE` | `false` | Keep signed audit archive segments (`<tenant prefix>audit/audit-<seq>.jws`) and new scheduled report artifacts (`<tenant prefix>reports/<run>/<sha256>.json`) in the [object store](#object-store) under each tenant's prefix instead of the archive directory. Requires an `object_store` section. With `TRSTCTL_AUDIT_ARCHIVE_DIR` also set, report artifacts written to the directory before the move stay downloadable; each run records where its artifact lives. Equivalent config key: `audit.archive_object_store`. |
| `TRSTCTL_AUDIT_REPORT_RETENTION` | — (keep) | Report retention, a Go duration of at least `1h` (e.g. `2160h` for 90 days). Empty keeps every scheduled report until an operator removes it. The retention is part of Enterprise audit compliance: without a license no report is removed and the server logs a warning at start. When set, the report scheduler queues the removal of each completed run's signed report older than the window unless a person placed a legal hold on the run; the outbox removes it where the run's reference says (the archive directory or the object store) and records the run expired only after reading the archive and finding it gone. Needs an archive target (`TRSTCTL_AUDIT_ARCHIVE_DIR` or `TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE`). See [Report retention and legal holds](compliance.md#report-retention-and-legal-holds). Equivalent config key: `audit.report_retention`. |

The audit query (`/api/v1/audit/events`) and signed export (`/api/v1/audit/export`)
endpoints are wired into the serving binary, so they return real data — not an
error — out of the box. The evidence private key lives only in the signer's
sealed key store; back up that store and the KEK, and distribute the public JWKS
to auditors out of band.

Served audit searches and exports accept `limit=1` through `limit=10000`. They
keep at most the selected window in memory. A result over 10000 records or 32 MiB
returns `413 audit_result_too_large` with no partial response; narrow the time
range or use a smaller limit. Omitting `limit` returns the complete matching
result only when it fits these bounds. `window=latest` selects the newest matching
records, while the default selects the earliest. The JWS export format has its
separate 512 KiB payload cap; use `format=ndjson` for larger bounded exports.

## Privacy Retention

Non-audit personal data is retained by class, then pseudonymized after the
operational need ends. This is separate from audit retention: the immutable event
trail remains the source of truth, while tenant read surfaces stop carrying stale
names, emails, subjects, SANs, comments, profile authors, approval actors, and
free-form evidence. The worker emits `privacy.retention.enforced` and projects the
anonymization from that event, so rebuilds replay the same result.

Subject erasure also pseudonymizes matching raw subject bytes in the hot JetStream
event store. The control plane records `privacy.subject.erased`, builds a
sequence-preserving replacement generation with the erased subject changed to its
tenant-bound `erased:<subject_ref>` placeholder, and signs the old/new continuity
evidence before switching authority. The old generation remains authoritative if
the operation stops before that switch; only after the signed replacement is active
are its superseded subject bytes securely scrubbed. Replay, projection tailing,
retention, and backups share a history barrier with that cutover. This keeps future
hot-log replay, audit queries, and full backups taken after the erasure from carrying
the raw subject without ever purging and rebuilding the sole authoritative stream.
Backups and signed audit archives created before the erasure are not rewritten
automatically.

What each kind of copy holds after an erasure:

| Copy | What holds |
| --- | --- |
| Full backup (`--full-backup-dir`) or event backup (`--backup`) taken after the erasure | It is read from the rewritten history and the live rows: the person's names are not in it. |
| Offline evaluation copy (`trstctl standalone backup`) | It copies the database's files as they are. A restore shows no name, but the files can still hold earlier row versions and write-ahead log with the name until the database reuses the space. Do not count it as a backup without the person: treat it as a copy made before the erasure. |
| Any backup, export, archive or snapshot of your own storage made before the erasure | It still holds the name. Delete it, hold it or destroy its key, and record which. |
| Copies outside trstctl: mail already sent, records a collector or SIEM received, saved exports | trstctl cannot recall them. |

Names that people chose for things, such as a secret's path or a certificate's DNS
name, are not the person's name and stay. Record the outcome of your legal-hold, WORM,
backup-deletion, or cryptographic-shredding procedure with
`POST /api/v1/privacy/archive-erasure-attestations`; inspect the tenant evidence
ledger with `GET /api/v1/privacy/archive-erasure-attestations` or
`trstctl-cli privacy archives attest/list`. The attestation event stores
`subject_ref` and redacted evidence refs, not the raw subject.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_PRIVACY_RETENTION_ENABLED` | `true` | Runs the leader-only non-audit PII retention worker. Set `false` only when an external privacy job enforces the same policy. |
| `TRSTCTL_PRIVACY_RETENTION_INTERVAL` | `24h` | Worker cadence. It also runs once on startup. |
| `TRSTCTL_PRIVACY_RETENTION_OWNERS` | `17520h` (730 days) | Pseudonymize owner name/email when the owner is older than this and no identity references it. |
| `TRSTCTL_PRIVACY_RETENTION_IDENTITIES` | `9528h` (397 days) | Pseudonymize terminal or expired identity metadata. |
| `TRSTCTL_PRIVACY_RETENTION_CERTIFICATES` | `9528h` (397 days) | Pseudonymize expired/revoked/superseded certificate subject, SAN, deployment location, and source metadata. |
| `TRSTCTL_PRIVACY_RETENTION_SSH_KEYS` | `4320h` (180 days) | Clear orphaned stale SSH key comments and locations. |
| `TRSTCTL_PRIVACY_RETENTION_ACCESS` | `2160h` (90 days) | Pseudonymize offboarded tenant members and expired/revoked API-token subjects. |
| `TRSTCTL_PRIVACY_RETENTION_APPROVALS` | `9528h` (397 days) | Pseudonymize old requester/approver subject values while preserving resource/action evidence. |
| `TRSTCTL_PRIVACY_RETENTION_PROFILES` | `9528h` (397 days) | Pseudonymize old certificate-profile author values. |
| `TRSTCTL_PRIVACY_RETENTION_ATTESTATIONS` | `9528h` (397 days) | Clear stale free-form attestation evidence JSON. |
| `TRSTCTL_PRIVACY_RETENTION_AGENTS` | `4320h` (180 days) | Pseudonymize stale agent names while preserving agent id, status, version, and heartbeat timestamps. |
| `TRSTCTL_PRIVACY_RETENTION_THIRD_PARTY_SCANS` | `2160h` (90 days) | Delete redacted third-party artifact scan findings (leaked-secret rule/file/line locations) older than this; the discovery run record stays. |

Operators can trigger and inspect the same served path with
`POST /api/v1/privacy/retention-runs`, `GET /api/v1/privacy/retention-runs`, or
the matching `trstctl-cli privacy retention run/list` CLI commands.

### Independent event-key custody

`privacy.event_protection.key_directory`, or
`TRSTCTL_PRIVACY_EVENT_PROTECTION_KEY_DIRECTORY`, supplies an independent software
custody directory. It defaults to empty and requires an absolute path without
surrounding whitespace. Setting it does not enable protection for any tenant;
each tenant opts in with `POST /api/v1/privacy/event-protection` (see the
[tenant offboarding boundary](limitations.md#tenant-offboarding-boundary)).

Keep this directory outside the event log, PostgreSQL data, signer keys and
authorization secret, audit signing key and archives, CA certificate, secrets KEK,
and configured or explicitly selected backup destinations. Startup and recovery
reject overlapping paths. The control plane attaches the configured custodian
before opening event history, and backup, restore and rebuild use the same
constructor. Protected reads fail when their current custody is unavailable.
Normal startup verifies current custody after sanitized history opens, even at a
warm SQL checkpoint; the served `event_key_custody` readiness check detects later
material loss. A missing file is not verified destruction, and neither check
provisions a replacement. See [readiness recovery](operations.md#readiness-after-a-restart).
The directory must
remain available until the source and its workers have stopped; changing custody
requires a restart.

`privacy.event_protection.audit_retention_floor`
(`TRSTCTL_PRIVACY_EVENT_PROTECTION_AUDIT_RETENTION_FLOOR`) is the operator's audit
retention floor (OD-11): an offboarded tenant's key is never destroyed sooner than
this after the offboard, whatever shorter retention window the tenant chose, so its
audit archives, event history and backups stay readable that long. It defaults to a
year (`8760h`); `0s` turns it off; at most ten years. It is applied when the key
would be destroyed (a change takes effect at the next restart), so raising it also
delays destructions still waiting. Waiting for it
spends none of the destruction's retry budget. When the floor kept a key past the
tenant's own window, the public hold clearance written just before the removal
(`tenant.event_protection.holds_cleared`) records `retention_floor_until` and
`retention_floor_seconds`. A legal hold still wins: a protected tenant with a
retained legal hold cannot be offboarded until the hold is released, and the
destruction checks the holds again before the removal.

For audit-signer rotation, `privacy.event_protection.verification_keys_file`
(`TRSTCTL_PRIVACY_EVENT_PROTECTION_VERIFICATION_KEYS_FILE`) names an independently
pinned public RSA JWKS file. It defaults to empty. Use an absolute path without
surrounding whitespace, outside all managed data and backup paths listed above.
The file must be regular and no larger than 1 MiB. Runtime creation reads it once
and rejects missing, malformed, empty or oversized sets; configuration validation
itself does not read it. The current signer remains trusted as well. These public
keys verify retained evidence; they neither authorize removal nor create tenant
keys. The runtime never takes verification keys from a receipt or backup artifact.
Updating this file requires a restart.

The assembled preparation and destruction receivers have local dispatcher and
shutdown-drain lifecycle tests. They use separate bounded pools and exact
queues; the ordinary outbox excludes both destinations even for an ad hoc drain.
Preparation keeps live-tenant service admission. Destruction requires its own
committed invocation plus retained offboard, retention and hold authority.
`bulkheads.outbox_event_key_preparation` and
`bulkheads.outbox_event_key_destruction` accept `workers` and `queue`, inheriting
`bulkheads.outbox` when omitted. A custom embedded pool set using custody must
supply both independent pools. A bounded sweep removes finalized minimal intents
only after rechecking retained signed completion and current independent absence.
It uses the same worker family and shutdown barrier; a delivered row alone grants
no cleanup.

Configured full read-model rebuild has local tests after completed destruction.
It omits a retired lifetime only when its retained activation matches the original
signed removal and the current custodian independently confirms key absence.
An older source cut containing that activation can use the same current evidence;
rebuild never appends missing offboard records or recreates a historical key.
Later registrations and neighboring tenants remain independent. Local tests also
cover warm catch-up and the ordered tail after removal. Catch-up uses one verified
finite view before its preflights and optional projections. The tail checks each
message against retained source metadata and current custody; its existing served
driver owns bounded retries. Active-key replay and protected publication have
separate controls. These tests do not establish complete authenticated backup or
snapshot restoration.

Normal configured startup can resume an interrupted removal journal before
sanitation opens protected payloads. It first rejects incomplete backup bindings,
then reuses the committed destruction receiver with its original source, claim,
retention and hold checks. The startup scheduling window is at most 45 seconds
or the caller's earlier deadline; existing delivery timeouts and leases stay in
force. An orphan journal cannot request a signature without its original intent.
Unexplained missing material still refuses immediately. Recovery does not advance
the global projection checkpoint: ordinary catch-up must process neighboring events
before readiness. These are local component tests. Public enable controls,
managed-archive integration and the complete opt-in operator workflow remain
unavailable.

Local tests also cover a source cut taken before activation. With the original
current custodian still configured, the first registration selects its deterministic
key reference and independently verified signed absence. Rebuild, catch-up and tail
omit that retired registration from SQL and refuse new private writes, name refreshes
and re-enable controls. Neighboring history can grow beyond the old activation's
sequence without losing this identity check. A never-enabled reference remains
legacy; missing material or an incomplete current journal is not erasure.

Pre-feature plaintext remains readable in that old source or artifact. Suppressing
SQL reconstruction does not erase those bytes. A plaintext-only artifact cannot
establish a later erasure without the original current independent custody.

Configured custody now selects PostgreSQL-state format 2 for full backups.
Each opted-in tenant row binds its artifact ID/time, paired source cut, global row
ordinal, table, logical owner and SQL storage partition to tenant ciphertext.
Protected event history uses format 3 and keeps the original stored bytes, source
schema and ciphertext; plaintext-only event history retains format 2. Readers
continue to accept the earlier formats. Verification needs no tenant key.

SQL restore authenticates the complete artifact and checks its frames and counts
before constructing current custody or beginning SQL. The operator full-restore
path needs a separately pinned backup manifest verification key; configure
`backup.manifest_signing_key_file` for capture and
`backup.trusted_manifest_key_files` for restore. A checksum or public key carried
inside the artifact supplies no trust. Current signed absence omits only rows from
the exact retired registration. Legacy plaintext remains readable in its original
artifact but cannot re-enter that retired SQL lifetime. Original `records`/`tables`
stay unchanged; `applied_records`, `applied_tables`, `omitted_records` and
`redacted_records` describe the actual import. A retired signer-handle digest stays
as a scrubbed denial row. Fixed deployment/Provider authority keeps its own
ownership; another tenant's erasure cannot discard it.

Local tests cover signed full capture, active and erased restoration into fresh
PostgreSQL databases, an older pre-activation legacy artifact, neighbor readback
and the original receipt/key absence. Requests and the local manifest signer are
fixtures; CA/audit signing uses the shipped child in Mac evaluation mode. This
proves those recovery paths, not public activation, snapshot/WORM integration,
Linux hardening or a complete final-image operator workflow.

An old restored source can grow on another tenant's branch past the original
offboard sequence number. Derived rebuild, catch-up, tail and legacy SQL import
now require the exact current creation identity, completed signed receipt and
current material absence for that erased registration when this happens. A
receipt-only adapter without current identity lookup retains the finite-cut rule.
This floor grants no signing, key creation, removal or invented source control,
and does not claim that the old source contains the original offboard event.

Configured snapshot capture now catches the projection up before choosing its
recorded cut. Snapshot format 67 encrypts an opted-in tenant's complete payload in
8 MiB chunks, each bound to capture identity/time, source cut, tenant, generation,
chunk order/count and total length. This framing does not lower the existing
crypto frame limit or introduce a new total snapshot-size cutoff. Never-enabled
tenants retain plaintext snapshots; a retained activation with no custody adapter
refuses. Unknown or newer SQL registrations cannot choose a plaintext fallback.

Restore checks the complete generation and every opened payload's owner before
replacing rows. Current verified destruction selects source reconstruction; only
a successful reconstruction allows disposal of that exact unusable cache
capture. Saved artifact bytes stay unchanged. The startup format floor discards
older disposable caches and replays source, including format 66; external legacy
plaintext copies remain readable. Local tests cover active direct cache import,
cold-checkpoint recovery, real removal, an old cache generation, neighbor readback
and unchanged original receipt/creation. These use explicit opt-in fixtures and
the shipped signer child in Mac evaluation mode. Public controls, managed archives
and the complete operator/image workflow remain under development.

## Provider workforce identity and customer access

The Provider plane is a different privilege domain from tenant login. OIDC or
SAML proves which Provider employee is calling. SCIM is the live joiner/leaver
directory. A customer delegation then narrows that active employee to one
customer and one operation. Think of the chain as three locks: a request opens
only when identity, employment state, and exact customer authority all agree.

OIDC verifies an offline-pinned JWKS plus issuer, audience, time, mapped role,
and MFA. SAML serves login, ACS, and metadata at
`/provider/v1/auth/saml/{login,acs,metadata}` and verifies signed assertions
inside `internal/crypto`. Its HttpOnly cookie is Provider-only and mutations use
double-submit CSRF. When Provider SCIM is enabled, both methods resolve the
SCIM-projected operator on every request, so deprovisioning immediately refuses
an otherwise valid token/session and revokes the operator's live delegations.
Without Provider SCIM, a signed role and MFA claim may bootstrap a subject absent
from the operator directory. An existing inactive subject or a directory lookup
error still refuses the request; an outage is never treated as absence.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_PROVIDER_OIDC_ISSUER` / `TRSTCTL_PROVIDER_OIDC_AUDIENCE` | unset | Required OIDC issuer and audience. |
| `TRSTCTL_PROVIDER_OIDC_JWKS_FILE` / `TRSTCTL_PROVIDER_OIDC_JWKS_JSON` | unset | Exactly one offline-pinned IdP signing-key source. The partner lab's licensed profile pins its local IdP this way (`deploy/demo/lab/docker-compose.licensed.yml`). |
| `TRSTCTL_PROVIDER_OIDC_ROLE_CLAIM` | `roles` | Signed claim containing Provider role values. |
| `TRSTCTL_PROVIDER_OIDC_ADMIN_VALUES` / `TRSTCTL_PROVIDER_OIDC_OPERATOR_VALUES` | unset | Maps signed values to the two built-in Provider roles, which act as the ceiling for an operator's stored role. Custom roles (`/provider/v1/roles`) are assigned per operator through the role route, the access console, or SCIM; their permissions never exceed what the signed value allows. |
| `TRSTCTL_PROVIDER_OIDC_MFA_CLAIM` / `TRSTCTL_PROVIDER_OIDC_MFA_VALUES` | `amr` / `mfa,otp,hwk,swk` | Signed claim and accepted values that positively prove MFA. |
| `TRSTCTL_PROVIDER_SAML_ENABLED` | `false` | Enables the separate Provider SAML SP. |
| `TRSTCTL_PROVIDER_SAML_ENTITY_ID` / `TRSTCTL_PROVIDER_SAML_METADATA_URL` / `TRSTCTL_PROVIDER_SAML_ACS_URL` | unset | HTTPS SP identity and served endpoint URLs. |
| `TRSTCTL_PROVIDER_SAML_IDP_METADATA_FILE` / `TRSTCTL_PROVIDER_SAML_IDP_METADATA_XML` | unset | Exactly one offline IdP signing-metadata source. |
| `TRSTCTL_PROVIDER_SAML_SESSION_SECRET_FILE` | unset | Custody-checked file for the Provider session HMAC secret; created with 32 random bytes if absent. |
| `TRSTCTL_PROVIDER_SAML_ROLE_ATTRIBUTE` / `TRSTCTL_PROVIDER_SAML_ADMIN_VALUES` / `TRSTCTL_PROVIDER_SAML_OPERATOR_VALUES` | unset | Assertion attribute and values mapped onto Provider roles. |
| `TRSTCTL_PROVIDER_SAML_MFA_ATTRIBUTE` / `TRSTCTL_PROVIDER_SAML_MFA_VALUES` | unset | Assertion attribute and values that positively prove MFA. |
| `TRSTCTL_PROVIDER_SCIM_ENABLED` | `false` | Serves Provider workforce provisioning at `/provider/scim/v2`. |
| `TRSTCTL_PROVIDER_SCIM_TOKEN_NAME` / `TRSTCTL_PROVIDER_SCIM_TOKEN_FILE` | unset | Audit source name and custody-checked raw bearer-token file. The runtime retains only its SHA-256 hash. |

Multi-token JSON configuration and a complete SAML block:

```json
{
  "provider": {
    "oidc": {
      "issuer": "https://idp.provider.example",
      "audience": "trstctl-provider",
      "jwks_file": "/etc/trstctl/provider-idp.jwks",
      "role_claim": "groups",
      "admin_values": ["provider-admin"],
      "operator_values": ["provider-operator"],
      "login": {
        "authorization_endpoint": "https://idp.provider.example/protocol/openid-connect/auth",
        "token_endpoint": "https://idp.provider.example/protocol/openid-connect/token",
        "client_id": "trstctl-provider-console",
        "client_secret_file": "/etc/trstctl/provider-console-client.secret",
        "redirect_url": "https://trstctl.provider.example/provider/v1/auth/oidc/callback",
        "session_secret_file": "/var/lib/trstctl/provider-oidc-session.secret"
      }
    },
    "saml": {
      "enabled": true,
      "entity_id": "https://trstctl.provider.example/provider/v1/auth/saml/metadata",
      "metadata_url": "https://trstctl.provider.example/provider/v1/auth/saml/metadata",
      "acs_url": "https://trstctl.provider.example/provider/v1/auth/saml/acs",
      "idp_metadata_file": "/etc/trstctl/provider-idp-metadata.xml",
      "response_binding": "post",
      "sp_key_file": "/var/lib/trstctl/provider-saml-sp-encryption.sealed",
      "session_secret_file": "/var/lib/trstctl/provider-saml-session.secret",
      "role_attribute": "groups",
      "admin_values": ["provider-admin"],
      "operator_values": ["provider-operator"],
      "mfa_attribute": "amr",
      "mfa_values": ["mfa"]
    },
    "scim": {
      "enabled": true,
      "tokens": [
        {"name": "entra", "token_file": "/etc/trstctl/provider-scim-entra.token"}
      ]
    }
  }
}
```

`provider.oidc.login` turns on Provider console sign-in through the IdP: the
console's "Sign in with your identity provider" runs the authorization code
flow with state, nonce and PKCE S256 (`GET /provider/v1/auth/oidc/login` and
`/provider/v1/auth/oidc/callback`). The endpoints are configured, never
discovered at request time; the code is redeemed with the client secret from
`client_secret_file` (client_secret_basic) and the ID token is verified
against the pinned keys above, with `client_id` as its audience, the same role
and MFA claims, and the nonce. The browser receives an HttpOnly, host-only,
SameSite=Strict Provider session (`session_ttl`, default 12h; the secret in
`session_secret_file` is created on first start) plus the double-submit CSRF
cookie; no token reaches the browser or browser storage, and when this is set
the console no longer offers the bearer-token box. Every request re-reads the
SCIM directory row, so a leaver or a revoked role is refused at once, and
sign-out revokes the session.

The operator console lists SCIM lifecycle and every current/historical
delegation. Grant/revoke/role mutations require a Provider admin, current MFA,
and `Idempotency-Key`; exact retries return the same event result.

The outside systems below need a Provider license. Without a current one nothing
new is queued and nothing is sent: deliveries accepted earlier stay queued, the
managed offering status counts them (`waiting_provider_work`), and they go out when
the license is back. `trstctl --check-config` checks these settings in a build that
has the Provider services.

`provider.billing_sync.targets` names the billing or PSA systems a Provider pushes
each customer's closed, signed usage periods to (MSP-2):

```json
{
  "provider": {
    "billing_sync": {
      "targets": [
        {
          "id": "psa",
          "name": "Main PSA",
          "type": "json",
          "endpoint": "https://billing.example.test/usage",
          "signing_key_ref": "file:/run/secrets/billing-hmac",
          "token_ref": "env:TRSTCTL_BILLING_TOKEN",
          "cadence": "monthly"
        }
      ]
    }
  }
}
```

`id` is 1-63 lowercase letters, digits or dashes and unique; `type` `json` is the
signed JSON push of the billing-sync core (vendor PSA connectors add their own
types); `endpoint` is an absolute https URL without credentials (http only with
`allow_insecure_loopback` for a loopback test receiver; `allow_private_endpoint`
with `private_egress_cidrs` for an approved private one); `signing_key_ref` is
required, because every push is HMAC-signed so the receiver can refuse a changed or
replayed period; `token_ref` is an optional bearer token; both are deployment-level
references (`file:/absolute/path`, custody-checked, or `env:NAME`; a tenant's
`secret://` store does not apply to a Provider target), resolved for each delivery
and wiped after it. `cadence` is `monthly` (the default) or `daily`, in whole UTC
calendar periods. Startup refuses an invalid target. A target receives nothing until a Provider operator with
`billing:write` and `operators:admin` maps a delegated customer to its company there
(`PUT /provider/v1/tenants/{id}/billing-companies/{target}` with
`{"external_company_id": "…"}`; `DELETE` removes it; `GET
/provider/v1/tenants/{id}/billing-companies` lists the targets and the customer's
mappings). One company in one target belongs to one customer: mapping a company
another customer holds is refused with 409 before anything is recorded, whatever the
letter case of the identifier. The mapping needs `operators:admin` because nothing in a
target proves which customer an organization belongs to, and the mapping decides whose
devices and company the customer's operators reach; removing a mapping needs only
`billing:write`.

On the leader, the billing-sync sweep (every 10 minutes) looks at the last three
closed periods of each target's cadence, two hours after each ends, for every
customer mapped there. A period whose usage evidence is signable (complete
coverage, reconciled, signed with the audit evidence key) is queued once, in the
same transaction as its outbox entry, and delivered as one POST to `endpoint`:

```json
{"customer_id": "…", "external_company_id": "…", "target_id": "psa",
 "period_start": "2026-10-01T00:00:00Z", "period_end": "2026-11-01T00:00:00Z",
 "lines": [{"meter": "certificates_current", "kind": "gauge", "value": 42},
           {"meter": "agents", "kind": "gauge", "value": 3},
           {"meter": "secrets_stored", "kind": "gauge", "value": 17}],
 "evidence_digest": "sha256:…", "evidence_jws": "…"}
```

A `gauge` line is the highest sample the meter took in the period, so a brief
dip before the period end does not lower the figure. Its reconciliation line
checks the period's last sample against the event history at the instant that
sample was taken, and its note states both.

The request carries `Idempotency-Key` and `X-Trstctl-Delivery` set to
`billing-sync:<target>:<period_start>` (the same on every retry, so the receiver
drops a duplicate), `X-Trstctl-Timestamp`, `X-Trstctl-Signature` (the signed
webhook's HMAC over the timestamp and the exact body) and the bearer token. The
evidence JWS verifies against `GET /provider/v1/evidence/verification-keys`. Before
sending, delivery re-reads the customer's mapping and refuses a period queued for
a company the customer is no longer mapped to. A 2xx answer records the period
delivered; a period that cannot be signed is held with its reason and one
`billing_sync.held` alert and is never sent (a later sweep queues it once it becomes
signable); a delivery that exhausts its retries is recorded failed with one
`billing_sync.failed` alert (when a request was sent, its outcome is reported as
unknown). `GET /provider/v1/tenants/{id}/billing-sync` lists a customer's pushes.

A `connectwise` target (MSP-3) puts a customer's figures into ConnectWise PSA as
additions of its company's agreement instead of a JSON push:

```json
{
  "id": "cw",
  "name": "ConnectWise",
  "type": "connectwise",
  "endpoint": "https://api-na.myconnectwise.net/v4_6_release/apis/3.0",
  "connectwise": {
    "company_id": "your_login_company",
    "client_id": "6c1a3e1e-58e3-4d1b-9f0e-3b8f5a0c2d71",
    "public_key_ref": "env:TRSTCTL_CW_PUBLIC_KEY",
    "private_key_ref": "file:/run/secrets/cw-private-key",
    "agreement_type": "Managed PKI",
    "products": {"certificates_current": "TRST-CERT", "agents": "TRST-AGENT", "secrets_stored": "TRST-SECRET"}
  }
}
```

`endpoint` is the site's REST root (`https://{host}/{codebase}/apis/3.0`);
`company_id` is the company you sign in to ConnectWise with; `client_id` is the
integration's clientId GUID; `public_key_ref` and `private_key_ref` name an API
member's keys (`file:` or `env:`, resolved for each delivery and wiped after it;
`signing_key_ref` and `token_ref` apply to `json` targets only). The API member
needs to read companies and agreements and to add and edit agreement additions.
`agreement_type` and each product identifier may not contain quotes, because they
are sent inside ConnectWise conditions queries. A customer's company in this target
is its ConnectWise company record ID or its identifier.

For each signable period, delivery resolves that company, its one active
(uncancelled) agreement of `agreement_type`, and each configured product's one
uncancelled addition, all before writing anything: a missing or deleted company,
no active agreement or more than one, or two live additions of one product refuses
the period with nothing written (retried, then recorded as not delivered). Then each
product's addition is created (billable, effective from the period start) or its
quantity is set to the period's figure. A meter with no reading in a signed period
counts 0; a meter without a product is not pushed. A quantity is set, never added
to, so a retry after a lost answer cannot double a line. One customer's periods go
to a `connectwise` target oldest first, and an older period that arrives after a
newer one was delivered writes nothing (its record says the newer period already
set the quantities).

Add `tickets` to a `connectwise` block to open service tickets for customers'
alerts:

```json
"tickets": {"board": "Managed PKI", "new_status": "New", "closed_status": ">Closed",
            "kinds": ["certificate.expiry", "identity.renewal_failed", "revocation.health", "credential.drift"]}
```

`board` is the service board, `new_status` the status a ticket opens with (empty
takes the board's default), `closed_status` the board status that closes it, and
`kinds` the alerts that open tickets (all four when empty). The API member also needs
to add and edit service tickets and their notes. A mapped customer's alert of a
listed kind opens one ticket under the customer's company, before the alert reaches
any notification channel, so a customer with no channel still gets one. A ticket
follows one subject: the certificate for `certificate.expiry`, the identity for
`identity.renewal_failed`, the certificate and endpoint for `revocation.health`, the
path for `credential.drift`. A later alert of the same subject while its ticket is
open adds a note, and the close sweep (on the leader, every 10 minutes) closes the
ticket with a resolution note once the condition clears: the certificate is no longer
active (renewed, revoked or removed), the identity is deployed or issued again, the
revocation endpoint answers fresh again, or the latest scan no longer reports the
drift (or it was remediated or dismissed). A subject that comes back opens a new
ticket. Each ticket carries an external reference unique to the customer, subject and
ticket, and each note a reference line, so a retry after a lost answer finds the
ticket or note instead of making a second. For a white-labeled tenant, the ticket's
description, notes and resolution end with "Powered by trstctl". Delivery refuses
work for a customer no longer mapped to the ticket's company; a customer mapped to a
new company gets new tickets there, and its tickets under the old company are left as
they are. An operation that fails for good is recorded with its reason and raises one
`psa_ticket.failed` alert. `GET /provider/v1/tenants/{id}/psa-tickets` lists a
customer's tickets.

An `autotask` target (MSP-4) puts a customer's figures into Autotask PSA as the whole
units of its company's Recurring Service contract services:

```json
{
  "id": "at",
  "name": "Autotask",
  "type": "autotask",
  "endpoint": "https://webservices3.autotask.net/atservicesrest/v1.0",
  "autotask": {
    "username": "trstctl-api@your-msp.example",
    "secret_ref": "file:/run/secrets/autotask-secret",
    "integration_code_ref": "env:TRSTCTL_AUTOTASK_TRACKING_ID",
    "contract_name": "Managed PKI",
    "services": {"certificates_current": 29683501, "agents": 29683502},
    "tickets": {"queue_id": 29682833, "status_new": 1, "status_complete": 5, "priority": 2,
                "note_type": 1, "note_publish": 1}
  }
}
```

`endpoint` is your zone's REST root (the `url` the public `zoneInformation` lookup
returns for the API user, followed by `v1.0`); `username` is the API user;
`secret_ref` and `integration_code_ref` name its secret and the integration's
tracking identifier (`file:` or `env:`). A customer's company in this target is its
Autotask company ID (a number); the company must be active. `services` maps meters to
Autotask service IDs, each added once to the customer's Recurring Service contract
(contract type 7) in force on the effective date (`contract_name` picks one when a
company has several). For each signable period, delivery resolves the company, its
contract and each service's contract service before writing anything, reads the
units in force at the period's end (the first day the next invoice bills), and
creates one adjustment of the difference; a figure already in force writes nothing,
so a retry after a lost answer cannot double a line. Quantities are whole units. With
`tickets`, alerts open tickets as described above: `status_new`, `status_complete`,
`priority`, `queue_id`, `note_type` and `note_publish` are your zone's picklist
values (the last two default to 1); a ticket's `externalID` carries its reference.

A `syncro` target (MSP-6) puts a customer's figures into Syncro as the quantities of
line items on its one active recurring invoice schedule:

```json
{
  "id": "syncro",
  "name": "Syncro",
  "type": "syncro",
  "endpoint": "https://your-subdomain.syncromsp.com/api/v1",
  "syncro": {
    "api_token_ref": "file:/run/secrets/syncro-api-token",
    "schedule_name": "Managed PKI",
    "products": {"certificates_current": 1288301, "agents": 1288302},
    "tickets": {"problem_type": "Certificates", "status_new": "New", "status_closed": "Resolved"}
  }
}
```

`endpoint` is your account's API root; `api_token_ref` names an API token (`file:` or
`env:`), sent only in the `Authorization` header, never in a URL. A customer's company
in this target is its Syncro customer ID (a number); the customer must not be
disabled. Delivery resolves the customer's one active, unpaused recurring invoice
schedule (`schedule_name` picks one when a customer has several) and each product's
line before writing anything; then it adds a missing line or sets an existing line's
quantity, so a retry cannot double a line. With `tickets`, alerts open tickets as
described above with `problem_type`, `status_new` (default `New`) and
`status_closed` (default `Resolved`); the alert is a hidden, un-emailed comment.
Syncro tickets have no external reference field, so a ticket's reference ends its
subject in brackets and a retry finds it with Syncro's ticket search.

A `halopsa` target (MSP-5) puts a customer's figures into HaloPSA as the line
quantities (`qty_order`) of its client's recurring invoice:

```json
{
  "id": "halo",
  "name": "HaloPSA",
  "type": "halopsa",
  "endpoint": "https://your-instance.halopsa.com",
  "halopsa": {
    "tenant": "yourtenant",
    "client_id": "trstctl-integration",
    "client_secret_ref": "file:/run/secrets/halopsa-client-secret",
    "recurring_invoice_name": "Managed PKI",
    "items": {"certificates_current": 901, "agents": 902},
    "tickets": {"ticket_type_id": 21, "status_new_id": 1, "status_closed_id": 9}
  }
}
```

`endpoint` is the instance root; delivery signs in with the API application's client
credentials at `/auth/token` (`tenant` adds `?tenant=` for a hosted instance; scope
`all`) and keeps the access token only for that delivery. A customer's company in
this target is its HaloPSA client ID (a number); the client must be active. Delivery
resolves the client's one recurring invoice (`recurring_invoice_name` picks one when
it has several) and each item's line before writing anything, then saves one line
change at a time (Halo applies one line change per save): a new line for a missing
item, or the line's `qty_order` set. With `tickets`, alerts open tickets as described
above with `ticket_type_id`, `status_new_id` (optional) and `status_closed_id`; notes
are private actions. HaloPSA tickets have no published external reference field, so
a ticket's reference ends its summary in brackets and a retry finds it with the
ticket search. Halo's public API reference is thin: the request shapes follow the
published HaloAPI client and Halo's conventions, and a live instance is what comes
next.

A `gradient` target (MSP-7) sends a customer's figures to Gradient Synthesize, which
forwards them to whichever PSA the MSP connected there, for PSAs without a direct
connector:

```json
{
  "id": "gradient",
  "name": "Gradient",
  "type": "gradient",
  "endpoint": "https://app.usegradient.com",
  "gradient": {
    "token_ref": "env:TRSTCTL_GRADIENT_TOKEN",
    "services": {"certificates_current": "trstctl-certificates", "agents": "trstctl-agents"}
  }
}
```

`token_ref` names the `GRADIENT-TOKEN` value the MSP's Gradient account issues for the
integration (`file:` or `env:`); `services` maps meters to Gradient service IDs. A
customer's company in this target is its Gradient account ID, the ID trstctl reports
the customer's usage under, which the MSP maps to a PSA company inside Gradient. Each
period posts every service's absolute count (`POST
/api/vendor-api/service/{serviceId}/count` with `unitCount` and `accountId`), so a
retry posts the same number. When Gradient answers that the account or service is not
mapped yet, nothing was counted: the period is refused and recorded as not delivered
rather than sent elsewhere. Gradient carries usage only; it opens no tickets.

A `pax8` target (MSP-8) uploads a customer's figures to the Pax8 Usage API as usage
lines of its Pax8 subscription:

```json
{
  "id": "pax8",
  "name": "Pax8",
  "type": "pax8",
  "endpoint": "https://api.pax8.com",
  "pax8": {
    "token_url": "https://login.pax8.com/oauth/token",
    "client_id": "trstctl-vendor-app",
    "client_secret_ref": "file:/run/secrets/pax8-client-secret",
    "products": {"certificates_current": {"product_id": "5a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "unit_of_measurement": "Certificate"}}
  }
}
```

`token_url`, `audience` (default `api://p8p.client`) and the client credentials are
the ones Pax8 issues at vendor onboarding; the secret is resolved for each delivery
and the access token kept only for it. A customer's company in this target is its Pax8
subscription ID. Each period uploads one line per configured product (`POST
/v2/usage/lines` with the subscription and the period's `billingPeriod`), its quantity
the period's figure and its summary key stable per meter, so a retry the same day
overwrites rather than adds. An unknown subscription or a refused sign-in is refused
with nothing stored. Pax8 carries usage only; it opens no tickets.

The same list also holds the Provider's RMM targets, which run the trstctl agent on
customers' devices instead of receiving usage. A `ninjaone` target (MSP-9):

```json
{
  "id": "ninja",
  "name": "NinjaOne",
  "type": "ninjaone",
  "endpoint": "https://app.ninjarmm.com",
  "ninjaone": {
    "client_id": "trstctl-integration",
    "client_secret_ref": "file:/run/secrets/ninjaone-client-secret",
    "install_script_id": 31,
    "upgrade_script_id": 32,
    "remove_script_id": 33,
    "health_field": "trstctlAgent"
  }
}
```

`endpoint` is your NinjaOne region's host; delivery signs in with the API client's
credentials (scopes `monitoring management control`) and keeps the token only for that
delivery. A customer's company in this target is its NinjaOne organization ID. On the
leader, every 10 minutes, one inventory per mapped customer lists the devices under
its organization (only those: a device of another organization is never recorded or
written to) and maps each to the customer's own agents: the agent installed through
this target on that device (it enrolls as `rmm-<target>-<device>`), else the one agent
whose name is the device's host name (a host name two agents share maps neither). The
agent's health (healthy with its version, not seen since a date, or not yet connected)
is written to the device custom field `health_field` when it changes, and the devices,
their agents and health are recorded per customer, including a device the RMM no
longer lists. An RMM target receives no usage periods and opens no tickets. `GET
/provider/v1/tenants/{id}/rmm-devices` lists a customer's devices.

A Provider operator whose role holds `rmm:write` (and who holds the customer's
`provision` delegation) installs, upgrades or removes the trstctl agent on one of a
customer's devices with `POST
/provider/v1/tenants/{id}/rmm-devices/{target}/{device}/actions` and
`{"action": "install"}` (or `upgrade`, `remove`), under an `Idempotency-Key`: the same
request again queues nothing more. The device must be one the customer's inventory
lists as present, and one action runs on a device at a time (another while it is
still running is refused 409). The request is recorded in the customer's event log
with the operator and runs through the outbox. At delivery the device must still be
listed by NinjaOne under the customer's organization (a device moved to another
organization runs nothing and the action is recorded failed). The scripts run as
`run_as` (`system` when empty). An install mints a one-time enrollment token for
the customer's own tenant at that moment, pinned to the identity
`rmm-<target>-<device>`, and passes the install script these parameters:

```text
-Server "<agent_channel.public_address>" -ServerName "<agent_channel.server_name>" -Identity "rmm-<target>-<device>" -Token "<one-time token>"
```

The token enrolls one agent of that identity, into that customer's tenant only, once,
within an hour; it is never stored outside the hashed token store, logged or recorded.
An install needs `agent_channel.public_address` (without it the action is recorded
failed). Write the install script to be safe to run again: a lost answer from
NinjaOne retries the run with a new token. Upgrade and remove run their scripts with
no parameters. Each action's outcome (or why it failed) shows on the device.

A `datto` target (MSP-10) does the same through a Datto RMM platform:

```json
{
  "id": "datto",
  "name": "Datto RMM",
  "type": "datto",
  "endpoint": "https://pinotage-api.centrastage.net",
  "datto": {
    "api_key_ref": "file:/run/secrets/datto-api-key",
    "api_secret_ref": "file:/run/secrets/datto-api-secret",
    "install_component_uid": "c0c0c0c0-0000-4000-8000-0000000000c1",
    "upgrade_component_uid": "c0c0c0c0-0000-4000-8000-0000000000c2",
    "remove_component_uid": "c0c0c0c0-0000-4000-8000-0000000000c3",
    "health_udf": 12
  }
}
```

`endpoint` is your platform's API host (pinotage, merlot, concord, vidal, zinfandel or
syrah). Delivery signs in through Datto's public OAuth client with the API user's key
and secret (both read from their references and handled as credentials), and keeps the
token only for that delivery. A customer's company in this
target is its Datto site UID (any letter case). The inventory lists the site's devices
only and writes each mapped agent's health to the user-defined field
`udf<health_udf>` (0 writes none). Each action runs its component as a quick job on
the device; the install component receives the variables `TrstctlServer`,
`TrstctlServerName`, `TrstctlIdentity` and `TrstctlToken` (the one-time token), so
define those variables on it. Identities are `rmm-<target>-<device UID>`, so keep the
target ID short enough for a 64-character certificate name (up to 23 characters; the
configuration refuses a longer one).

An `ncentral` target (MSP-12) does the same through an N-able N-central server:

```json
{
  "id": "ncentral",
  "name": "N-central",
  "type": "ncentral",
  "endpoint": "https://ncentral.example.com",
  "ncentral": {
    "user_jwt_ref": "file:/run/secrets/ncentral-api-jwt",
    "install_script_id": 701,
    "upgrade_script_id": 702,
    "remove_script_id": 703,
    "health_property_id": 88
  }
}
```

`user_jwt_ref` names the JWT of an API-only user; delivery exchanges it for an access
token at `/api/auth/authenticate` and keeps that only for the delivery. A customer's
company in this target is its N-central customer ID. The inventory lists the
customer's devices through its org unit (probes skipped) and writes each mapped
agent's health to the device custom property `health_property_id` (0 writes none).
Each action runs its repository script, with its API toggle on, as a direct scheduled
task under the device's own customer with `credential_type` (`LocalSystem` when
empty); the install script receives the parameters `TrstctlServer`,
`TrstctlServerName`, `TrstctlIdentity` and `TrstctlToken`. N-central's device
listing and custom-property calls are marked preview in its API reference.

A `kaseya` target (MSP-13) does the same through a Kaseya VSA 9 server:

```json
{
  "id": "vsa",
  "name": "Kaseya VSA",
  "type": "kaseya",
  "endpoint": "https://vsa.example.com",
  "kaseya": {
    "username": "trstctl-integration",
    "access_token_ref": "file:/run/secrets/vsa-personal-access-token",
    "install_procedure_id": 41,
    "upgrade_procedure_id": 42,
    "remove_procedure_id": 43,
    "enrollment_field": "trstctlEnrollment",
    "health_field": "trstctlAgent"
  }
}
```

Delivery signs in at `/api/v1.0/auth` with the user name and personal access token
and keeps the session token only for that delivery. A customer's company in this
target is its VSA organization ID; the inventory lists the agents of that
organization only. A procedure run now takes no parameters, so an install first
writes one line, `-Server "…" -ServerName "…" -Identity "…" -Token "…"`, to the
agent's custom field `enrollment_field`, and the install procedure reads it from
there; the field keeps the one-time token until the procedure clears it or the next
install overwrites it (it enrolls once, within an hour). Health goes to the custom
field `health_field`. VSA's agent field names come from its REST help pages and
published module; the live run (Track B) confirms them.

An `automate` target (MSP-11) does the same through a ConnectWise Automate server,
except health, which is not written back to Automate yet (its extra-data-field write
is documented only on a signed-in instance; the live run settles it):

```json
{
  "id": "automate",
  "name": "ConnectWise Automate",
  "type": "automate",
  "endpoint": "https://automate.example.com",
  "automate": {
    "username": "trstctl-integrator",
    "password_ref": "file:/run/secrets/automate-integrator-password",
    "client_id": "0f9e8d7c-6b5a-4c3d-9e8f-7a6b5c4d3e2f",
    "execute_command_id": 2,
    "install_line": "powershell.exe!!! -NonInteractive -File C:\\ProgramData\\trstctl\\install.ps1",
    "upgrade_line": "powershell.exe!!! -NonInteractive -File C:\\ProgramData\\trstctl\\upgrade.ps1",
    "remove_line": "powershell.exe!!! -NonInteractive -File C:\\ProgramData\\trstctl\\remove.ps1"
  }
}
```

Delivery signs in at `/cwa/api/v1/apitoken` with the integrator user (one that does
not require two-factor sign-in) and the integration's `client_id`, sent as the
`clientID` header on every call, and keeps the access token only for that delivery. A
customer's company in this target is its Automate client ID; the inventory lists that
client's computers. Each action runs its line through the command
`execute_command_id` (Automate's command that executes a shell line, as its published
module uses) on the computer; an install appends `-Server "…" -ServerName "…"
-Identity "…" -Token "…"`, so the one-time token appears in that computer's command
history (it enrolls once, within an hour).

The list also holds documentation targets, which keep each mapped customer's
certificate inventory and expiry dates in one documentation record under the
customer's own organization. An `itglue` target (MSP-14):

```json
{
  "id": "itglue",
  "name": "IT Glue",
  "type": "itglue",
  "endpoint": "https://api.itglue.com",
  "itglue": {
    "api_key_ref": "file:/run/secrets/itglue-api-key",
    "flexible_asset_type_id": 33,
    "traits": {
      "title": "name",
      "inventory": "certificates",
      "next_expiry": "next-expiry",
      "count": "certificate-count",
      "link": "trstctl-link"
    },
    "console_url": "https://trstctl.msp.example"
  }
}
```

`endpoint` is your region's API host (`https://api.itglue.com`,
`https://api.eu.itglue.com` or `https://api.au.itglue.com`). Create a flexible-asset
type for these records and give trstctl its own: each update replaces the record's
fields and clears any field it does not write. `traits` names that type's fields by
name-key: `title` (the field used for the asset's name) and `inventory` (a text or
rich-text field) are required; `next_expiry` (a date field), `count` (a number
field) and `link` (a text field) are optional. A customer's company in this target
is its IT Glue organization ID. On the leader, every 10 minutes, one sync per mapped
customer renders the customer's active certificates (soonest expiry first, at most
500 listed, with the subject, names, issuer, serial, expiry date and location),
their count, the next expiry and a link to `<console_url>/certificates`, and writes
it only when it changed: a renewal shows within one interval, and an unchanged
inventory writes nothing. The record is updated in place; a record deleted in IT
Glue is written again; after a lost answer the record of the same title under that
organization is reused instead of making another. A customer moved to another
organization gets a new record there; the old one is left as it is.
`GET /provider/v1/tenants/{id}/doc-records` reads a customer's records.

A `hudu` target (MSP-15) keeps the same record as one asset under the customer's
Hudu company:

```json
{
  "id": "hudu",
  "name": "Hudu",
  "type": "hudu",
  "endpoint": "https://msp.huducloud.com",
  "hudu": {
    "api_key_ref": "file:/run/secrets/hudu-api-key",
    "asset_layout_id": 7,
    "fields": {
      "inventory": "certificates",
      "next_expiry": "next_expiry",
      "count": "certificate_count",
      "link": "trstctl_link"
    },
    "console_url": "https://trstctl.msp.example"
  }
}
```

`endpoint` is your Hudu instance. Create an asset layout for these records and give
trstctl its own: each update replaces the asset's fields. `fields` names the layout's
fields by label in lowercase with underscores (a field labeled "Next expiry" is
`next_expiry`): `inventory` (a rich-text field) is required; `next_expiry` (a date
field), `count` (a number field) and `link` (a text field) are optional. The asset is
named `trstctl certificates`. A customer's company in this target is its Hudu company
ID. Syncs work as for IT Glue: written only when the inventory changed, updated in
place, written again after a deletion, and reused after a lost answer.

## Browser SSO

Browser sign-on is optional. Scoped API tokens still work when browser sign-on is off.
OIDC is available in the Free core. Tenant SAML, LDAP and SCIM require the Enterprise
SSO feature, included in Enterprise and inherited by Provider. Enabling any of
those three methods without the licensed implementation refuses startup with
`SAML, LDAP and SCIM login require an Enterprise license.` A core-only binary
cannot load those implementations, even with a license. Provider operator-plane
authentication uses its separate `provider.*` settings.
When it is on, each verified OIDC, SAML, or LDAP / Active Directory user must map to
exactly one trstctl tenant by subject, tenant claim, directory group, or an explicit
single-tenant fallback. Missing mappings fail the login closed instead of silently
dropping a user into the wrong tenant.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AUTH_OIDC_ENABLED` | `false` | Enables served OIDC login at `/auth/login` and `/auth/callback`. |
| `TRSTCTL_AUTH_OIDC_ISSUER` | unset | The provider's issuer, spelled exactly as in its discovery document. The endpoints and signing keys left out below are read from `<issuer>/.well-known/openid-configuration` at the first sign-in. |
| `TRSTCTL_AUTH_OIDC_CA_FILE` | unset | `auth.oidc.ca_file`: PEM file with the CA certificates that issue the provider's server certificate, for a private CA. Read at startup; it replaces the system roots for the provider. |
| `TRSTCTL_AUTH_OIDC_AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED` | from discovery | Requires the callback's `iss` parameter to match the issuer (RFC 9207). Set it only when you set the endpoints yourself and the provider announces the parameter; a provider that does not send it cannot sign anyone in while this is `true`. |
| `TRSTCTL_AUTH_OIDC_CLIENT_ID` | unset | Expected OIDC audience / client id. |
| `TRSTCTL_AUTH_OIDC_CLIENT_SECRET` | unset | Inline confidential-client secret for the code→token exchange. Required for a confidential client unless the tenant-scoped credential-store reference below is used instead; a public/PKCE client may leave it empty. |
| `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT` / `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF` | unset | Where a confidential client's secret is read from at each token exchange: `secret://name` in that tenant's secret store (write it with `trstctl-cli secrets store put` or in the console; see [Store the client secret](operator/oidc-runbooks/index.md#store-the-client-secret)), or `file:/path` for a file only the trstctl user can read, which takes no tenant. |
| `TRSTCTL_AUTH_OIDC_AUTH_ENDPOINT` | from discovery | The IdP's authorization endpoint the browser is redirected to. |
| `TRSTCTL_AUTH_OIDC_TOKEN_ENDPOINT` | from discovery | The IdP's token endpoint the callback exchanges the authorization code at. |
| `TRSTCTL_AUTH_OIDC_REDIRECT_URI` | unset | External callback URL, usually `https://trstctl.example.com/auth/callback`. |
| `TRSTCTL_AUTH_OIDC_JWKS_URL` | from discovery | Where the IdP publishes its signing keys. They are read at the first sign-in, every hour in use, and when a token names a key trstctl does not know yet. While the IdP cannot be read, the last keys count for a day. |
| `TRSTCTL_AUTH_OIDC_JWKS_FILE` / `TRSTCTL_AUTH_OIDC_JWKS_JSON` | unset | Pinned signing keys instead, never fetched. Replace them and restart when the IdP replaces its keys. |
| `TRSTCTL_AUTH_OIDC_SESSION_SECRET_FILE` | `TRSTCTL_AUTH_SESSION_SECRET_FILE` | A separate HMAC secret file for browser sessions, created with 32 random bytes if absent. |
| `TRSTCTL_AUTH_OIDC_SESSION_TTL` | `12h` | How long a browser session lasts. |
| `TRSTCTL_AUTH_OIDC_DEFAULT_TENANT` / `TRSTCTL_AUTH_OIDC_ALLOW_DEFAULT_TENANT` | unset / `false` | The workspace of everyone no other mapping matches, and the switch that allows it. See [Map users to a workspace](operator/oidc-runbooks/index.md#map-users-to-a-workspace). |
| `TRSTCTL_AUTH_OIDC_TENANT_CLAIM` / `TRSTCTL_AUTH_OIDC_CLAIM_IS_TENANT` | unset / `false` | The token claim that names a workspace, and whether its value is the workspace ID itself. Otherwise `tenant_mappings` must have a `claim` row for each value. |
| `TRSTCTL_AUTH_OIDC_GROUPS_CLAIM` | unset | The token claim with the person's groups, for the `group` rows of `tenant_mappings`. |
| `TRSTCTL_AUTH_OIDC_SCOPES` | unset | Comma-separated scopes to ask for besides `openid`, `email` and `profile`, usually `groups` for a provider that sends the groups only on request (`auth.oidc.scopes`). |
| `TRSTCTL_AUTH_OIDC_DEFAULT_ROLES` | unset | Comma-separated roles for an OIDC session whose tenant mapping names none. A tenant member record that names roles replaces them (see [session roles](#session-roles)). |
| `TRSTCTL_AUTH_SAML_ENABLED` | `false` | Enables the served SAML 2.0 SP. |
| `TRSTCTL_AUTH_SAML_ENTITY_ID` | unset | Stable SP entity ID, often the metadata URL. |
| `TRSTCTL_AUTH_SAML_METADATA_URL` | unset | External URL for `/auth/saml/metadata`. |
| `TRSTCTL_AUTH_SAML_ACS_URL` | unset | External assertion consumer service URL for `/auth/saml/acs`. |
| `TRSTCTL_AUTH_SAML_IDP_METADATA_FILE` / `TRSTCTL_AUTH_SAML_IDP_METADATA_XML` | unset | IdP metadata XML containing the signing certificate. |
| `TRSTCTL_AUTH_SAML_SESSION_SECRET_FILE` | `TRSTCTL_AUTH_SESSION_SECRET_FILE` | A separate HMAC secret file for browser sessions. |
| `TRSTCTL_AUTH_SAML_TENANT_CLAIM` | unset | SAML attribute whose value feeds tenant mapping. |
| `TRSTCTL_AUTH_SAML_GROUPS_CLAIM` | unset | SAML attribute whose values feed group-to-tenant mapping. |
| `TRSTCTL_AUTH_SAML_DEFAULT_ROLES` | unset | Roles for a SAML session whose tenant mapping names none; member roles replace them as for OIDC. |
| `TRSTCTL_AUTH_SAML_REQUIRE_REQUEST_CORRELATION` | `false` | Accept only responses to a sign-in this browser started; IdP-initiated (unsolicited) responses are refused. A response that names an AuthnRequest must match this browser's request whether or not this is set (C0292). |
| `TRSTCTL_AUTH_LDAP_ENABLED` | `false` | Enables served LDAP / Active Directory login at `POST /auth/ldap/login`. |
| `TRSTCTL_AUTH_LDAP_URL` | unset | Directory URL. Use `ldaps://` for production; login, password change and writeback verify the server name and check the runtime CA distrust list before any bind. `ldap://` is accepted only on loopback, or with `TRSTCTL_AUTH_LDAP_START_TLS`. |
| `TRSTCTL_AUTH_LDAP_CA_FILE` | unset | `auth.ldap.ca_file`: PEM file with the CA certificates that issue the directory's TLS certificate, for a directory under a private CA (most Active Directory and internal LDAP deployments). Read and checked at startup; it replaces the system roots for directory connections, and the runtime distrust list still applies. |
| `TRSTCTL_AUTH_LDAP_START_TLS` | `false` | `auth.ldap.start_tls`: upgrade an `ldap://` connection (port 389) to TLS before any bind. A failed upgrade closes the connection; nothing is sent in plaintext. Refused with an `ldaps://` URL. |
| `TRSTCTL_AUTH_LDAP_USER_DN_TEMPLATE` | unset | Direct-bind DN template such as `uid={username},ou=people,dc=example,dc=org`. After binding, the server reads the directory entry at that DN and uses its returned DN as the subject. The entry must be readable by the bound user or the configured service account; login fails closed if it cannot be read. |
| `TRSTCTL_AUTH_LDAP_BIND_DN` / `TRSTCTL_AUTH_LDAP_BIND_PASSWORD_FILE` | unset | Optional read-only service bind for user and group searches, including the post-bind identity lookup in direct-bind mode. The password file is read at startup: after changing it, restart the server. |
| `TRSTCTL_AUTH_LDAP_USER_SEARCH_BASE_DN` / `TRSTCTL_AUTH_LDAP_USER_FILTER` | unset | User lookup when no direct-bind template is used. |
| `TRSTCTL_AUTH_LDAP_GROUP_SEARCH_BASE_DN` / `TRSTCTL_AUTH_LDAP_GROUP_FILTER` | unset | Group lookup; `{user_dn}` and `{username}` are escaped before search. |
| `TRSTCTL_AUTH_LDAP_GROUP_NAME_ATTRIBUTE` | unset | Group attribute mapped to `tenant_mappings[].group`, usually `cn`. |
| `TRSTCTL_AUTH_LDAP_SESSION_SECRET_FILE` | `TRSTCTL_AUTH_SESSION_SECRET_FILE` | A separate HMAC secret file for browser sessions. |
| `TRSTCTL_AUTH_LDAP_DEFAULT_ROLES` | unset | Roles for an LDAP session whose tenant mapping names none; member roles replace them as for OIDC. |

A wrong password, an unknown or disabled user, an unreachable directory and a TLS
trust failure all answer the person signing in with the same `LDAP bind failed`, so
an attacker learns nothing about which part failed. The reason goes to the
server log as `ldap sign-in refused` with the user name and the directory's own
answer (for example an Active Directory `data 533` code for a disabled account).
After ten wrong passwords for one account, that account is locked for 15 minutes,
even with the right password; the answer is `429` with `Retry-After` and says the
account is locked. The lock is per server process.

Refused SAML and OIDC returns are logged the same way, as `browser sign-in refused`
with the reason (for example an audience mismatch, an expired or replayed assertion,
or a failed token exchange). A browser is sent to the console's sign-in page,
which explains the refusal; an API caller gets the `401` problem. A SAML
response is accepted only within 90 seconds of when the identity provider issued
it, and its validity times allow up to three minutes of clock difference between
the identity provider and this server; keep both clocks synchronized.

Disabling or removing a user in the directory stops their next sign-in but does
not end a session they already have; it ends when its TTL does. Offboard the
member in trstctl (or deprovision them by SCIM) to end it at once.

When upgrading from a build that used the typed DN as an LDAP session subject,
replace the LDAP session signing secret on every node as part of the rollout.
This invalidates sessions issued under the old case-sensitive subject spelling;
otherwise those sessions remain usable until their configured session TTL ends.
Keep the replacement secret identical across nodes and use the deployment's
normal secret-rotation procedure.

An OIDC login started from a protected console page returns to that page after
sign-in, including its query filters and fragment. This also works when opening
a bookmarked page after the browser session has expired.

The console passes a local `return_to` path to `/auth/login`. The server validates
it and binds it to the same one-use pre-login record as state, nonce, and PKCE;
a callback parameter cannot replace it. A tenant-mapping recovery page retains
that validated destination for the next sign-in attempt.

The path is limited to 4096 bytes. External URLs, protocol-relative URLs,
backslashes in the path, control characters, and login or authentication routes
are ignored. With an absent or invalid destination, OIDC uses its configured
`auth.oidc.login_redirect`, or `/` when unset. The LDAP console form resumes its
validated local destination after confirming the new session.

A high-risk access template (A277, `reauthenticate_within_seconds`) needs a fresh sign-in:
`/auth/login?reauth=1` asks the provider for `prompt=login` and `max_age=0`, and the callback
mints a session only when the id_token's `auth_time` is no earlier than that sign-in's
start (one minute of clock allowance); otherwise it answers `401` and the console's login
page says the provider reused its session. A provider must therefore honor `prompt=login`
and send `auth_time` for high-risk templates to be usable through OIDC. A directory (LDAP)
sign-in is fresh as of the moment its password was verified.

A console-started SAML login passes the same local `return_to` input to
`/auth/saml/login`. The server binds its raw value to the random state and SAML
request ID in a signed, ten-minute browser context. The destination is never sent
to the identity provider, and ACS query or form parameters cannot replace it.
Two HttpOnly cookies carry that context, each limited to 3500 value bytes so the
serialized cookie fits browser limits. The 4096-byte input limit applies before
URL encoding, including for Unicode paths. Instances using the same browser-session
secret can validate the context without shared process memory.

Absent or invalid initial destinations, older in-flight logins without either
context cookie, and IdP-initiated logins use the configured post-login default.
A partial, duplicate, tampered or expired context in an SP-initiated callback
returns HTTP 400; restart sign-in. Successful login clears both context cookies.
This destination binding supplements the existing SAML assertion verification;
it is not an assertion-replay cache or an authenticated session.

### Local sign-in (the first administrator)

A passphrase kept in this control plane is the way into a new install that has no
identity provider. The first administrator claims the install with the
[one-time setup link](getting-started.md#the-one-time-setup-link) and chooses a
user name and passphrase; after that, the console's sign-in page offers
**Sign in with passphrase**. It is on by default and meant for the first
administrator and for break-glass; an install that runs an identity provider
keeps using it for everyone else.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AUTH_LOCAL_ENABLED` | `true` | Serves `POST /setup/claim` and `POST /auth/local/login`. Off removes both routes. |
| `TRSTCTL_AUTH_LOCAL_MAX_CONCURRENT_HASHES` | `4` | At most this many Argon2id hashes run at once (0 to 64). A request over the bound answers `429` with `Retry-After` at once instead of queueing, so a flood of sign-ins cannot exhaust memory. |
| `TRSTCTL_AUTH_SESSION_SECRET_FILE` | `data/auth/session.secret` | HMAC secret that signs browser sessions, for every sign-in method that names no `session_secret_file` of its own. It is created with 32 random bytes and mode `0600` on first use. While left at its default and the issuing CA certificate file (`ca.cert_file`) has been moved, it is created beside that file as `session.secret` instead, so a deployment that moves its state paths never needs the working directory to be writable. The Helm chart mounts one shared Kubernetes Secret (`session.existingSecret`, or a generated one kept across upgrades) so every replica signs and verifies with the same key; the Compose file sets `/data/auth/session.secret` in the control plane's volume. When an identity provider names its own session secret, that one signs local sessions too, so one cookie format serves every method. |

The routes and what they answer:

- `POST /setup/claim` takes JSON `{"code","username","passphrase"}` and an
  `Idempotency-Key` header, and works once, on an unclaimed install. `200`
  `{"status":"claimed"}` sets the session cookies. A wrong, expired, already used
  or replaced code all answer the same `401`; a failure never uses the code up.
  A retry with the same key, user name and code answers `200
  {"status":"already_set_up"}` and changes nothing. The passphrase needs at least 12
  characters and may not be the user name (`422`); there is no list of known-bad
  passphrases yet.
- **Scripting the claim and sign-in.** These two routes run before any session
  exists, so they accept only a request that looks like this server's own page:
  `Content-Type: application/json`, an `Origin` header that is exactly this
  server's origin (`server.public_origin` when set, otherwise the scheme and
  host you reached), and, when present, `Sec-Fetch-Site: same-origin`. A script
  sends `-H "Origin: https://trstctl.example.com"`; a missing or different
  `Origin` answers `403` "this request must come from this server's own page".
  After sign-in, every write made with the session cookies must also send the
  `trstctl_csrf` cookie's value in an `X-CSRF-Token` header (the console does
  this). Automation should use an API token (`Authorization: Bearer`), which
  needs neither.
- `POST /auth/local/login` takes `{"username","passphrase"}`. Every failure answers
  the same `401`, whether the user exists or not, and an unknown user costs the
  same Argon2id and database work as a real one. The first two wrong passphrases
  cost no wait; after that the wait is 1, 2, 4, 8 and then 15 minutes between
  attempts. A successful sign-in also sets a long-lived **device cookie**
  (`trstctl_device`, `__Host-trstctl_device` under TLS; `HttpOnly`, `SameSite=Strict`).
  It holds a random device id, the account, the credential's set-time, an expiry
  and a keyed MAC (derived from the session secret), and no secret that signs
  anyone in. A browser that presents it is judged by that device's own wait and is
  never refused because of other clients' failures, so an attacker cannot lock out
  a browser that has signed in before. Every sign-in without a valid device cookie
  shares one budget per account across all networks: 10 real passphrase checks per
  hour, at most 240 real guesses a day however many networks the attacker holds;
  beyond it the answer is the same `401`, a correct passphrase included, until the
  window ends. The consequence: an administrator signing in from a browser that has
  never signed in can be delayed by an attacker who spends that budget; the escape
  is `trstctl admin local-signin reset <username>` on the host (or waiting out the
  hour). A passphrase change, a reset and rotating the session secret retire every
  device cookie. Each cookie is bound to the credential event. An upgrade from timestamp-bound device cookies requires one successful passphrase sign-in to recognize that browser again. The wait is a delay,
  never a lock, and a correct passphrase after it signs in. On an install with no
  local credential the route answers `401` at once and does no hashing.
- `POST /auth/local/reset` takes `{"code","username","passphrase"}` and an
  `Idempotency-Key` header: the one-time reset link that `trstctl admin local-signin reset
  <username>` printed on the host (see below). It sets the new passphrase, clears the
  account's counters and ends every session of the account; it does not sign anyone
  in. A wrong, expired, used or replaced link answers the same `401`, and the code
  is checked first on every request, so a wrong code has no effect whatever
  `Idempotency-Key` it carries. A reset's own retry (same key, same code) is
  acknowledged within its lifetime. A repeat preserves later sessions and failures. A passphrase change ends an outstanding link.
- `POST /api/v1/auth/local/passphrase` (a signed-in local administrator) changes the
  passphrase. It needs the current passphrase, a sign-in no older than 15
  minutes, and an `Idempotency-Key`; it ends the account's other sessions.
- The two public POSTs are protected without a session cookie: the body must be
  JSON, `Origin` must equal the server's own origin, and `Sec-Fetch-Site`, when
  sent, must be `same-origin`; the `Host` must also be one the server answers to
  (see `TRSTCTL_SERVER_PUBLIC_ORIGIN`). The code is checked first, so a correct code
  is never refused by a throttle or by other sources' traffic (only the same source's
  own request rate can refuse it); failed claims are counted per source network (an
  IPv4 address or an IPv6 /64), and a network over its budget gets `429` with
  `Retry-After` for a wrong code. There is no install-wide budget; a large
  per-replica ceiling on these routes protects the process and is applied only to
  wrong codes and to sign-ins without a device cookie. Behind a reverse proxy, set `server.trusted_proxies`; without it every client has the proxy's address and the per-network throttles apply to all of them at once. Failures are never
  logged one by one into the event log: an hourly `auth.local.signin_failures_summary`
  event carries the count.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_SETUP_CLAIM_LOOPBACK_ONLY` | `false` | `true`: `POST /setup/claim` accepts only a request whose TCP peer is a loopback address and that carries no `X-Forwarded-For`, `Forwarded` or `X-Real-IP` header, or the headers `X-Forwarded-Host` and `X-Forwarded-Proto`, and refuses others with `403`. A forwarded header is never believed, and the server rejects proxy requests carrying any of those headers. A same-host proxy that strips all forwarding headers has the same TCP peer as a browser on the host. Exclude `/setup/claim` from that proxy and open the setup link directly on the host. |
| `TRSTCTL_SERVER_PUBLIC_ORIGIN` | empty | `server.public_origin`: the one origin browsers use, `scheme://host[:port]` with no path. When set, the claim, the sign-in and the reset accept only requests whose `Origin` and `Host` are exactly it, and the setup link names it. When empty over plain HTTP, those routes accept only a loopback `Host` (`localhost`, `127.0.0.1`, `[::1]`), which defeats DNS rebinding. Plain HTTP is itself a loopback-only development mode (`TRSTCTL_DEV_ALLOW_PLAINTEXT`). It also makes the links in mails and chat messages whole addresses; without it they name the page and what to look for, and Home and the Notifications page say so once. |
| `TRSTCTL_SERVER_PUBLISHED_PORT` | empty | `server.published_port`: the port under which people reach the control plane when it is not the one it listens on, such as the published port of a container. Only the setup link uses it. The Compose stack sets it from `TRSTCTL_CONSOLE_PORT`. |

**Tenant local sign-in policy.** Read the current setting with `trstctl-cli tenant local-signin show`. After claiming the installation, the local
passphrase keeps working when you configure an identity provider. To turn local
sign-in off, sign in through that provider as a tenant administrator. Have a
second, active tenant administrator sign in through a configured provider too.
Open the local administrator sign-in setting on the platform system page, review
the effect on existing local sessions and confirm. The service checks both
administrator identities and refuses the change if recovery access is missing.

The setting is available at `GET /api/v1/tenant/local-signin`. A tenant
administrator can use an authenticated browser session and an
`Idempotency-Key` with `PUT /api/v1/tenant/local-signin` and
`{"enabled":false}` or `{"enabled":true}`. Turning sign-in back on requires
a new local login. You can verify who changed the policy in the
`tenant.local_signin.set` audit event.

If the provider is unavailable and local sign-in is off, run
`trstctl admin local-signin enable` as the service's operating-system user,
from the installation directory with its usual configuration. Sign in again.
The audit records the host actor `trstctl:local-recovery`.

On Linux and macOS, a running embedded installation accepts these host commands
through a private Unix socket. Its directory is mode 0700, the socket is mode
0600, and each process verifies the other process's operating-system UID.
The normal location is `<nats.store_dir>/host-admin/admin.sock`. Long paths
use a private directory under the system temporary directory named for the
UID and a digest of the canonical store path. Keep the configured data path
free of symlinks. When the service is stopped, the command opens the existing
store with the installation's signer and deployment key. Platforms without
Unix peer verification use the stopped-service path for embedded installations.

Each live invocation gets a command UUID. To retry the same operation
explicitly, set `TRSTCTL_HOST_COMMAND_ID` to the same canonical UUID on both
invocations. A repeated enable returns its confirmation. A repeated reset or
token creation returns the recorded completion status and withholds the
one-time credential. If a connection fails during delivery, inspect the audit
record before requesting a replacement.

**Local passkeys.** A signed-in local administrator can register a discoverable
authenticator from **Account and preferences**. Use the HTTPS hostname named
by `server.public_origin`, or localhost on a local evaluation. The browser
confirms user verification for every registration and sign-in. Each challenge
expires in five minutes and can complete once. A passkey belongs to one
tenant, account and relying-party hostname. Its private key stays with the
authenticator. Role changes take effect through the current membership. A
completed host reset, offboarding or erasure retires the account’s old keys.
When a synced authenticator reports a lower nonzero counter, the audit trail
records `auth.local.passkey.counter_warning`. A zero counter is supported.

**Recovering a locked-out administrator.** Run `trstctl admin local-signin reset
<username>` on the host, using the installation's configuration and working
directory. Recovery needs the existing deployment key at
`TRSTCTL_SECRETS_KEK_FILE` and access to the configured signer. The command
uses that custody to find the same tenant-bound account that claimed the install.
If the key file is missing, restore it from the installation's backup before
retrying. Recovery clears that account's failure counters and cookieless
budget (never another account's, and never a network's sign-in throttle), records an audit
event whose actor is `trstctl:local-recovery`, and prints one single-use reset link
(`/setup#reset=<code>&user=<name>`), valid for `TRSTCTL_SETUP_SECRET_TTL` (60 minutes
by default). The service stores a hash of the code. The host command prints the
link once to standard output. With Compose, run the command using `docker compose
exec` in your private terminal. A one-off container or a CI job can retain its
standard output in logs. Open the link, choose a new passphrase, and sign in.

The server computes an Argon2id verifier using 64 MiB, three passes and four
lanes. It encrypts that verifier before appending the credential event. A
passphrase change uses schema 3. A claim or host-issued reset uses schema 5,
which records the complete decision in one event so it survives an interrupted
database commit. Both formats authenticate the tenant, account and event ID.
The projection records the event's schema and ID, and key rotation preserves that binding.
Audit views, exports, feeds and generated audit archives redact the verifier.

An upgrade reads earlier sealed credentials (schema 2) and historical clear
verifiers (schema 1). A passphrase change or host reset writes the current format.
Historical copies of schema 1 events and pre-upgrade backups can retain the old
verifier. Restore preflight rejects raw history containing a live schema 1
credential event. In-place upgrades can read these credentials. On replicated
installations, upgrade all projectors and writers before
claiming an account, changing a passphrase or consuming a reset link. An older
projector stops when it reads the newer event schema.

The attempt counters live in `local_signin_attempts`, an ephemeral
table like the browser-session table: it is not in snapshots, it is not rebuilt
from events, and rows idle for a day are removed.

**Upgrading an install that has an identity provider.** Existing sessions stay valid:
local sign-in reuses that provider's session issuer and secret, and
`auth.session_secret_file` is not read while the provider names its own. An install with no identity provider
created no sessions before, so there is nothing to invalidate. The old
`/auth/breakglass/login` emergency-administrator route was never mounted by the
control plane and is removed; the CA emergency issuance ceremony is a different
feature and is unchanged.

### API tokens

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AUTH_API_TOKEN_MAX_LIFETIME` | `2160h` (90 days) | Longest lifetime of a token minted through `POST /api/v1/access/api-tokens`, and the expiry a token gets when its request names none. A later `expires_at` is refused with 422. `0` means unlimited, an explicit opt-out. Tokens from `trstctl token create` (deployment custody) and short-TTL ephemeral keys are not affected. In the last 14 days of a token, `trstctl-cli` and the Kubernetes controller say when it ends, and [`trstctl_api_tokens_ending`](observability.md#metrics) counts it. |

A token minted through the API for a different subject is delegated: it works with its
subject's scopes, but approval and denial routes refuse it (see
[Policy & governance](features/policy-and-governance.md)).

### One member record, one login method

Subjects from every enabled browser login method (OIDC, SAML, LDAP, Kerberos,
NTLM) share one namespace per tenant, and a member record's roles apply to
whoever presents its subject. To keep a second method from inheriting a
member's roles by issuing the same subject string, a member record is bound to
the login method of the first sign-in for its subject (Kerberos and NTLM count
as one method, the Windows directory):

- A sign-in for that subject from another enabled method is refused with 403.
- A session from another method that already exists receives none of the
  record's access.
- Offboarding clears the binding; after a rehire the next sign-in binds again.
  A former local account comes back through a new invitation for its user name,
  which binds the record to local sign-in with a new passphrase.
- If the bound method is no longer enabled, the record moves to the method
  that signs in. To move people to a new identity provider, disable the old
  method rather than running both.

The binding is recorded as a `tenant.member.login_source_bound` event with the
person as actor. A subject with no member record is not bound and holds only
the roles its own method's tenant mapping gives it. Until a member's first
sign-in the record is unbound, so with more than one method enabled, have
members sign in before granting broad roles, and enable only methods whose
identity source does not let users choose their own identifier. Startup warns
when more than one method is enabled.

### Session roles

Browser sessions survive a restart. They are signed with `auth.session_secret_file`,
or with the `session_secret_file` of the first identity provider that names its own.
Enabling or disabling such a provider changes the key, and everyone signs in again
after that restart.

A browser session starts with the roles of the tenant mapping that matched
(`tenant_mappings[].roles`), or with `default_roles` when that mapping names none.
When the signed-in person has a tenant member record that names roles, set in
**Operations → People and roles**, through `PUT /api/v1/access/members/{subject}` or
by SCIM, those roles replace the sign-in roles on every request. A member record that
names no roles keeps the sign-in roles. Offboarding immediately invalidates that
subject's browser sessions and API tokens, including while the event projector is
recovering; subsequent requests return 401. An explicit rehire creates a new
member event and requires new sessions and tokens. Old credentials stay revoked.
Member upserts require a `roles` array, including on metadata edits and rehires.
Use `[]` to deliberately clear all member roles; that change still requires
`access:role.assign` and cannot target the caller's own member record. Omitting
`roles` or sending `null` is rejected, so a partial update cannot silently
restore broader sign-in roles.
Member upserts and offboarding require both `access:write` and
`access:role.assign`. The caller must hold every permission in the member's
current roles and any replacement roles; a member with the wildcard requires a
wildcard caller. An empty role set can restore sign-in roles, so clearing roles
requires a wildcard caller. A member with no recorded roles, or offboarding a
subject with no member record, also requires a wildcard caller because sign-in
authority is not known to the member API. A new member may receive explicit,
nonempty roles from a caller who holds every proposed permission. The last active member with wildcard
authority cannot be offboarded or changed to a lesser role.
Role changes commit a subject-bound admission fence before their event is appended.
While that exact event is pending projection, existing browser sessions keep their
identity but have no grants; an access check returns 403. A failed member/fence
read returns an error rather than restoring roles from the old cookie. Recovery
replays the exact event; a later offboard supersedes one that never appended.
Subject erasure also revokes existing browser sessions and leaves an offboarded
pseudonymous member tombstone, even when the member update had not projected yet.
Recovery compares source event sequence with the erasure event: an older pending
role change cannot reactivate the erased subject. A later explicit rehire requires
a new member event and new browser login; the old session remains revoked.
`GET /auth/me` returns the roles the session holds. The evaluation compose files set
`default_roles` to `admin` so the first operator can sign in; in production, leave it
unset or use a read-only role and grant more through member records or mappings.

### Custom roles

A tenant can define its own roles as named subsets of the permissions the
built-in roles grant: `PUT /api/v1/access/roles/{name}` with `permissions` and an
optional `description` (`trstctl-cli access roles define NAME -f role.json`, or
**People and roles → Define custom role**). Defining needs `access:write` and every
permission the role grants, so nobody can define a role broader than themselves;
assigning one to a member also needs `access:role.assign` and every permission it
grants. The same hold-what-you-grant rule applies when assigning a built-in role.
Names are 2 to 63 lowercase letters, digits or hyphens; built-in names are
taken, and the wildcard and the agent channel's machine permissions are never
grantable. A role resolves on every request, so redefining it changes what its
holders can do at once on every replica. `DELETE /api/v1/access/roles/{name}`
(`access roles delete`) deletes a role no member holds; a held role is refused with
409. `GET /api/v1/access/roles` lists the built-in roles and the tenant's custom
roles (`custom: true`). A directory group grants a custom role through the SCIM
token's `group_roles`, below.

### SAML and LDAP sign-in

<!-- edition-ledger:begin paid-enterprise_sso -->
> **Needs an Enterprise license:** tenant SAML/LDAP/SCIM (Enterprise SSO) (`enterprise_sso`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, SAML and LDAP sign-in keep working, so that nobody is locked out. SCIM can still remove people and rights; it cannot add them.
<!-- edition-ledger:end paid-enterprise_sso -->

OIDC sign-in, described above and below, is free. The SAML and LDAP / Active Directory settings in
this section need the license; see [License](#license).

## SCIM provisioning

<!-- edition-ledger:begin paid-enterprise_sso -->
> **Needs an Enterprise license:** tenant SAML/LDAP/SCIM (Enterprise SSO) (`enterprise_sso`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, SAML and LDAP sign-in keep working, so that nobody is locked out. SCIM can still remove people and rights; it cannot add them.
<!-- edition-ledger:end paid-enterprise_sso -->

SCIM 2.0 provisioning requires Enterprise SSO and is optional and separate from browser sign-on. Enable it when
your identity provider should push users and groups into trstctl instead of an
operator maintaining role membership by hand. The served endpoint is `/scim/v2`:
IdPs use `POST /scim/v2/Users`, `PATCH /scim/v2/Users/{id}`,
`POST /scim/v2/Groups`, and `PATCH /scim/v2/Groups/{id}`.

Each SCIM bearer token is bound to exactly one tenant in config. trstctl reads the raw
token from `auth.scim.tokens[].token_file`, hashes it at startup, wipes the raw bytes,
and keeps only the hash. When the file changes (its size, modification time, or the
file itself), trstctl reads it again within two seconds, so rotating a token is
rewriting its file, and the old token stops working then; no restart is needed. A
rewrite it cannot use (an empty or unreadable file, or a token another entry already
uses) is logged and the last good token stays in effect. Adding a token entry is a
configuration change and needs a restart. The token selects the tenant for every
SCIM request; tenant ids in SCIM payloads are ignored. A group named for a built-in
role grants that role, so an IdP group with display name `viewer` grants the built-in
`viewer` role to its members. Any other group needs an entry in
`auth.scim.tokens[].group_roles`, mapping the group's display name to a built-in role
or a [custom role](#custom-roles); a group with no entry is refused and grants
nothing, and a group mapped to a custom role the tenant has not defined is refused
with that role's name. Each role takes at most one group, and a mapped role is listed
under its group's name.

Where a second person decides (`require_approval`), a group that gives a role which
decides requests or administers gives it only after two people approved that mapping.
The first time the directory sends such a group, trstctl records a request and answers
`403` with its number. After two people approved it, the directory sends the group again,
and the mapping stands for later members too. See
[changes of how the organization is governed](features/policy-and-governance.md#changes-of-how-the-organization-is-governed).

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AUTH_SCIM_ENABLED` | `false` | Enables the served SCIM 2.0 provisioning surface under `/scim/v2`. |
| `TRSTCTL_AUTH_SCIM_TOKEN_NAME` | `scim` | Human label used in audit actor metadata for the single env-configured token. |
| `TRSTCTL_AUTH_SCIM_TOKEN_TENANT_ID` | unset | Tenant this SCIM token may provision. Required when SCIM is enabled through env. |
| `TRSTCTL_AUTH_SCIM_TOKEN_FILE` | unset | File containing the raw bearer token. Required when SCIM is enabled through env. |
| `TRSTCTL_AUTH_SCIM_SUBJECT_ATTRIBUTE` | `userName` | Attribute containing the exact login subject: `userName` or explicit `externalId`. Part of the complete single-token env configuration. |

Choose the login-subject mapping before provisioning. By default, `userName`
must equal the exact authenticated principal (for OIDC, its `sub` claim), not
merely its email address. If your IdP sends a readable `userName` and an opaque
login subject separately, set `auth.scim.tokens[].subject_attribute: externalId`
and configure that IdP's SCIM attribute mapping to put the exact login subject
in `externalId`. SCIM defines `externalId` as a client-issued identifier; it is
**not automatically an OIDC subject**. trstctl never infers this binding from an
email address. Only a trusted deployment configuration selects the attribute.
The console's **People and roles → SSO groups and role bindings** panel shows
the current session's exact sign-in subject. Use it to check the IdP's SCIM
attribute mapping before the first provision. For LDAP, that subject is the
directory-returned DN rather than the typed short login name, so case variants
of one account share the same member and offboarding fences.

For SAML, the subject is the assertion's `NameID`, and some identity providers
send a different `NameID` depending on who started the sign-in. With Keycloak's
defaults, for example, a sign-in started at trstctl (SP-initiated) can carry the
email address while one started from the IdP's portal (IdP-initiated) carries
the user name, and the two are two different members. Set the IdP client to one
`NameID` format for both flows (persistent, or email), check the subject shown
in **People and roles**, and provision SCIM to match it.

SCIM creates and updates members; it is not a way to sign in. A SCIM-provisioned
person signs in through the tenant's SAML, LDAP or OIDC mapping, and a tenant
whose SCIM token has no matching sign-in mapping has members who cannot sign
in. The provisioned subject must equal the subject that sign-in presents.

Both `userName` and `externalId` are retained and returned. The selected attribute
becomes the stable SCIM resource `id` and tenant-member subject. It cannot change
through PUT or PATCH. With the explicit `externalId` mapping, the readable
`userName` can change without moving permissions to a new login. User names are
unique ignoring case within the tenant, including inactive resources. Provision
the user first, then send the returned resource `id` as each group's member
`value`. An inactive user must be explicitly activated before a group grant;
a delayed group removal never activates an offboarded user. If event projection
is interrupted during deprovisioning, the subject remains denied and the exact
first offboard command resumes after restart. A group delta cannot reactivate
the subject; send an explicit active user update after recovery.

A SCIM token can list and change only members whose source is `scim` and whose
stored subject mapping matches that token. A local or recovery member stays
outside its scope even if `userName` matches; a group delete skips those members,
and a direct GET, PUT, PATCH, DELETE, or group add/remove returns 404 for them.
`POST /Users` cannot claim a local member or a subject that already owns or minted
an active API token. To move an existing local account under SCIM, an operator
must first verify the exact login subject and deliberately update that member
through `PUT /api/v1/access/members/{subject}` with `source: "scim"`, its
complete intended `roles` array, and `scim_identity`. The identity must include
`user_name` and `subject_attribute` (`userName` or `externalId`); include
`external_id` when selecting `externalId`. The selected value must exactly equal
the path subject. The operator must verify the IdP mapping before submitting
this request. This is an operator action, not something the SCIM
token can do for itself. A SCIM deletion, `active:false`, or admin-group removal
returns 409 if it would remove the last active member with the `admin` role.

Changing a token's mapping does not relink existing accounts. Legacy SCIM-source members
without a stored binding are hidden from the `externalId`-mapped user list until
explicitly provisioned with the correct subject. Review existing email-named
members, create the correctly bound resource, reapply intended groups, and
retire mistaken memberships. Existing bound resources reject a different mapping.
Verify a real existing browser session and API token lose access after `active:false`
or DELETE; a successful provisioning response alone is insufficient evidence.
Use a new idempotency key for each deliberate lifecycle change. Retry the same
operation with its original key and body.

Directory writeback (A73): a token may also name the directory's own SCIM 2.0
endpoint with `writeback_endpoint` and `writeback_token_file` (both or neither;
https, or http only to a loopback host). A role change or offboard an operator
makes in trstctl to a member that token provisioned is then written to the
directory's User (`active` and `roles`), read back, and recorded as
`scim.writeback.recorded`. Enable writeback only where trstctl manages the
entire SCIM `roles` list. Each delivery replaces that list with the member's
current roles. Once the member is offboarded, even an earlier queued grant
sends `active=false` and an empty list. The earlier roles stay in local history.

Before sending the update, trstctl requires a single lookup result that matches
the member's configured login attribute. It compares `userName` without regard
to case and `externalId` exactly. After the update it checks the same resource
ID, an explicit `active` value and the expected roles. The directory may omit
unassigned roles or return `null` or `[]`. A refused readback can follow a
successful update. Verify the account in the directory before retrying.

The outbound bearer is held in locked memory and,
like the inbound tokens, reloaded when its file changes (A207-L1): rotate it by
writing the file, and the next write-back carries the new bearer without a
restart; an unreadable or empty rewrite keeps the last good one.
A writeback is delivered by tenant, so a tenant whose token has writeback may have only
that one SCIM token; startup refuses a second token (with or without writeback) for it.

A directory on a private network is reached only through the networks the
operator lists for that token in `writeback_private_egress_cidrs` (exact private
networks, the same rule as `notifications.tenant_private_egress`; never
loopback, link-local or a metadata address). A literal private endpoint that is
not listed fails validation, naming the setting; a host name that resolves to
an unlisted private address is refused at dial, and the writeback is recorded
as refused with that reason instead of being retried. When the directory's
certificate chains to an internal CA, name its PEM root in `writeback_ca_file`
(an absolute path, read at startup); that root is trusted for this directory
only, and the runtime distrust list still applies.

The environment variables replace the token list as one complete single-token
configuration. A mapping-only environment override fails validation when enabled;
use the per-token config field for a multi-token deployment. Example:

Example multi-token SCIM config:

```yaml
auth:
  scim:
    enabled: true
    tokens:
      - name: okta-payments
        tenant_id: 22222222-2222-2222-2222-222222222222
        token_file: /etc/trstctl/scim/okta-payments.token
        subject_attribute: externalId # IdP mapping must supply the exact login subject
        group_roles: # directory group display name -> built-in or tenant custom role
          payments-ops: payments-operator
          Platform Admins: admin
      - name: entra-platform
        tenant_id: 33333333-3333-3333-3333-333333333333
        token_file: /etc/trstctl/scim/entra-platform.token
        writeback_endpoint: https://directory.example.internal/scim/v2 # the directory's own SCIM server
        writeback_token_file: /etc/trstctl/scim/entra-platform.writeback.token
        writeback_private_egress_cidrs: [10.20.0.0/24] # the directory's private network
        writeback_ca_file: /etc/trstctl/scim/directory-root.pem # its internal CA
```

Example SAML config:

Use HTTPS for browser SAML login. The identity provider posts its response back
to `/auth/saml/acs`; the two ten-minute correlation cookies and the two return
context cookies (when a valid destination was requested) use
`SameSite=None; Secure; HttpOnly` so the browser includes them on that cross-site
POST. The ACS still validates the state, request ID and signed assertion. OIDC
correlation cookies remain `SameSite=Lax`; authenticated session and CSRF cookies
remain `SameSite=Strict`. Plaintext development retains Lax correlation cookies
and does not support cross-site SAML POST login.

```yaml
auth:
  saml:
    enabled: true
    entity_id: https://trstctl.example.com/auth/saml/metadata
    metadata_url: https://trstctl.example.com/auth/saml/metadata
    acs_url: https://trstctl.example.com/auth/saml/acs
    idp_metadata_file: /etc/trstctl/idp-metadata.xml
    # post (default) or artifact: with artifact the IdP's metadata must declare a
    # SOAP ArtifactResolutionService, which the SP calls over the back-channel.
    response_binding: post
    # Optional: sealed RSA identity advertised for assertion encryption; created on
    # first start (needs secrets.kek_file). Omit to accept plaintext assertions.
    sp_key_file: /var/lib/trstctl/saml-sp-encryption.sealed
    # Optional single logout: the IdP metadata must declare a SingleLogoutService
    # (HTTP-Redirect); register slo_url with the IdP as this SP's logout service.
    single_logout: true
    slo_url: https://trstctl.example.com/auth/saml/slo
    session_secret_file: /var/lib/trstctl/saml-session.secret
    tenant_claim: tenant
    groups_claim: groups
    tenant_mappings:
      - subject: alice@example.com
        tenant_id: 11111111-1111-1111-1111-111111111111
        roles: [admin]
```

Example Kerberos / GSSAPI config (the browser presents its domain ticket; the
keytab holds the HTTP service principal's keys exported from the KDC):

```yaml
auth:
  kerberos:
    enabled: true
    keytab_file: /etc/trstctl/http.keytab
    service_principal: HTTP/trstctl.example.com
    realm: EXAMPLE.COM
    # true only with an Active Directory KDC: map PAC group SIDs through tenant_mappings[].group
    pac_groups: false
    session_secret_file: /var/lib/trstctl/kerberos-session.secret
    tenant_mappings:
      - subject: alice@EXAMPLE.COM
        tenant_id: 11111111-1111-1111-1111-111111111111
        roles: [admin]
```

Example NTLM config (the handshake is relayed to Samba's `ntlm_auth` on a
domain-joined host; the helper, not trstctl, validates the NTLM response):

```yaml
auth:
  ntlm:
    enabled: true
    helper_command: /usr/bin/ntlm_auth        # or helper_address: unix:///run/trstctl/ntlm-helper.sock
    domain: CORP
    service_names: [trstctl.corp.example]     # required: the host names browsers reach the console by
    channel_binding_cert_file: /etc/trstctl/tls/console.crt   # optional: also require this certificate's TLS channel binding
    session_secret_file: /var/lib/trstctl/ntlm-session.secret
    tenant_mappings:
      - subject: alice@CORP
        tenant_id: 11111111-1111-1111-1111-111111111111
        roles: [admin]
```

Example LDAP / Active Directory config (`password_change` serves the self-service
password change; mode `exop` for OpenLDAP-style directories, `active_directory`
for AD over ldaps://):

```yaml
auth:
  ldap:
    enabled: true
    password_change:
      enabled: true
      mode: active_directory
    nested_groups:
      enabled: true
      mode: in_chain          # recursive (default) walks parents up to max_depth
    writeback:                # role changes made in trstctl flow back to these groups
      enabled: true
      base_dn: dc=example,dc=com
      role_groups:
        admin: cn=trstctl-admins,ou=groups,dc=example,dc=com
        viewer: cn=trstctl-viewers,ou=groups,dc=example,dc=com
    url: ldaps://ad.example.com:636
    bind_dn: cn=trstctl-reader,ou=service-accounts,dc=example,dc=com
    bind_password_file: /etc/trstctl/ldap-bind.secret
    user_search_base_dn: ou=people,dc=example,dc=com
    user_filter: "(sAMAccountName={username})"
    group_search_base_dn: ou=groups,dc=example,dc=com
    group_filter: "(member={user_dn})"
    group_name_attribute: cn
    email_attribute: mail
    session_secret_file: /var/lib/trstctl/ldap-session.secret
    tenant_mappings:
      - group: payments-trstctl-admins
        tenant_id: 22222222-2222-2222-2222-222222222222
        roles: [admin]
```

LDAP login can map several groups to one tenant. When `writeback.enabled` is
true, all mappings (including an allowed default tenant) must name that same
tenant. Startup refuses writeback for multiple tenants because one shared
`role_groups` map would let a role change in one tenant add or remove a member
of a group that grants access in another. Multi-tenant LDAP login remains
available with writeback disabled. This also covers nested group mappings.

The writeback service account needs LDAP Compare permission on each role
group's `member` attribute and permission to add or delete individual values.
The worker asks the directory about one member DN at a time, including for
Active Directory groups too large to return in one search response.

## ABAC deny overlay

ABAC is an optional deny-only overlay on top of RBAC. RBAC must grant the permission
first; the ABAC Rego module can then block the request using request attributes,
identity tags, operator-provided environment state, and time. This is useful for rules
such as "prod certs may issue only during change windows" or "break-glass
actions require an active incident."

`input.resource.project` is present only when the request names a secrets
project or targets a secret in a registered project. The API uses the project
route slug or the backing secret's
registered project and environment; Vault-compatible KV uses the same backing
secret lookup. The caller's `X-Project` header never sets this attribute or
the RBAC project scope. Routes without a verifiable project, including
break-glass routes, omit it. On those routes, write rules against the action,
request path, actor, time, or an operator-provided `input.env` value. Profile
and issuer attributes come from the route's named target or the validated
request body; a caller-supplied header does not set either attribute.

The module must declare `package trstctl.abac`, define boolean `deny`, and may define
string `reason`. Bad Rego fails startup. Runtime evaluation errors deny the request, and
policy-worker saturation returns `503` instead of allowing.

In a config file, the keys are `auth.abac.enabled`, `auth.abac.module`, and
`auth.abac.environment`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AUTH_ABAC_ENABLED` | `false` | Enables the ABAC deny overlay after RBAC on guarded API routes and on served issue/deploy/revoke lifecycle decisions. |
| `TRSTCTL_AUTH_ABAC_MODULE` | unset | Inline Rego module with `package trstctl.abac`, boolean `deny`, and optional string `reason`. Required when ABAC is enabled. |
| `TRSTCTL_AUTH_ABAC_ENVIRONMENT` | unset | Comma-separated operator state copied into `input.env`, for example `change_window=true,region=us-east-1`. |

Example ABAC config:

```yaml
auth:
  abac:
    enabled: true
    environment:
      change_window: "false"
    module: |
      package trstctl.abac
      default deny := false
      default reason := ""

      deny if {
        input.permission == "certs:issue"
        input.resource.env == "prod"
        input.env.change_window != "true"
      }

      reason := "prod certificates may issue only during a change window" if {
        deny
      }
```

## Break-glass lifecycle and reconciliation

Break-glass emergency issuance has two served paths. `POST /api/v1/breakglass/issue`
performs online m-of-n emergency issuance when a signer-backed break-glass issuer is
configured. First open the exact CSR/reason/TTL ceremony at
`POST /api/v1/breakglass/issue-ceremonies`; then distinct configured operators approve
that ceremony through the shared authenticated CA-approval route. The execution
request carries `ceremony_id` and no approver names. The server derives quorum only
from immutable `ca.ceremony.approved` event actors, consumes the ceremony once,
returns a self-verifying bundle, and records `breakglass.issued` before responding.
The same signer-backed lifecycle exposes purpose-bound rotation and target-CA
cross-sign ceremony/execution pairs under `/api/v1/breakglass/*-ceremonies`,
`/api/v1/breakglass/rotate`, and `/api/v1/breakglass/cross-sign`.
`POST /api/v1/breakglass/reconcile` handles recovery after an offline ceremony: it
accepts signed offline bundles, verifies them against trust anchors pinned in process
config, and records verified facts as `breakglass.issued` events in the hash-chained
audit log. Requests cannot supply their own verifier keys.
For a genuinely disconnected v2 ceremony, preprovision the isolated signer and
its two-custodian public kit while the control plane is healthy. The signer can
issue with the API and PostgreSQL stopped. The deployment pins the exact kit
SHA-256 in config; recovery checks the signed custodian evidence and stores the
public proof in the v3 audit event. See the [disconnected break-glass runbook](runbooks/disconnected-breakglass.md).
The server verifies every signature in a batch before recording any bundle. It
uses the tenant and signed `request_id` as a durable event identity, so retrying
the same bundle with a new `Idempotency-Key`, after a restart, or on another
replica adds no second issuance event. The response's `reconciled` count is the
number of newly recorded bundles; an exact retry returns `0`. A different valid
bundle with an already recorded request ID returns `409`. If an event-log failure
interrupts a batch after a prefix was recorded, resubmit the original batch:
the recorded prefix is skipped and the remaining bundles are processed.

`breakglass.enabled` pins reconciliation verifier material. The files may be DER, or
PEM with `CERTIFICATE` and `PUBLIC KEY` blocks, and startup fails closed when either
is missing or unreadable. `breakglass.online_enabled` additionally requires one
tenant, an already-persisted dual-control signer handle whose public key matches both
files, a distinct operator roster, and a threshold of at least two. Reconciliation-
only deployments do not need the online fields.
A one-person deployment sets `breakglass.single_operator: true`
(`TRSTCTL_BREAKGLASS_SINGLE_OPERATOR`): the threshold is then 1 with exactly one
roster operator, who approves their own request with the explicit single-operator
mark while the tenant's [single-operator mode](features/policy-and-governance.md#single-operator-mode)
holds. It is refused together with `ca.governance_mode: regulated`. An offline kit
policy carries the same choice as `"single_custodian": true`.
Set `breakglass.tenant_id` in every multi-tenant deployment: reconciliation then refuses bundles submitted by any other tenant (C0399). Version 0/1 bundles carry no tenant of their own, so a deployment that leaves it unset reconciles only version 2 bundles, which the pinned offline kit binds to a tenant; a legacy bundle is refused until `breakglass.tenant_id` is set.

Startup also checks the keys themselves. The configured public key and the offline
kit's public key must pass the structural weak-key checks (small factors, close
primes, ROCA, the operator blocklist, a small EC scalar, a bad RSA exponent); offline
keys stay with the recovery side, so that is their whole check. With
`online_enabled`, the signer handle that signs after any recorded rotation must also
prove it holds its key by signing a fresh challenge, which goes through the
dual-control authorizer like any other signature. A failure stops startup with
`startup binding <name>: weak-key check failed: ...` or `... possession proof failed:
...`, naming the binding (`breakglass.public_key_file`, `breakglass.offline_kit_file`,
`breakglass.signer_handle "<handle>"`, or the rotated handle).

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_BREAKGLASS_ENABLED` | `false` | Enables verifier material for `POST /api/v1/breakglass/reconcile`. |
| `TRSTCTL_BREAKGLASS_ONLINE_ENABLED` | `false` | Enables signer-backed issue, rotation, and cross-sign routes. Requires `enabled=true` and all custody/quorum fields below. |
| `TRSTCTL_BREAKGLASS_CA_CERT_FILE` | unset | DER or PEM CA certificate that emergency bundle certificates must chain to. Required when enabled. |
| `TRSTCTL_BREAKGLASS_PUBLIC_KEY_FILE` | unset | DER or PEM public key that verifies the emergency bundle manifest signature. Required when enabled. |
| `TRSTCTL_BREAKGLASS_OFFLINE_KIT_FILE` | unset | Read-only, public v2 offline kit copied from the isolated recovery signer before an outage. |
| `TRSTCTL_BREAKGLASS_OFFLINE_KIT_SHA256` | unset | Independent 64-character SHA-256 pin of the exact offline kit file; required when the kit file is configured. |
| `TRSTCTL_BREAKGLASS_TENANT_ID` | unset | The only tenant allowed to use the online break-glass signer. |
| `TRSTCTL_BREAKGLASS_DEPLOYMENT_ID` | unset | Required with an offline kit. The kit must name this exact deployment. A kit that names an installation ID (`trstctl license install-id`) is also refused on any other installation. |
| `TRSTCTL_BREAKGLASS_SIGNER_HANDLE` | unset | Existing purpose-constrained, dual-control signer handle whose public key must match the configured CA and public-key file. |
| `TRSTCTL_BREAKGLASS_OPERATORS` | unset | Comma-separated authenticated operator subjects allowed to count toward quorum. |
| `TRSTCTL_BREAKGLASS_THRESHOLD` | `0` | Required m-of-n threshold; online mode requires at least `2` and no more than the number of distinct configured operators. |

Example break-glass reconciliation config:

```yaml
breakglass:
  enabled: true
  ca_cert_file: /etc/trstctl/breakglass-ca.pem
  public_key_file: /etc/trstctl/breakglass-public-key.pem
  offline_kit_file: /etc/trstctl/offline-kit.json
  offline_kit_sha256: <sha256-printed-by-offline-init>
  tenant_id: 10000000-0000-4000-8000-000000000001
  deployment_id: my-control-plane
```

Online lifecycle adds the custody and roster fields:

```yaml
breakglass:
  enabled: true
  online_enabled: true
  ca_cert_file: /etc/trstctl/breakglass-ca.pem
  public_key_file: /etc/trstctl/breakglass-public-key.pem
  tenant_id: 10000000-0000-4000-8000-000000000001
  signer_handle: recovery-breakglass-ca
  operators: [recovery-operator-a, recovery-operator-b, recovery-operator-c]
  threshold: 2
```

To create that handle without a test-only or library-only path, leave
`online_enabled=false`, use `trstctl-cli ca ceremonies start` plus distinct
`ca ceremonies approve` calls, and finish with `ca authorities create-root`. Save
the returned `certificate_pem` and `signer_handle`; derive the public-key file from
the certificate (`openssl x509 -pubkey -noout`), set the online fields above, and
restart. Startup proves the certificate, derived public key, and persisted signer
handle all name the same key before it exposes any online break-glass route.

## Secrets (credentials at rest)

Upstream CA and connector credentials — API keys, passwords, client secrets — are
stored **encrypted at rest** using envelope encryption (R3.1): a fresh random
data-encryption key (DEK) encrypts each credential with AES-256-GCM, and the
**key-encryption key (KEK)** wraps the DEK. Only ciphertext is ever persisted; the
plaintext never appears in the database, in config dumps, or in logs. The
cryptography lives behind the platform's single crypto boundary.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_SECRETS_KEK_FILE` | `data/secrets/kek.bin` | Path to the 256-bit KEK that wraps every stored credential. It is **created `0600` on first boot** if absent, and is the root of trust for credentials at rest until a rotation moves the deployment KEK to a key under an operator wrapper (see [Rotating the deployment KEK](#rotating-the-deployment-kek)). |
| `TRSTCTL_SECRETS_KEK_OPERATOR_TENANT_ID` | unset | The one tenant whose `keys:write` principals may rotate the deployment KEK. A rotation re-wraps every tenant's data, so no tenant holds that authority by default; unset, the status stays readable and a rotation is refused (`403`). |
| `TRSTCTL_SECRETS_TENANT_KEY_DOMAIN_TENANTS` | unset | Comma-separated tenant IDs (or `*`) whose `keys:write` principals may migrate or rotate their own tenant key domain. Those operations make every other tenant wait, so in a deployment with more than one tenant only these tenants and the KEK operator tenant may run them. |
| `TRSTCTL_SECRETS_TENANT_KEY_DOMAIN_MIN_ROTATION_INTERVAL` | `1h` | Shortest time between two completed migrate or rotate operations of one tenant's key domain (`0s` to `720h`). |
| `TRSTCTL_SECRETS_DELETED_RETENTION` | `720h` | How long a deleted application secret is kept, sealed with its version history, so it can be restored (`secrets.deleted_retention`, `0s` to `8760h`). `0s` keeps none: a deletion removes the value and its history at once. |
| `TRSTCTL_SECRETS_ROTATION_SCHEDULER_ENABLED` | `true` | Whether the leader runs due secret rotation schedules by itself (`secrets.rotation_scheduler_enabled`). Set it to `false` only if you call `POST /api/v1/secrets/rotation-schedules/run-due` from your own scheduler. |
| `TRSTCTL_SECRETS_ROTATION_SCHEDULER_INTERVAL` | `1m` | How often the leader looks for due rotation schedules (`secrets.rotation_scheduler_interval`, `10s` to `24h`). A schedule that missed several runs while the control plane was down runs once, then waits for its next regular time. Ignored when the scheduler is off. |
| `TRSTCTL_SECRETS_KEK_ROTATION_SETTLE` | `2m` | How long a deployment KEK rotation waits after recording its next generation before it re-wraps anything, so requests and deliveries that sealed under the previous generation finish first (`0s` to `24h`). |
| `TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_ID` | unset | Stable non-secret ID for one operator-provisioned local tenant-domain wrapper. Both this variable and the file variable below are required together. The database stores this ID, never the path or wrapper key. |
| `TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_FILE` | unset | Existing local wrapper-key file for the ID above. trstctl does **not** create it or fall back to the deployment KEK when it is missing/wrong. Configure multiple wrappers with `secrets.tenant_seal_local_wrappers` in JSON/YAML. | Wrappers are a deployment-wide list: any tenant holding `keys:write` can place its domain under any configured wrapper ID, so do not treat a wrapper as reserved for one customer.
| `TRSTCTL_TENANT_SEAL_KMS_WRAPPER_ID` | unset | Stable non-secret ID of one `kms` wrapper the signer keeps under a cloud KMS key (see [Tenant domain keys under a cloud KMS key](#tenant-domain-keys-under-a-cloud-kms-key)). The signer's tenant KEK file maps the same ID to its KMS key. Configure several with `secrets.tenant_seal_kms_wrappers`. An ID names a `pkcs11` wrapper or a `kms` wrapper, never both. |
| `TRSTCTL_TENANT_SEAL_PKCS11_WRAPPER_ID` | unset | Stable non-secret ID of one `pkcs11` wrapper the signer holds under an HSM key (see [Tenant domain keys under an HSM](#tenant-domain-keys-under-an-hsm)). The signer's tenant KEK file maps the same ID to its HSM key. Configure several with `secrets.tenant_seal_pkcs11_wrappers`. |
| `TRSTCTL_IDEMPOTENCY_RESULT_FLEET_READY` | `false` | Operator assertion that **every** process writing this PostgreSQL database understands `sealed-row-v1` and durable indeterminate claims. After the legacy drain, startup installs a sealed-only PostgreSQL default/constraint. Never enable it while an older writer is running; the ratchet is deliberately incompatible and is not inferred from one node seeing zero rows. |
| `TRSTCTL_SECRET_ROTATION_HISTORY_FLEET_READY` | `false` | Operator assertion that every older process able to read, export, or write schema-v1 `secret.rotation_schedule.ran` events is stopped. When retained unsafe error details exist, startup stays unready until this is true; it then performs the signed, deterministic live-generation sanitation and installs the v1 write floor. This is a one-way fleet compatibility decision, not a per-pod readiness guess. |
| `TRSTCTL_SECRETS_ENABLE_API` | `false` | Enables the served `/api/v1/secrets/*` surface, including store, dynamic leases, sharing, CSR-first PKI secret signing, deprecated auditable PKI keypair generation, machine login, sync, and Gitleaks scans. It also enables the Vault/OpenBao-compatible common aliases under `/v1/auth/token/lookup-self`, `/v1/secret/data/*`, `/v1/pki/sign/*`, and `/v1/pki/issue/*`. |
| `TRSTCTL_SECRETS_AUTH_SECRET_FILE` | unset | Optional HMAC key file for the builtin machine-login token verifier. An existing file must hold at least 32 bytes (for example `head -c 32 /dev/urandom > file`); a shorter key is refused at startup. Setting it also requires the tenant pin and explicit scopes below. The login method otherwise fails closed while other secrets routes continue to work. |
| `TRSTCTL_SECRETS_AUTH_TOKEN_TENANT_ID` | unset | Exact tenant UUID allowed to use the builtin HMAC token authority. One deployment-wide verifier is never implicitly trusted across tenants. Required with `TRSTCTL_SECRETS_AUTH_SECRET_FILE`. |
| `TRSTCTL_SECRETS_AUTH_TOKEN_SCOPES` | unset | Comma-separated least-privilege API permissions returned by the builtin token exchange, for example `secrets:read`. Required and non-empty with `TRSTCTL_SECRETS_AUTH_SECRET_FILE`; there is no implicit wildcard or inert empty grant. |
| `TRSTCTL_SECRETS_GITLEAKS_BIN` | unset | Absolute path to the pinned Gitleaks `v8.27.2` binary used by `POST /api/v1/secrets/scans`, outside every scan root. An absolute `TRSTCTL_GITLEAKS_BIN` is also accepted. Run `tools/gitleaks/install.sh` during image build or host provisioning to install the supported checksum-verified release tarball. `tools/gitleaks/install.sh` is in the source repository and is not in the release archive: with the archive, download the Gitleaks `v8.27.2` release for your platform from the Gitleaks project, check it against the checksum the project publishes, and point this setting at the file. Served scans do not search the working directory or `PATH`; a missing binary makes requests fail closed with `503`. |
| `TRSTCTL_SECRETS_SCAN_ROOTS` | unset | Comma-separated paths to existing operator-mounted parent directories, also available as `secrets.scan_roots`. Put each tenant's repositories, exports, and custom rules under a child named by that tenant's UUID, for example `<root>/<tenant-id>/`. Served local paths, including repository `checkout_path` and third-party artifacts, are confined to that child; a missing child or empty list disables them for that tenant. The server rejects a filesystem root or any directory containing its process temporary directory. Worker-owned clones use their individual checkout directory. |
| `TRSTCTL_SECRETS_REPOSITORY_CLONE_PRIVATE_CIDRS` | unset | Comma-separated operator ceiling for private HTTPS Git clones, also available as `secrets.repository_clone_private_cidrs`. Empty means public HTTPS only. A normalized webhook must separately request exact CIDRs within this ceiling and its caller needs `egress:private`. Signed native hooks name their own exact `clone_private_egress_cidrs`. Link-local metadata addresses stay blocked. |
| `TRSTCTL_SECRETS_DRIFT_ROOTS` | unset | Comma-separated operator-mounted parent directories for tenant-declared served `drift` sources, also available as `secrets.drift_roots`. Put each tenant's watched files and relocation scope beneath `<root>/<tenant-id>/` using its UUID. Empty roots or a missing tenant child refuse local drift sources. This grant is separate from `secrets.scan_roots`; never mount PIN, bind-password, device, or kernel trees beneath a drift root. Watched files must be regular and at most 1 MiB; each source accepts at most 128 distinct watched paths and 16 scope directories. |

Every default-binary idempotency result is outer-sealed through the same
tenant-aware crypto resolver before PostgreSQL retains it. A legacy tenant uses
the deployment KEK explicitly. An opted-in tenant names exactly one separately
provisioned wrapper and never trial-decrypts or falls back to the deployment KEK.
The local wrapper file is opened only inside a tenant-scoped shared database
fence; its domain key lives in locked memory for that callback and is then wiped.
Before the HTTP mutation surface becomes ready, startup drains historical
`raw-v0` and `sealed-dynamic-lease-v1` cache rows in key-ordered, RLS-scoped
batches into the authenticated `sealed-row-v1` envelope. Each replacement is a
compare-and-swap over tenant, key, binding, codec, and prior bytes. A crash
therefore resumes safely, while a changed row or unavailable tenant wrapper
fails readiness without logging or embedding the result bytes in the error.
The runtime reader rejects both legacy codecs after this drain. When the
fleet-ready assertion is set, startup also locks the table, proves every
completed row is a CSL sealed container, changes the database default, and
validates a permanent sealed-only constraint before readiness. This is a
one-way compatibility decision: drain or stop all old writers first.

Schema-v1 scheduled-rotation terminal events from older releases could retain an
arbitrary provider error string. A current binary scans the complete retained
history before projection catch-up, audit search/retention, or backup export. If
unsafe bytes exist and the fleet assertion above is false, startup fails with one
fixed sanitation-required error. After the old fleet is stopped and the assertion
is true, startup switches to a signed replacement generation that changes only the
JSON `error` token to the status-specific closed vocabulary. Every other stored
envelope byte and sequence stays fixed; normal append/import then rejects v1
scheduler runs permanently. The operation does not and cannot rewrite backup,
export, or WORM/archive copies made before the switch.

```json
{
  "secrets": {
    "kek_file": "/run/secrets/deployment-kek",
    "tenant_seal_local_wrappers": [
      {"id": "operator-a", "file": "/run/custody/operator-a-wrapper"},
      {"id": "operator-b", "file": "/run/custody/operator-b-wrapper"}
    ]
  }
}
```

Wrapper files are operator authority, not ordinary application data. Provision
them separately with restrictive ownership/mode before configuring a tenant.
Missing, corrupt, or mismatched custody fails that tenant closed while other
tenants continue. This local mode makes no outbound call and works air-gapped.

### Tenant domain keys under an HSM

Tenant KEKs under an HSM or cloud KMS key are [Enterprise](editions.md#keys-in-an-hsm-a-cloud-kms-or-under-your-own-master-key);
after a license lapses existing ones keep working and no new one is made.

A tenant can instead keep its domain KEK under an HSM key the isolated signer
holds (`wrapper_kind: "pkcs11"`). The signer creates the tenant's domain KEK,
keeps it wrapped by an AES-256 key the operator provisions on the HSM and
reaches over PKCS#11, and wraps and unwraps the tenant's data keys itself. The
database stores only the wrapped KEK; the control plane never holds the KEK and
asks the signer for every data-key wrap and unwrap, and the HSM key never
leaves the HSM. This mode needs the cgo signer built by
`deploy/docker/Dockerfile.signer-hsm` and a license with the BYOK feature.

1. Provision a sensitive, non-extractable AES-256 key on the token, for
   example with OpenSC (`--login` prompts for the user PIN):

   ```bash
   pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --token-label trstctl-prod --login --keygen --key-type AES:32 --label trstctl-tenant-kek-a --sensitive
   ```

   The signer refuses a key that is extractable, not sensitive, not AES-256, or
   not allowed to both encrypt and decrypt.
2. Give the signer its tenant KEK file with `--tenant-kek-config` (a child
   signer receives `signer.tenant_kek_config`, or
   `TRSTCTL_SIGNER_TENANT_KEK_CONFIG`). The PIN is a file reference only:

   ```json
   {
     "pkcs11": {
       "module_path": "/usr/lib/softhsm/libsofthsm2.so",
       "token_label": "trstctl-prod",
       "user_pin_file": "/etc/trstctl/pkcs11-user-pin"
     },
     "wrappers": [
       {"id": "hsm-a", "key_label": "trstctl-tenant-kek-a"}
     ]
   }
   ```

   At startup the signer seals and opens a probe under every listed key and
   refuses to start if one fails, so a missing or mislabeled key is found before
   any tenant depends on it.
3. List the same wrapper IDs on the control plane:

   ```json
   {"secrets": {"tenant_seal_pkcs11_wrappers": [{"id": "hsm-a"}]}}
   ```

4. Migrate the tenant from the console's tenant custody panel, or with
   `trstctl-cli platform tenant-key-domain migrate -f migrate.json` where
   `migrate.json` is `{"wrapper_kind":"pkcs11","wrapper_id":"hsm-a"}`. Seal and
   unseal work as they do for a local wrapper.

A wrapper ID the control plane does not list, or one the signer does not hold,
is refused as not configured. If the signer loses the HSM key or the token, the
tenant fails closed as `wrapper_unavailable`; nothing falls back to the
deployment KEK. The status reports `remote_wrapper_state: "signer_hsm"` and
`local_wrapper_zero_egress: false` for such a tenant.

Limits: the data keys return to the control plane, which decrypts tenant data
with them; every tenant-crypto callback for such a tenant makes signer calls,
an HSM decrypt each; and the PKCS#11 binding hands the decrypted KEK back
through a C buffer it frees without zeroing (the signer is non-dumpable and
refuses ptrace). It is proven against SoftHSM; proof against a hardware HSM
needs hardware. What comes next: one non-extractable HSM key per tenant, so the
tenant's KEK is itself an HSM object and data-key wraps run inside the HSM.

### Tenant domain keys under a cloud KMS key

A cloud KMS key here wraps the signer's own wrapper key and nothing else. It does not wrap your
application secrets one by one, and it is not a cloud key that trstctl signs with. This needs an
Enterprise license (`byok`); a local key-encryption key file (`--kek`) works without one.

A tenant's domain key (and the deployment KEK, below) can instead be kept by the
isolated signer under a wrapper key that a cloud KMS key wraps (OD-10): AWS KMS,
Google Cloud KMS or Azure Key Vault, reached through the same KMS wrap adapter
(`trstctl-signer kms-wrap`) that seals the signer key store. The signer stores only the
wrapper key's KMS-wrapped form; the domain key never reaches the control plane.
It needs the BYOK license and no cgo build.

1. In the signer's tenant KEK file (`--tenant-kek-config`), name the adapter and
   each KMS wrapper. The adapter's own credentials and provider settings come
   from its configuration file (`TRSTCTL_KMS_WRAP_CONFIG`), as for the key store:

   ```json
   {
     "kms_wrap_command": "/usr/local/bin/trstctl-signer kms-wrap",
     "kms_wrappers": [
       {"id": "kms-a", "provider": "awskms",
        "key_ref": "arn:aws:kms:us-east-1:111122223333:key/0b1c...",
        "wrapped_key_file": "/var/lib/trstctl/tenant-kek/kms-a.wrapped"}
     ],
     "kms_cache_seconds": 0
   }
   ```

   On first start the signer creates the wrapper key, wraps it through the KMS
   and writes only the wrapped form to `wrapped_key_file` (mode `0600`); later
   starts read it. Mount the same file into every signer replica and back it up:
   without it, nothing the wrapper sealed opens. HSM `wrappers` and
   `kms_wrappers` can share one file. At startup the signer seals and opens a
   probe under every wrapper and refuses to start if one fails.
2. Decide the cache. With `kms_cache_seconds` unset or `0` (the default), the
   signer unwraps the wrapper key through the KMS for every use, one KMS call
   per tenant data-key wrap or unwrap, and keeps nothing. With a time limit (at
   most `86400`), the first use unwraps it and the signer keeps it in locked,
   non-dumpable memory until the limit passes, when it is wiped; the next use
   unwraps it again. Shutdown wipes it at once. While it is held, a disabled KMS
   key or a revoked grant does not stop the custody until the limit passes or
   the signer restarts, so choose the limit as the longest you accept that delay.
   `kms_timeout_seconds` (default `10`, at most `300`) bounds each adapter call.
3. List the same wrapper IDs on the control plane:

   ```json
   {"secrets": {"tenant_seal_kms_wrappers": [{"id": "kms-a"}]}}
   ```

4. Migrate the tenant from the console's tenant custody panel ("A key the signer
   keeps under a cloud KMS key"), or with
   `trstctl-cli platform tenant-key-domain migrate -f migrate.json` where
   `migrate.json` is `{"wrapper_kind":"kms","wrapper_id":"kms-a"}`.

As with an HSM wrapper, an ID the control plane does not list, or one the signer
does not hold, is refused as not configured; a KMS that does not unwrap (a
disabled key, a refused grant, an unreachable endpoint, an adapter failure)
fails the tenant closed as `wrapper_unavailable`, with no deployment-key
fallback. The status reports `remote_wrapper_state: "signer_kms"` and
`local_wrapper_zero_egress: false`.

Limits: as for an HSM wrapper, the data keys return to the control plane. With
the cache off, every tenant-crypto callback waits on a KMS round trip through
the adapter, bounded by its deadline. This custody path is proven with a
stand-in KMS behind the real adapter command interface; runs against live AWS,
Google Cloud and Azure keys are Track B proofs.

### Rotating a tenant domain key

A migrated tenant rotates its domain key from the console's tenant custody
panel, or with `trstctl-cli platform tenant-key-domain rotate` (no body keeps
the current wrapper; `-f rotate.json` with
`{"wrapper_kind":"pkcs11","wrapper_id":"hsm-b"}` moves the key onto another
configured wrapper, local, HSM or KMS). The rotation makes a new domain key, the next
generation, then re-wraps every data key the tenant holds in PostgreSQL and in
its event history from the old generation to the new one without decrypting a
payload, and promotes the new generation. While it runs, new data is sealed
under the new generation and both generations stay readable; a failure leaves
the tenant `rotating` with the error shown, and a retry resumes with the same
target wrapper. Keep both wrappers configured until the rotation completes. A
seal cannot start during a rotation.

A migration or rotation copies the shared event history under a lock every
tenant's commands also need, so other tenants wait while it runs. In a
deployment with more than one tenant, a tenant may therefore migrate or rotate
only when the operator names it in `secrets.tenant_key_domain_tenants`
(`TRSTCTL_SECRETS_TENANT_KEY_DOMAIN_TENANTS`, tenant IDs or `*` for every
tenant) or it is the `secrets.kek_operator_tenant_id` tenant; any other tenant
gets `403`. A deployment with one tenant needs no setting. Completed rotations
of one tenant are also spaced by `secrets.tenant_key_domain_min_rotation_interval`
(default `1h`): an earlier request gets `429` with the time the next one is
allowed, and a rotation that was interrupted can always be resumed.

A rotation re-wraps data keys; it does not re-encrypt payloads. Backups,
archives, and exports taken before the rotation still open with the previous
generation through its wrapper, and that generation's wrapped key stays in the
tenant's event history. To retire a generation everywhere, rotate onto another
wrapper and then retire the old wrapper's key or file.

### Limiting a wrapper to named tenants

Every wrapper in `secrets.tenant_seal_local_wrappers`,
`secrets.tenant_seal_pkcs11_wrappers` and `secrets.tenant_seal_kms_wrappers` is open
to every tenant by default: any tenant with `keys:write` can place its key domain
under any configured wrapper. To keep a wrapper for particular customers, give it
`allowed_tenants`, a list of tenant UUIDs:

```json
{"id": "customer-b", "file": "/run/custody/customer-b-wrapper",
 "allowed_tenants": ["22222222-2222-4222-8222-222222222222"]}
```

A migrate or rotate by any other tenant that names the wrapper is refused with the
same answer an unknown wrapper ID gets. The control plane enforces the list; the
signer's own wrapper file is not tenant-aware.

### Rotating the deployment KEK

The deployment KEK (`secrets.kek_file`) protects every stored credential of a
tenant that has not moved to its own key domain, and the deployment's sealed
files. A rotation moves it to a new generation: a key created under an operator
wrapper: a local wrapper file (`secrets.tenant_seal_local_wrappers`), an HSM
key the isolated signer holds (`secrets.tenant_seal_pkcs11_wrappers`, set up as
in [Tenant domain keys under an HSM](#tenant-domain-keys-under-an-hsm)), or a
wrapper key the signer keeps under a cloud KMS key
(`secrets.tenant_seal_kms_wrappers`, set up as in
[Tenant domain keys under a cloud KMS key](#tenant-domain-keys-under-a-cloud-kms-key),
with its optional cache time limit). Only the wrapped key is stored; for an HSM
or KMS wrapper the signer wraps and unwraps every data key, so stored
credentials decrypt only through the signer and that key.

1. Name the operator tenant: `secrets.kek_operator_tenant_id`
   (`TRSTCTL_SECRETS_KEK_OPERATOR_TENANT_ID`). Only its `keys:write` principals
   may rotate.
2. Configure the target wrapper on the control plane (and, for `pkcs11` or
   `kms`, in the signer's tenant KEK file).
3. Rotate from the console's deployment key panel (Admin, System), or with
   `trstctl-cli platform deployment-kek rotate -f rotate.json` where
   `rotate.json` is `{"wrapper_kind":"pkcs11","wrapper_id":"hsm-a"}`. The request
   returns `202` once the next generation is recorded.

From that moment every new data key is wrapped under the next generation. After
`secrets.kek_rotation_settle` (default two minutes), the elected leader re-wraps
every stored data key in bounded steps: each tenant's stored ciphertext, the
event history of every tenant that has not completed its own key-domain
migration, and the deployment's sealed files (the SAML encryption identity, the
SCEP/CMP RA identity, a transit keyring checkpoint, and the agent reachability
verdict key). Payloads are never decrypted. A verify pass then reads every
stored data key back and must find none under the previous generation before
the next generation is promoted and the previous one retired; the key file then
opens none of them. Requests are served throughout, and a new leader resumes a
rotation from its recorded step. `GET /api/v1/platform/deployment-kek`
(`trstctl-cli platform deployment-kek status`) reports the step, progress, and
the counts re-wrapped and read back.

A rotation that stops (for example on a history record that needs an explicit
migration) keeps writing new data under the next generation, so it resumes only
with the same wrapper. A later rotation moves the deployment KEK onto another
wrapper the same way.

The key file stays in use after a rotation: it is the key for request evidence
MACs and the backup HMAC, and it seals the signer's key store unless Helm
`externalKMS` is set. Backups, archives, and exports taken before a rotation still
open with the previous generation (the key file for the first rotation), so keep
it, and any retired wrapper, as long as such backups. The deployment's sealed
files must be on storage every replica shares; a replica's private copy left
under a retired generation fails to open.

Dynamic-secret providers and outbound sync targets use structured JSON/YAML because
each entry is bound to exactly one tenant. Authority-bearing values are references,
not inline strings: `file:/absolute/path` loads an operator-owned `0600` file, while
`secret://path` opens that tenant's encrypted secret-store row for one outbox attempt.
Both are copied into locked, non-dumpable memory and destroyed after the provider call.
PostgreSQL, MySQL, and MongoDB admin connection files may end in shell-added
CR/LF line endings; the provider strips only those terminal bytes before parsing
the connection value and creating a workload credential.
A `file:` reference to a single-line value (a token, a password) loses one
trailing line break, so a file written with `echo` or an editor works as it is. A
file with more than one line, such as a PEM block, is read unchanged.

### Database connection authority

PostgreSQL, MySQL, MongoDB, Oracle, SQL Server, Azure SQL and SAP HANA
providers accept a bounded TCP administrator connection profile. The control
plane reads and validates the current `admin_dsn_ref` before each use. A tenant
can update the bytes behind a `secret://` reference. The provider's operator
configuration continues to determine which files, trust roots and network
destinations the connection may use.

- Prefer `tls_ca_ref: file:/absolute/path/to/ca.pem` for a private database CA.
  The file must pass the operator credential file's ownership and mode checks.
  Use `tls_server_name` when the certificate names a different DNS name than
  the configured listener. Oracle uses the listener's name directly. The
  bundle must contain public `CERTIFICATE` PEM blocks and fit within 256 KiB.
- To keep a legacy CA option in an operator `file:` DSN, set
  `database_ca_file_root` to an absolute directory owned by the deployment.
  Keep the CA within that directory. This applies to PostgreSQL `sslrootcert`,
  MongoDB `tlsCAFile`, SQL Server `certificate` and HANA `TLSRootCAFile`.
  Choose either the legacy CA option or `tls_ca_ref`. PostgreSQL still accepts
  `sslrootcert=system` to select system roots. A `secret://` DSN uses the
  separate operator CA configuration. Issued credentials omit host CA paths.
  Direct database clients configure their own trusted CA bundle.
- When a PostgreSQL provider's native administrator connection negotiates TLS, trstctl verifies the
  certificate chain and server name. Provide the CA or a matching certificate
  name for installations that previously used encryption-only `require` or
  chain-only `verify-ca`. With `sslmode=prefer`, plaintext startup requires
  an explicit TLS refusal from the same network endpoint. A failed certificate
  check ends the TLS attempt without permitting plaintext there. Gateway
  sign-ins have a stricter rule below.
- For a tenant-held DSN that needs a private network, set
  `allow_private_endpoint: true` and list the specific `private_egress_cidrs`.
  The socket checks the actual IP chosen by DNS on every attempt. The air-gap
  allowlist also checks the destination name before resolution. Operator
  file DSNs can name a local TCP listener. Discovered private MongoDB members
  require the explicit CIDR grant. Link-local and metadata destinations stay
  blocked.
- Use explicit TCP listeners and password-authenticated logins. Local sockets,
  file-backed authentication, host tracing, and MySQL's unrestricted local-file
  transfer are rejected. Unknown and repeated effective DSN options fail
  validation. The DSN limit is 64 KiB, with up to 64 settings and 16 candidate
  endpoints. MongoDB's `directConnection=true` uses only its configured host.
- For Oracle, configure a directly reachable TCP listener and service. For
  HANA, use the tenant database's SQL port and configure a default schema as
  needed. For SQL Server use a TCP port. Installations that use a TDS routing
  hop list the permitted `host:port` values in `database_routing_endpoints`.

PostgreSQL, MongoDB and MySQL access gateways use a reviewed workload route
from the provider. MySQL's `addr` and `database` select this route separately
from its administrator DSN. MySQL gateway sessions always require verified TLS;
the server must offer TLS with a certificate valid for `addr`'s host or the
configured `tls_server_name`. Set `tls_ca_ref` for a private MySQL CA. A server
without TLS, a bad certificate, or a credential DSN with `tls=false` is refused
before any password proof is sent; a peer-supplied RSA key is never trusted.
Previously issued plaintext MySQL gateway routes fail closed and need a fresh
session. PostgreSQL gateway sign-ins also always require verified TLS. They
refuse `sslmode=disable` and `allow`, and enforce full chain and name checks
even when a credential says `prefer`, `require`, or `verify-ca`. PostgreSQL
servers that refuse TLS receive no startup or password traffic; previously
issued plaintext or downgrade-capable routes require a fresh session. MongoDB
gateway sign-ins also require verified TLS with the provider's CA or system
roots; `tls=false` is refused, and an omitted `tls` option no longer means
plaintext. Existing plaintext MongoDB routes require a fresh session. At
redemption, the control plane checks the current credential against the
recorded route. A change of route or trust
requires a fresh session.
Redis gateway sessions also require verified TLS. A provider with
`allow_plaintext_redis: true` cannot open a gateway session, and an older
`redis://` gateway job is refused before dialing or sending AUTH. Configure
the Redis server's TLS listener, `redis_tls_server_name`, and a private
`redis_tls_ca_ref` when needed, then open a fresh session.
Gateway agents can further limit database sockets with `--relay-egress-allow`.
PostgreSQL gateway targets use the standard TLS request. Native-only negotiation
and startup settings such as `sslnegotiation=direct` and `target_session_attrs`
are refused before a gateway lease is issued.

If a database gateway open is interrupted, retry the same approved request with
its original idempotency key. An active activation returns the original ticket
and gateway. Recall, expiry or a finished gateway job ends ticket recovery.

To upgrade an existing database gateway deployment, drain its PostgreSQL,
MongoDB and MySQL sessions and stop the old gateway processes. Upgrade all
control-plane writers, redemption servers and event projectors before allowing
them to write new database gateway starts. Upgrade the affected gateway agents
and reopen sessions. A legacy database gateway job lacks the required route
revision. The current agent and control plane refuse its redemption.

```json
{
  "secrets": {"enable_api": true},
  "secret_integrations": {
    "dynamic_providers": [{
      "tenant_id": "11111111-1111-4111-8111-111111111111",
      "id": "orders-postgres",
      "type": "postgresql",
      "admin_dsn_ref": "file:/run/secrets/orders-postgres-admin-dsn",
      "database": "orders",
      "schema": "public",
      "allowed_roles": ["reader"],
      "max_ttl": "1h",
      "username_prefix": "trstctl_orders",
      "allow_static_rotation": false
    }],
    "sync_targets": [{
      "tenant_id": "11111111-1111-4111-8111-111111111111",
      "id": "orders-github",
      "type": "github-actions",
      "endpoint": "https://api.github.com",
      "owner": "example",
      "repo": "orders",
      "token_ref": "secret://integrations/github-actions-token"
    }]
  }
}
```

A PostgreSQL, MySQL or MongoDB lease is granted its role's access class: `read` (SELECT;
MongoDB's `read`) or `readwrite` (SELECT, INSERT, UPDATE and DELETE; MongoDB's `readWrite`).
A role named as its class — `readonly`, `reader` or `read`; `writer` or `readwrite` — needs
nothing more. Any other role takes its class from `role_access`, for example
`{"analytics": "read", "etl": "readwrite"}`, and startup refuses a role with neither: a class
is never read from part of a name, so `reporting`, `viewer` or `support-read` must say which
they are. PostgreSQL's `decoy` role and a role with `rotation_accounts` carry their own grants.
A privileged access target of type `postgres` takes the same rule: its `allowed_roles` are roles
its provider enables and classifies, by the name (`readwrite` and `read` as well as `readonly`,
`reader` and `writer`) or by `role_access`. Registering one with any other role is refused with
`has no access class` and the fix.

MySQL lease revocation drops the generated user, enumerates its existing
connections, ends each one, and rereads the process list before reporting
completion. The provider administrator needs a direct global `PROCESS` grant
so that the process list includes other users' sessions, plus authority to
`KILL CONNECTION` for the lease accounts. If either read or kill fails, the
lease's revocation remains failed and can be retried; a dropped user alone is
not completion because its old sessions can keep working.
New MySQL lease references retain the issuing `username_prefix`, the validated
administrator DSN hosts, workload address, database and account host. A prefix
edit keeps revocation possible; a changed target fails closed before SQL. Leases
issued before this binding have only a bare username. Match them to the original
administrator target using owned history, remove each user and live session
there, and verify that it can no longer log in before reconciling the lease.

`secret_environment` places the provider in a secrets project environment,
`"<project>/<environment>"`, for example `"payments/prod"` (A235-L2). When that environment is
restricted, only the members granted it can see the provider. That covers the catalog and the
Vault-compatible role and connection listings. Only its developers and admins issue, renew and
revoke its leases; viewers can read them. The rule holds on the native lease routes, the
Vault-compatible creds, sts and lease paths and the dynamic-lease rotations, for a person, a
machine session or the agent alike. A static rotation's preview, execution, and schedule
changes also require write access to its provider's environment. To anyone else the provider
answers as one not configured.
A placement naming an environment the tenant does not have closes the provider until that
environment exists. A provider with no placement, or placed in an unrestricted environment,
belongs to the tenant and follows the routes' own permissions.

`rotation_accounts` (PostgreSQL, MongoDB, Oracle, SQL Server, Azure SQL, LDAP or unix, with
`allow_static_rotation: true`) maps an allowed role to the two existing accounts its static
rotation alternates between, for example `{"reader": ["orders_app_a", "orders_app_b"]}` (for
MongoDB, two users of `database`; for Oracle, two users as Oracle stores their names, such
as `ORDERS_APP_A`; for SQL Server, two logins with users in `database`, and for Azure SQL two
contained users there; a role with `rotation_accounts` needs no `role_bindings`), or for LDAP
two entry DNs under `users_dn`; the owner provisions both
with the role's grants (for MongoDB, its roles; for LDAP, as members of the role's group),
and rotation never creates or drops the pair. PostgreSQL retirement changes the old
password, terminates every old session and checks that none remains; the administrator
therefore needs authority to terminate those sessions (for example `pg_signal_backend`).
MongoDB retirement changes the old password and clears its roles so an already-open
connection loses access. Staging restores the inactive user's roles from the active
member of the pair, so provision both with the same roles and grant the administrator
`revokeRole`/`grantRole` plus `usersInfo` authority. MongoDB two-user rotation refuses a
sharded `mongos` topology before staging: MongoDB documents that other routers can keep
stale role caches for minutes, so a readback from one router cannot prove immediate
retirement across the cluster. See [MongoDB's role change behavior](https://www.mongodb.com/docs/manual/tutorial/manage-users-and-roles/).

An `auth0` provider (A240) only rotates: set `endpoint` to the tenant domain,
`client_id` and `client_secret_ref` to a machine-to-machine application granted the
Management API's `update:client_keys`, `allow_static_rotation: true`, and bind each
allowed role (the secret's name) to the client ID of the application whose secret it
rotates. Its rotations are single-phase and need `acknowledge_single_phase: true`.

A `datadog` provider (A240) sets `endpoint` to the site's API (for example
`https://api.datadoghq.com`), `api_key_ref` and `application_key_ref` to the
administrator's keys (the application key needs `api_keys_write` and management of the
bound service accounts' application keys), and binds each allowed role to `api_key` or
to `application_key <service-account-id> <scope>,<scope>`. It issues leases, and with
`allow_static_rotation: true` also rotates in two phases.

An `openai` provider (A240) sets `endpoint` to the API (`https://api.openai.com`),
`api_key_ref` to an organization admin key, and binds each allowed role to the project
ID (`proj_...`) its service accounts are created in. It issues leases, and with
`allow_static_rotation: true` also rotates in two phases.

A `snowflake` provider's role may be bound to `user <NAME>` instead of roles: with
`allow_static_rotation: true` it rotates that existing user's key pair through the user's
two key slots and issues no leases (A240). The `old_ref` for that role names its own
user, slot, and live public key fingerprint.

A `gcp-iam` provider with `allow_static_rotation: true` also rotates a stored
service-account key in two phases (A240): a new key beside the predecessor, which
retirement deletes; verification reports `not_available`, so give a rotation its
`consumers` or an approved `retire_after_seconds`.

An `azure-entra` provider sets `endpoint` to Microsoft Graph, `application_object_id`,
`application_client_id` and `azure_tenant_id` to the application whose client secrets it
adds, and `bearer_token_ref` to a Graph token allowed to add and remove that
application's passwords (Application.ReadWrite.OwnedBy). With `allow_static_rotation:
true` it also rotates a stored client secret in two phases (A240): the successor is a
second secret beside the predecessor, verified with a client-credentials token request at
`authority_host` (optional; `https://login.microsoftonline.com` by default), and
retirement removes only a secret this provider added (its display name starts
`trstctl-`).

The hosted API key providers (A240) each set `endpoint` to the vendor's API,
`api_key_ref` to the credential that creates, lists and deletes keys, and bind each
allowed role to what its keys are created under. All issue leases, and with
`allow_static_rotation: true` also rotate in two phases:

| `type` | `endpoint` | `api_key_ref` | Role binding |
|---|---|---|---|
| `openrouter` | `https://openrouter.ai/api/v1` | a management key | `unlimited` or `limit <USD>` (each key's credit limit) |
| `fireworks` | `https://api.fireworks.ai` | an account administrator's API key | `<account-id>/<user-id>` (the user its keys are created for) |
| `litellm` | the LiteLLM proxy's URL | the proxy's master key | `all-models` or `models <name>,<name>` |
| `supabase` | `https://api.supabase.com` | an access token for the projects' API keys | a project reference (twenty lower-case letters) |
| `convex` | `https://api.convex.dev/v1` | a team or personal access token | `<deployment>` or `<deployment> <action>,<action>` (`deployment:deploy`, say) |
| `dbt` | the account's access URL (`https://cloud.getdbt.com`, or a regional or cell host) | an administrator's service token | `<account-id> <permission-set>` or `<account-id> <permission-set> project <project-id>` |
| `cloudflare` | `https://api.cloudflare.com/client/v4` | a token with API Tokens Write (Account API Tokens Write for account tokens) | `template <token-id>` or `account <account-id> template <token-id>` (keys copy the template token's policies and condition) |
| `cloudflare-r2` | `https://api.cloudflare.com/client/v4` | a token with Account API Tokens Write | `account <account-id> template <token-id>` (the template's R2 policies) |

Supabase key names must start with a letter, so a `supabase` provider's
`username_prefix` must too.

New hosted-key references retain the issuing management target, role binding,
prefix and exact vendor key ID. Changing `role_bindings` or `username_prefix`
therefore does not redirect or strand revocation of a newly issued key. A
different management endpoint or administrator identity still refuses the
reference. OpenRouter, Fireworks and Cloudflare/R2 lease creation requests a
vendor expiry at the lease TTL; Cloudflare also keeps an earlier expiry on its
template token. Datadog API and application keys have no native expiry, so
their provider deletion must complete. Other vendors' native expiry is not
assumed from the trstctl lease deadline. Check `revocation_status` and the
vendor key after a revoke; `state: revoked` alone means the request was queued.

Two client secret rotators (A240) rotate an existing client's secret and issue no
leases, so both require `allow_static_rotation: true`. An `okta` provider sets
`endpoint` to the Okta org, `api_key_ref` to an API token (SSWS) allowed to manage the
bound apps' client secrets, and binds each role to an app ID (`0oa...`); Okta allows two
secrets per app, so the app must hold only the one consumers use when a rotation starts,
and the first rotation names that secret in `old_ref` (`<app-id>/<secret-id>`) to retire
it. A `databricks` provider sets `endpoint` to the account console
(`https://accounts.cloud.databricks.com`), `client_id` and `client_secret_ref` to an
account admin service principal's application ID and OAuth secret, and binds each role to
`<account-id> <service-principal-id>`.
New Okta and Databricks rotation references also retain the original client,
administrator identity and secret ID. Retirement follows that issued client
after a role rebind. Historical bare or target-only references still need the
original binding for automatic retirement; see the hosted-reference upgrade
runbook before changing a live provider configuration.

A `windows` provider (A240) takes the same fields for a Windows host serving OpenSSH:
`admin_user` is a local account in Administrators whose public key is in
`C:\ProgramData\ssh\administrators_authorized_keys`, account names have at most 20
characters, and `sudo` does not apply.

A `unix` provider (A240) sets `addr` to the host's SSH `host:port`, `admin_user` and
`private_key_ref` (PKCS#8 PEM) to an administrator that may run `/usr/sbin/chpasswd`
(through `sudo -n` when `sudo: true`), `host_key_fingerprint` to one of the host's key
fingerprints (`SHA256:...`, as `ssh-keygen -lf` prints it), and `allow_static_rotation:
true`; each allowed role names its account in `role_bindings` (rotated in place,
single-phase) or two in `rotation_accounts` (two-user).

An `iosxe` or `junos` provider (A270) changes local account passwords on a Cisco IOS-XE
or Juniper Junos device through the device's own command line. It sets `addr` to the
device's SSH `host:port`, `host_key_fingerprint` to its host key (`SHA256:...`),
`admin_user` and `password_ref` to an administrator that signs in with a password and
may configure accounts (privilege 15 on IOS-XE, a class allowed to configure system
login on Junos), and `allow_static_rotation: true`. Each allowed role names one account
in `role_bindings`, rotated in place (single-phase); on IOS-XE the account `enable`
rotates the privileged-mode secret. The administrator is never a bound account, and
`rotation_accounts` is not used.

An `eos`, `fortigate` or `bigip` provider (A270) changes local account passwords on an
Arista EOS switch, a FortiGate or an F5 BIG-IP through the device's HTTPS management API.
It sets `endpoint` to the device's `https://host[:port]`, `tls_ca_ref` to the device's
certificate or the CA that issued it (PEM; `tls_server_name` when the certificate names
another host), `allow_private_endpoint: true` with `private_egress_cidrs` covering the
device's management address, `admin_user` to the account that makes the change, and
`allow_static_rotation: true`. EOS and BIG-IP sign in with `password_ref` (EOS: an
account at privilege 15 with exec authorization, so its eAPI sessions start privileged;
BIG-IP: the Administrator or User Manager role on all partitions); FortiGate uses a REST
API administrator's token in `api_key_ref`, with `admin_user` naming that administrator.
Each allowed role names one account in `role_bindings`, rotated in place
(single-phase); on EOS the account `enable` rotates the enable password, and BIG-IP's
`root` is refused (it is not an iControl REST user). For gateway sessions to the device
(a `netdevice` access target), also set `addr` to the device's SSH `host:port` and
`host_key_fingerprint` to its SSH host key; both or neither.

A `redfish` provider (A271) changes local account passwords on a server management
controller (HPE iLO first, then any controller conforming to Redfish) through its
AccountService. It sets `endpoint` to the controller's `https://host[:port]`,
`tls_ca_ref` to its certificate or CA (PEM; `tls_server_name` when needed),
`allow_private_endpoint: true` with `private_egress_cidrs` covering the controller,
`admin_user` and `password_ref` to an account whose role may configure users, and
`allow_static_rotation: true`; each allowed role names one account `UserName` in
`role_bindings`, rotated in place (single-phase), never the administrator. `addr` and
`host_key_fingerprint` are not used.

An `esxi` provider (A271) changes VMware ESXi local account passwords through the
vSphere Web Services API. It sets `endpoint` to the host's `https://host[:port]` (the
API is its `/sdk`), `tls_ca_ref` to its certificate or CA, `allow_private_endpoint` and
`private_egress_cidrs` for the host, `admin_user` and `password_ref` to a local account
with the Administrator role (root), and `allow_static_rotation: true`; each allowed role
names one local account, rotated in place, never the administrator, `vpxuser` (vCenter's
own account) or `dcui`.

A `vcenter-sso` provider (A271) resets vCenter Server's local single sign-on users'
passwords with `dir-cli` in the appliance's root shell. It sets `endpoint` to the
appliance's `https://host[:port]` with `tls_ca_ref` (the REST session that proves each
change), `addr` and `host_key_fingerprint` to the appliance's SSH, `admin_user` and
`private_key_ref` to the account whose bash shell runs `dir-cli` (root, its login shell
set to `/bin/bash`, a PKCS#8 key), `sso_admin` to the SSO administrator's `user@domain`
with `password_ref` its password, and `allow_static_rotation: true`; each allowed role
names one SSO user without its domain, never the administrator.

`okta-user`, `entra-user` and `google-workspace-user` providers (A272) set an identity
provider administrator's password (a break-glass super administrator). `okta-user` takes
`endpoint` (the org) and `api_key_ref` (an SSWS token of an administrator allowed to set
the account's password and clear its sessions and OAuth tokens). `entra-user` takes `endpoint` (Microsoft Graph),
`authority_host` (the identity platform), `azure_tenant_id`, `client_id` and
`client_secret_ref` (an application with User-PasswordProfile.ReadWrite.All and the
Privileged Authentication Administrator role, plus User.RevokeSessions.All for
`revokeSignInSessions`). `google-workspace-user` takes `endpoint`
(the Admin SDK), `authority_host` (the token endpoint), `service_account` and
`private_key_ref` (a service account with domain-wide delegation for
`admin.directory.user` and `admin.directory.user.security`) and `admin_user` (the super administrator it impersonates, never
a rotated account). Each needs `allow_static_rotation: true`; each allowed role names
one account as `user@domain`, rotated in place. For a break-glass account, `totp_providers`
maps its role to a `totp` provider in the same tenant that allows the same role (its
`seed_ref` holds the account's MFA seed; an emergency release carries the current code,
never the seed), and `hardware_key_holders` maps the role to who holds its hardware
security keys (one to ten one-line entries; the keys stay with them).
The rotation reaches `completed` only after the provider accepts session and token
retirement. A refusal leaves it `retire_pending`. Once the cause is fixed, try the
retirement again with `trstctl-cli secrets rotations retire <id>`; it must not
be treated as a safe end to an emergency release.

Dynamic `type` values are `postgresql`, `mysql`, `mongodb`, `aws-sts` (`aws-iam`),
`gcp-iam`, `azure-entra`, `kubernetes`, `redis`, `ldap`, `totp`,
`oauth-client-credentials`, `clickhouse`, `elasticsearch`, `rabbitmq`, `tailscale`,
`mongodb-atlas`, `kafka`, `couchbase`, `milvus`, `github-app`, `snowflake`,
`aws-elasticache`, `aws-memorydb`, `ibm-api-connect`, `mssql`, `azure-sql`, `auth0`,
`datadog`, `openai`, `unix`, `cassandra`, `oracle`, `hana`, `openrouter`, `fireworks`,
`litellm`, `supabase`, `convex`, `dbt`, `cloudflare`, `cloudflare-r2`, `okta`,
`databricks`, `windows`, `iosxe`, `junos`, `eos`, `fortigate`, `bigip`, `redfish`, `esxi`, `vcenter-sso`, `okta-user`,
`entra-user`, `google-workspace-user` and `ssh-certificate`. Sync `type` values are
`aws-secrets-manager`, `aws-parameter-store`, `gcp-secret-manager`,
`azure-key-vault`, `github-actions`, `gitlab-ci`, `vercel`, `netlify`,
`generic-ci-json`, `webhook`, `kubernetes-secrets`, `terraform-cloud-opentofu`,
`vault-kv-v2`, and the hosted targets below. Startup validates each provider's required native fields, role
bindings, endpoint scheme, private-egress CIDRs, and credential-reference form before
accepting traffic. An absent tenant target or provider fails its served mutation
closed; it never falls back to another tenant or to a test registry.

An `aws-sts` provider that works (the role named in `role_bindings` must trust the identity
whose key this is):

```json
{"secret_integrations": {"dynamic_providers": [{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "app-sts", "type": "aws-sts", "region": "us-east-1",
  "endpoint": "https://sts.us-east-1.amazonaws.com",
  "access_key_id": "AKIAEXAMPLE",
  "secret_access_key_ref": "file:/run/secrets/sts-signing-key",
  "allowed_roles": ["app"],
  "role_bindings": {"app": "arn:aws:iam::123456789012:role/app-lease"},
  "max_ttl": "1h"
}]}}
```

Ask for a lease with `trstctl-cli secrets leases issue`, or use `app-sts` and role `app` to replace
an old access key (`trstctl-cli discovery findings replace-cloud-key`).

The access graph (G2) reads what each lease reaches through the provider's own
credentials. A `postgresql` provider's admin login reads each lease role's grants
from the database catalogs. An `aws-iam` provider reads the policies of the roles its
`role_bindings` name from IAM at `iam_endpoint` (optional; default the region
partition's IAM, `https://iam.amazonaws.com`, signed for `us-east-1`), so its
credentials need `iam:ListAttachedRolePolicies` and `iam:ListRolePolicies` on those
roles; without them a lease's policies read `unknown`. To read each policy's statements
(G2-L1) they also need `iam:GetPolicy` and `iam:GetPolicyVersion` on the attached
managed policies and `iam:GetRolePolicy` on the roles; without them each policy says its
statements are unreadable. MySQL, MongoDB and Redis
providers read the lease user's grants, roles or ACL rules with their admin login
(`SHOW GRANTS`, `usersInfo`, `ACL GETUSER`). A `kubernetes` provider's token needs to
get service accounts and list RoleBindings, ClusterRoleBindings, Roles and
ClusterRoles. A `gcp-iam` provider reads its project's IAM policy from Resource Manager
at `iam_endpoint` (optional; default `https://cloudresourcemanager.googleapis.com`), so
its token needs `resourcemanager.projects.getIamPolicy`. An `azure-entra` provider's
token needs to read the application, service principals and their role assignments and
memberships in Microsoft Graph (for example `Application.Read.All` and
`Directory.Read.All`) (G2-L2).

An `aws-sts` (or `aws-iam`) provider with `revoke_with_deny_policy: true` ends a
revoked lease's session before its expiry (N3): it writes an inline policy on the
session's role, through the same `iam_endpoint`, that denies that one session
(`aws:userid`), reads it back, and deletes the role's denials of expired sessions. Its
credentials then also need `iam:PutRolePolicy`, `iam:GetRolePolicy`,
`iam:ListRolePolicies`, `iam:DeleteRolePolicy` and `iam:GetRole` on the bound roles,
and every bound role must be in the same AWS account as the identity that writes the
denials: the first revocation checks this with `sts:GetCallerIdentity`, and each
denial checks the role with `iam:GetRole` (N0034). The setting is refused on any other
provider type; without it a revoked session stays valid until it expires. A second
identity can write the denials instead (N3-L1): `deny_access_key_id` with
`deny_secret_access_key_ref` (and `deny_session_token_ref` when that identity uses
temporary credentials) sign every denial write, read back and pruning, so the identity
that calls `AssumeRole` needs no IAM write permission; the IAM permissions above then
belong to the denial identity. They are valid only with `revoke_with_deny_policy`, and
both the key ID and the secret reference are required.

A role's inline policies share IAM's 10,240-character quota, so a role revoked often
can run out of room for one more per-session denial. With
`deny_quota_fallback: token_issue_time` (N3-L2) a revocation that meets the quota
attaches a customer-managed policy under the path `/trstctl/` that denies every session
of the role issued before the revocation (`aws:TokenIssueTime`), reads it back, and
completes as `deny_policy`; **every other session of the role issued before then is
denied too**, so it is opt-in. Each cutoff is its own policy, so concurrent revocations
only widen the denial; once one is attached, earlier cutoffs of the role are detached
and deleted, and the role's per-session denials it must cover (sessions expiring
within fifteen minutes of the cutoff) are deleted, freeing the quota. The denying
identity then also needs `iam:CreatePolicy`, `iam:AttachRolePolicy`,
`iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`,
`iam:DetachRolePolicy` and `iam:DeletePolicy`. Without it the quota fails the
revocation, which is retried, and the session lapses at its expiry.

A lease's session can't assume other roles (N3-L3): every `AssumeRole` passes a
session policy that keeps what the role allows and denies `sts:AssumeRole`,
`sts:AssumeRo*` and `sts:Get*Token`, so no session chained into another role outlives the lease's revocation. Set
`allow_role_chaining: true` on an `aws-sts` (or `aws-iam`) provider whose workloads
must chain roles: its leases are issued without the session policy, read
`role_chaining: true`, and their revocation stays pending an hour past the
session's expiry, the longest AWS lets a chained session run. It is refused
together with `revoke_with_deny_policy`, whose denial on the lease's role does not
reach a session chained into another role, and on any other provider type.
It is also refused on a provider whose access-gateway binding has `service: sts`: the
gateway's STS session forwards only `GetCallerIdentity`, `GetAccessKeyInfo` and
`DecodeAuthorizationMessage`, and never `AssumeRole` or another credential-issuing action.

#### Signed webhook, Parameter Store and Netlify targets

A `webhook` target POSTs JSON to `endpoint` and signs every delivery with the HMAC
key `signing_key_ref` names (an optional `token_ref` adds a bearer token):

```text
X-Trstctl-Timestamp: <unix seconds>
X-Trstctl-Signature: sha256=<hex HMAC-SHA256(key, timestamp + "." + body)>
X-Trstctl-Delivery:  <delivery id, the same on every retry of one delivery>
```

A receiver recomputes the MAC over the timestamp header, a `.`, and the exact body
bytes it received, compares it in constant time, and refuses a timestamp more than a
few minutes from its clock (trstctl's own check, `secretsync.VerifyWebhookSignature`,
allows five), so a changed body fails and a captured delivery cannot be replayed later
to roll a secret back. `body_template` shapes the body: JSON with `${key}` (the remote
key), `${value}` (the secret, which must then be UTF-8), `${value_base64}`,
`${delivery_id}` and `${timestamp}` placeholders; string placeholders go inside
quotes, and startup refuses a template that does not render valid JSON or carries no
value. Without one the body is
`{"key":"…","value_base64":"…","delivery_id":"…","timestamp":…}`.

A `generic-ci-json` target that names a `signing_key_ref` signs its pushes the same
way (OD-12): its `{"provider":…,"key":…,"encoded_value":…}` envelope to
`<endpoint>/secrets` is unchanged, the bearer token from `token_ref` still rides
along, and the three headers above are added, so the receiver verifies it with the
same check. Without a signing key it stays the bearer-token-only push, and the target
catalog (`GET /api/v1/secrets/syncs/targets`) marks only a signed CI target
`signed-payload`.

An `aws-parameter-store` target writes each secret as a SecureString parameter at
`/<path_prefix>/<remote key>` with `PutParameter` (`Overwrite`, so every delivery is
the parameter's next version), SigV4-signed for `ssm` in `region` with
`access_key_id`, `secret_access_key_ref` and an optional `session_token_ref`;
`kms_key_id` picks the KMS key (empty is the account's key for SSM), and `endpoint` is
the regional SSM endpoint (`https://ssm.<region>.amazonaws.com`). Parameter values are
text, so a non-UTF-8 secret is refused.

A `netlify` target sets a secret environment variable through Netlify's API
(`endpoint` `https://api.netlify.com/api/v1`, `token_ref` a personal access token):
`account_id` is the team that owns the variables and the optional `site_id` scopes
them to one site. Each delivery reads the variable first, then sets its value for
`deploy_context` (`all` by default; also `dev`, `dev-server`, `branch-deploy`,
`deploy-preview`, `production`) or creates it as a secret variable with `scopes`
(`builds`, `functions`, `runtime` by default; also `post-processing`). Netlify applies
the value on the site's next deploy.

#### Hosted sync targets (A241)

A hosted target names the destination in one `binding` string, in the type's grammar,
and authenticates with `token_ref` (and `username` where the table says so).
`endpoint` is optional: empty means the vendor's API base shown below; set it for a
regional or self-hosted API. Every hosted target takes a scoped sync: it lists its
keys, reads back what the vendor returns, and deletes. **Reads back** is what a scoped
sync compares: `value` (the stored value, hashed and wiped at once), `digest` (the
vendor's digest of the stored value), or `receipt-only`
(the vendor never returns a secret's value; the delivery receipt is the evidence, and
a change made outside the sync can't be seen). Keys are variable names: a scoped sync's
`destination_prefix` is a name prefix (`APP_`), and `key_transform: env` turns secret
paths into names. Values are text (UTF-8). Keys are variable names except where a row says paths.

| `type` | `binding` | Default endpoint | Reads back | Notes |
|---|---|---|---|---|
| `heroku` | `<app name or ID>` | `https://api.heroku.com` | value | Config vars; every change restarts the app. Names starting `HEROKU_` are refused. |
| `render` | `<service ID>` (`srv-…`) | `https://api.render.com/v1` | value | Service variables; applied on the next deploy. |
| `railway` | `project <ID> environment <ID> [service <ID>]` | `https://backboard.railway.com/graphql/v2` | value | Account or workspace token; writes skip the redeploy (next deploy applies them). |
| `fly` | `<app name>` | `https://api.machines.dev` | receipt-only | App secrets; Machines read them when created or updated at the new secrets version. |
| `digitalocean-app-platform` | `app <ID> [component <name>]` | `https://api.digitalocean.com` | receipt-only | `SECRET` envs in the app spec (the app's, or one component's); the rest of the spec is sent back unchanged. |
| `northflank` | `project <ID> secret-group <ID>` | `https://api.northflank.com/v1` | value | A secret group's variables, written whole. |
| `qovery` | `<scope> <ID>` (`application`, `container`, `job`, `helm`, `terraform`, `environment` or `project`) | `https://api.qovery.com` | receipt-only | Secrets at that scope; `QOVERY_` and `__` names are refused; applied on the next deploy. |
| `cloud66` | `<stack UID>` | `https://app.cloud66.com/api/3` | value | Stack variables (admin scope); applied on the next deploy. |
| `circleci` | `project <vcs/org/repo>` or `context <ID>` | `https://circleci.com/api/v2` | receipt-only | Project variables (a change is delete-and-create, as CircleCI documents) or context variables; `token_ref` is a personal API token. |
| `travis-ci` | `<owner/repo or repository ID>` | `https://api.travis-ci.com` | receipt-only | Private repository variables (API v3). |
| `bitbucket` | `workspace <slug> repository <slug>` | `https://api.bitbucket.org/2.0` | receipt-only | Secured Pipelines repository variables; `token_ref` is a repository, project or workspace access token. |
| `teamcity` | `project <external ID>` | none (self-hosted: set `endpoint`) | receipt-only | Password-typed project parameters; name a key `env.NAME` for a build environment variable. |
| `spacelift` | `context <ID>` | none (set `endpoint` to `https://<account>.app.spacelift.io/graphql`) | receipt-only | Write-only context variables; `username` is the API key ID and `token_ref` its secret, exchanged for a short-lived token per operation. |
| `humanitec` | `org <ID> app <ID>` | `https://api.humanitec.io` | receipt-only | Secret shared app values. |
| `rundeck` | `folder <keys/...>` | none (self-hosted: set `endpoint`) | receipt-only | Key Storage password keys; keys are paths under the folder, so a scoped sync's destination prefix is a subfolder. |
| `checkly` | `account <ID>` | `https://api.checklyhq.com` | receipt-only | Secret environment variables of the account. |
| `windmill` | `workspace <ID>` | `https://app.windmill.dev/api` (set `endpoint` for a self-hosted instance) | value | Secret variables at paths (`u/<user>/…` or `f/<folder>/…`); a scoped sync's destination prefix is a folder such as `f/payments`. |
| `zabbix` | `global` or `host <ID>` | none (set `endpoint` to the frontend's `api_jsonrpc.php`) | receipt-only | Secret-text user macros `{$NAME}` (keys are the names: upper-case letters, digits, `_` and `.`); global macros need a Super admin token. |
| `portainer` | `stack <ID> environment <ID>` | none (self-hosted: set `endpoint`) | value | A stack's environment variables, written with its own compose file; each change redeploys the stack. |
| `devin` | `org <org-…>` | `https://api.devin.ai` | receipt-only | Organization secrets (v3); a change deletes and creates, as the API has no update. |
| `daytona` | empty, or `organization <ID>` | `https://app.daytona.io/api` | receipt-only | Organization secrets. |
| `ona` | `organization`, `project` or `user`, and its ID | `https://app.ona.com/api` | receipt-only | Environment-variable secrets at that scope (names of 3 to 127 letters, digits and `_`). |
| `trigger-dev` | `project <proj_…> env <dev, staging or prod>` | `https://api.trigger.dev` | value | Environment variables of one environment. |
| `cloudflare-workers` | `account <ID> script <name>` | `https://api.cloudflare.com/client/v4` | receipt-only | A Worker's secrets; each change is a new Worker version. |
| `cloudflare-pages` | `account <ID> project <name> [environment production\|preview]` | `https://api.cloudflare.com/client/v4` | receipt-only | Secret project variables (production by default); applied on the next deployment. |
| `cloudflare-secrets-store` | `account <ID> store <ID>` | `https://api.cloudflare.com/client/v4` | receipt-only | Account Secrets Store entries (scope `workers`). |
| `azure-app-configuration` | `[label <label>]` | none (set `endpoint` to `https://<store>.azconfig.io`) | value | Key-values under the label (no label when unset); `username` is the access key ID and `token_ref` its secret (HMAC-SHA256 request signing). |
| `oci-vault` | `compartment <OCID> vault <OCID> key <OCID>` | none (set `endpoint` to `https://vaults.<region>.oci.oraclecloud.com/20180608`) | receipt-only | Vault secrets (a change is a new version); `username` is the API key ID (`<tenancy>/<user>/<fingerprint>`) and `token_ref` its PEM private key. A delete schedules deletion a day out; a new value for a name pending deletion cancels it first. |
| `ovh-secret-manager` | `okms <ID>` | none (set `endpoint` to the region's `https://<region>.okms.ovh.net`) | value | Secrets at paths (keys are paths), each holding `{"value": …}`; a delete removes every version. |
| `databricks-secrets` | `scope <name>` | none (set `endpoint` to the workspace URL) | receipt-only | Secrets in an existing scope (names up to 128 characters, matched case-insensitively). |
| `supabase-secrets` | `project <ref>` | `https://api.supabase.com` | digest | Edge Function secrets; the list's SHA-256 digests are compared. `SUPABASE_` names are refused. |
| `camunda` | `cluster <ID>` | `https://api.cloud.camunda.io` | value | Cluster (connector) secrets; `username` is the API client ID and `token_ref` its secret, exchanged for a token per operation. |
| `chef` | `data-bag <name>` | none (set `endpoint` to `https://<server>/organizations/<org>`) | value | Data bag items `{"id", "value"}`; `username` is the client name and `token_ref` its PEM private key (X-Ops 1.3 request signing). |
| `laravel-forge` | `org <slug> server <ID> site <ID>` | `https://forge.laravel.com/api` | value | One `KEY='value'` line in the site's `.env` (written whole, asynchronously); lines the sync doesn't own are kept. A value with a line break, or with both `'` and `${`, is refused. |

```json
{"tenant_id": "…", "id": "payments-heroku", "type": "heroku",
 "binding": "payments-api", "token_ref": "secret://integrations/heroku"}
```

#### Sync target fields by kind

Each entry of `secret_integrations.sync_targets` binds one target to one tenant.
Every kind takes `tenant_id`, `id` (unique within the tenant), `type` and
`endpoint`. A hosted kind (the table above) may leave `endpoint` empty to use its
vendor's address; every other kind requires it.

- **References.** A field that ends in `_ref` holds a reference, never the value.
  Use `file:/absolute/path` (a file the control plane can read) or `secret://<name>`
  (a secret in that tenant's store). A bare value, or a relative path, stops startup.
- **`endpoint`** is the API origin of the target, with no path (`https://api.github.com`).
  It must be `https://`.
- **`allow_insecure_loopback: true`** lets `endpoint` be a plain `http://` address on
  `localhost`, `127.0.0.0/8` or `::1`, for an emulator on the same host. Startup
  refuses it with an `https://` or non-loopback endpoint.
- **`allow_private_endpoint: true`** lets the target resolve to a private address. It
  requires `private_egress_cidrs`, the list of CIDR ranges the control plane may
  reach for this target. `private_egress_cidrs` without `allow_private_endpoint` is
  refused too.

| `type` | Required | Optional | Credential |
|---|---|---|---|
| `aws-secrets-manager` | `region`, `access_key_id` | `session_token_ref`, `workload_identity_endpoint` | `secret_access_key_ref` (required). Or set `aws_workload_identity: true` and leave all three static fields out. |
| `aws-parameter-store` | `endpoint`, `region`, `access_key_id` | `path_prefix`, `kms_key_id`, `session_token_ref` | `secret_access_key_ref` |
| `gcp-secret-manager` | `project` | `workload_identity_endpoint`, `workload_identity_impersonation_endpoint` | `token_ref`. Or set `gcp_workload_identity: true` and leave `token_ref` out. |
| `azure-key-vault` | none | `api_version`, `workload_identity_endpoint` | `token_ref`. Or set `azure_workload_identity: true` and leave `token_ref` out. |
| `github-actions` | `owner`, `repo` | none | `token_ref` |
| `gitlab-ci` | `project_id` | `environment_scope` | `token_ref` |
| `vercel` | `project_id` | `team_id`, `targets` | `token_ref` |
| `netlify` | `account_id` | `site_id`, `deploy_context`, `scopes` | `token_ref` |
| `generic-ci-json` | `provider` | `signing_key_ref` | `token_ref` (optional) |
| `webhook` | `signing_key_ref` | `token_ref`, `body_template` | `signing_key_ref` signs each delivery |
| `kubernetes-secrets` | `namespace` | none | `token_ref` (a service account token) |
| `terraform-cloud-opentofu` | `workspace_id` | `variable_category` (`terraform` or `env`), `hcl` (terraform variables only), `description` | `token_ref` |
| `vault-kv-v2` | `mount` | `path_prefix`, `field`, `vault_namespace` | `token_ref` |

`mount` and `path_prefix` are plain path segments: no `.` or `..`, no empty segment
and no backslash. The AWS access key ID, the region, the project and the other
non-secret identifiers are plain values, not references. Hosted kinds take
`binding`, `token_ref` and, where the table above says so, `username`.

One entry of each kind, in YAML:

```yaml
secret_integrations:
  sync_targets:
    - {tenant_id: "<tenant-id>", id: aws-prod, type: aws-secrets-manager,
       endpoint: "https://secretsmanager.us-east-1.amazonaws.com", region: us-east-1,
       access_key_id: AKIAEXAMPLE, secret_access_key_ref: "file:/run/secrets/aws-sync-key"}
    - {tenant_id: "<tenant-id>", id: aws-params, type: aws-parameter-store,
       endpoint: "https://ssm.us-east-1.amazonaws.com", region: us-east-1,
       access_key_id: AKIAEXAMPLE, secret_access_key_ref: "file:/run/secrets/aws-sync-key",
       path_prefix: /payments}
    - {tenant_id: "<tenant-id>", id: gcp-prod, type: gcp-secret-manager,
       endpoint: "https://secretmanager.googleapis.com", project: payments-prod,
       token_ref: "file:/run/secrets/gcp-token"}
    - {tenant_id: "<tenant-id>", id: azure-prod, type: azure-key-vault,
       endpoint: "https://payments.vault.azure.net", token_ref: "file:/run/secrets/azure-token"}
    - {tenant_id: "<tenant-id>", id: gh-payments, type: github-actions,
       endpoint: "https://api.github.com", owner: example-org, repo: payments,
       token_ref: "secret://integrations/github"}
    - {tenant_id: "<tenant-id>", id: gl-payments, type: gitlab-ci,
       endpoint: "https://gitlab.example.com", project_id: "1234",
       token_ref: "secret://integrations/gitlab", environment_scope: production}
    - {tenant_id: "<tenant-id>", id: vercel-web, type: vercel,
       endpoint: "https://api.vercel.com", project_id: prj_example,
       token_ref: "secret://integrations/vercel", targets: [production]}
    - {tenant_id: "<tenant-id>", id: netlify-web, type: netlify,
       endpoint: "https://api.netlify.com/api/v1", account_id: example-team,
       token_ref: "secret://integrations/netlify"}
    - {tenant_id: "<tenant-id>", id: ci-json, type: generic-ci-json,
       endpoint: "https://ci.example.com", provider: example-ci,
       token_ref: "file:/run/secrets/ci-token"}
    - {tenant_id: "<tenant-id>", id: receiver, type: webhook,
       endpoint: "https://hooks.example.com/trstctl",
       signing_key_ref: "file:/run/secrets/webhook-key"}
    - {tenant_id: "<tenant-id>", id: k8s-payments, type: kubernetes-secrets,
       endpoint: "https://kubernetes.example.com:6443", namespace: payments,
       token_ref: "file:/run/secrets/k8s-token"}
    - {tenant_id: "<tenant-id>", id: tfc-prod, type: terraform-cloud-opentofu,
       endpoint: "https://app.terraform.io", workspace_id: ws-example,
       token_ref: "secret://integrations/tfc", variable_category: env}
    - {tenant_id: "<tenant-id>", id: vault-kv, type: vault-kv-v2,
       endpoint: "https://vault.example.com:8200", mount: secret, path_prefix: trstctl,
       token_ref: "file:/run/secrets/vault-token"}
```

A target on a private network, and one on the same host, add these fields:

```yaml
    - {tenant_id: "<tenant-id>", id: internal-vault, type: vault-kv-v2,
       endpoint: "https://vault.corp.example:8200", mount: secret,
       token_ref: "file:/run/secrets/vault-token",
       allow_private_endpoint: true, private_egress_cidrs: ["10.20.0.0/16"]}
    - {tenant_id: "<tenant-id>", id: local-vault, type: vault-kv-v2,
       endpoint: "http://127.0.0.1:8200", mount: secret,
       token_ref: "file:/run/secrets/vault-token", allow_insecure_loopback: true}
```

Run `trstctl --check-config` after an edit. It reports the entry by position
(`secret_integrations.sync_targets[3]`) and names the field that is missing or
refused. For a secret that a sync sends, see [Secret sync](features/secrets.md#secret-sync-f68).

### Privileged access broker targets

An enabled broker normally requires at least one operator target. To let a
tenant register its first target after startup, merge this block into the
settings file (`TRSTCTL_CONFIG_FILE`) and restart the control plane.

```json
{
  "pam": {
    "enabled": true,
    "allow_empty_targets": true,
    "required_approvals": 2
  }
}
```

This starts the broker without inventing a destination. An unregistered
target cannot receive a session. The option leaves destination validation,
reviewer permissions and approval rules in place. It also permits an empty
operator list on later restarts. Keep the default `false` if missing operator
targets should block startup. Check the service configuration with
`trstctl --check-config` before restarting.

A tenant
registrar with `access:targets.write` can add targets through the console,
`POST /api/v1/access/targets`, or `trstctl-cli access targets register -f target.json`.
The matching list/get/disable API and CLI commands provide readback and retirement.
`access:write` alone can request a session but cannot register a destination.
A registered target keeps its ID and type. Change everything else with **Change target**,
`PUT /api/v1/access/targets/{target_type}/{id}` or `trstctl-cli access targets update`,
naming the `revision` you read. The change is refused while a session or check-out is
open on the target, and a request reviewed before the change no longer opens. Disabled
targets reject new requests and cannot be changed; active sessions retain their native
expiry and revocation handles.
`GET /api/v1/access/targets` includes tenant and operator targets with their source.
Operator targets remain managed by deployment configuration.

Targets carry references and allowlists, not administrator credentials. Create
the PostgreSQL dynamic-secret provider first; that provider loads its administrator
DSN from a mode-`0600` `file:` or tenant `secret://` reference. Enable the
tenant's attester trust source before requesting a workload session.

An operator can add `"allow_personal_sessions": true` to a specific PostgreSQL,
other database, Kubernetes or SSH target and restart the control plane.
The default is false. The flag permits a [reviewed personal request](features/incident-and-jit.md#request-access-with-your-own-sign-in)
using a recent browser sign-in. Target role restrictions, approval counts,
recording rules and session deadlines still apply. Each personal request needs
independent approval. Workloads continue to provide their own proof. Only
enable the flag on destinations intended for interactive human access.

```json
{
  "pam": {
    "enabled": true,
    "default_ttl": "15m",
    "max_ttl": "1h",
    "approval_ttl": "15m",
    "required_approvals": 2,
    "postgres_targets": [{
      "tenant_id": "22222222-2222-4222-8222-222222222222",
      "id": "incident-db",
      "provider_id": "tenant-postgres-provider",
      "allowed_roles": ["readonly"]
    }],
    "ssh_targets": [{
      "tenant_id": "22222222-2222-4222-8222-222222222222",
      "id": "incident-host",
      "host": "host.internal.example",
      "port": 22,
      "principals": ["incident-operator"]
    }]
  }
}
```

The example above supplies operator targets, so it needs no empty-list option.
Startup rejects an unknown PostgreSQL provider or role in an operator target,
an invalid SSH host/port/principal allowlist, and malformed lifetimes. The tenant
registration endpoint applies the same checks before appending an event.
The defaults are 15 minutes for session TTL and approval TTL, one hour for the
session cap, and one reviewer besides the requester (two under regulated
governance). `required_approvals` sets the quorum; zero uses that default. An operator must separately configure the SSH server to trust the
trstctl SSH CA. The request and activation commands are documented in
[Incident response and JIT access](features/incident-and-jit.md#just-in-time-issuance-with-approval-f33).

A PostgreSQL or SSH target may also carry `gateway_agent_id` (an enrolled agent holding
the `gateway` role) and `gateway_address` (`host:port` where clients reach it), both or
neither (A254); a gateway-bound SSH target also pins its host keys in
`host_key_fingerprints` (one to eight `SHA256:...` fingerprints). `pam.recording_retention`
(a duration, e.g. `2160h`) deletes a sealed gateway session recording's objects that long
after it was sealed unless a legal hold keeps it; empty keeps recordings (A255).

**Recording needs `audit.archive_object_store: true`** (with `object_store`); configuring
`object_store` alone keeps no recordings. `pam.gateway_recording` says what happens to a
session through a gateway when nothing keeps recordings: `required` (the default) refuses the
request and names the missing setting; `optional` opens the session unrecorded, and the
approval, the session list and the recording's answer say so. `--check-config`, the setup page
and System health say which applies before the first session. Sessions that go straight to
their target (no `gateway_agent_id`) and AWS console handoffs are never recorded and say so
too; an access template with `require_recording` refuses them. When the object store is away
during a session, sealed chunks wait in PostgreSQL up to `pam.recording_staging_bytes` and the
gateway then holds the session's traffic; a gateway that can no longer upload ends the session.
`pam.unused_after` (a positive duration; empty is `2160h`) flags a brokered account with
no session or check-out for that long (A276). `pam.gateway_lost_after` (a duration of at
least `30s`; empty is `2m`) is how long a pooled gateway may go without a heartbeat before
it is lost: new sessions go to the pool's other gateways and the sessions it owned are
revoked (A278). `pam.recording_staging_bytes` (bytes; `0` is 16 MiB, at least 1 MiB) bounds
how much of one session's recording may wait for the object store — a tenant may stage sixteen
times this — before a gateway's uploads are refused as retryable (A278). `pam.certification_interval` (a positive
duration; empty never) starts a certification campaign of brokered accounts and approver
lists that often, assigned to `pam.certification_reviewer` (a subject) when it is set.
`pam.signin_retention` (a positive duration; empty is `2160h`, 90 days) is how long the
sign-ins bypass detection reads for a provider's managed accounts are kept (A274); older
ones are purged, and the compromised-credential findings they raised stay. Sessions to such a target are delivered through that gateway: the
requester receives a one-time ticket, never the credential. Run the gateway as
`trstctl-agent --access-gateway-listen ADDR` and add `access.gateway.session` to
`agent_channel.claimable_job_kinds`. The agent needs the gateway role and that flag, and
nothing else (no `host` role, no `--relay-claim`); it logs `access gateway listening on ADDR
for hosts ...` when it serves, and a session opened while the gateway agent does not serve
is refused with the reason. See the
[access gateway design](design/access-gateway.md).

Redis, MySQL, MongoDB and ClickHouse targets (A256) are `pam.database_targets` entries with
`target_type: "redis"`, `"mysql"`, `"mongodb"` or `"clickhouse"`. Each names a dynamic-secret
provider of its kind (`provider_id`; the target's `allowed_roles` are roles that provider
enables — a Redis ACL scope of key prefixes and commands, a MySQL privilege set, a MongoDB
`read` or `readWrite` role on the provider's database, or the ClickHouse role a provider
role is bound to) and a gateway binding,
which is required: such a session is delivered only through its gateway, which signs in as
the session's own user or account. The tenant registration endpoint takes the same
fields.

`pam.health_check_interval` (a duration; default `1h`) is how often the credential each
provider-backed target's provider holds is signed in with, read-only (A258). Checks are
spread over the interval by each target's name. A credential the server refused, or reported
expired or locked, is not signed in with again until it changes (or an operator runs
`trstctl-cli access targets health-check <type> <id>`), so a check never adds to an
account's failed sign-ins. Each target's health shows on `GET /api/v1/access/targets`.

`pam.auto_approval_alone` (a boolean; default `false`) lets a matching automatic approval rule
approve a privileged access request by itself. Off, the rule's approval is one of the request's
required approvals (its access template's, or `required_approvals`) and reviewers give the
rest, so a rule never lowers the quorum. Turn it on only where a rule written by an approver
should stand in for every reviewer; either way a rule never approves its own author's requests
(see [automatic approval rules](features/incident-and-jit.md)).

`pam.web_console_allow_loopback` (a boolean; default `false`) admits `webconsole` targets
(A273) whose route is a loopback address, for a lab's stand-in console. Leave it off in
production: the access gateway is then never pointed at its own host's services, and it also
refuses a console name that resolves to a loopback or link-local address.

Kubernetes targets (A256) are `pam.kubernetes_targets` entries with the same fields and no
`target_type`: each names a Kubernetes dynamic-secret provider (its roles bind the
session's service account) and the gateway, which is required. A session's token lives at
least ten minutes (TokenRequest's floor), so `pam.max_ttl` must allow that.

```json
{
  "pam": {
    "enabled": true,
    "database_targets": [{
      "tenant_id": "22222222-2222-4222-8222-222222222222",
      "id": "incident-cache",
      "target_type": "redis",
      "provider_id": "tenant-redis-provider",
      "allowed_roles": ["redis-reader"],
      "gateway_agent_id": "33333333-3333-4333-8333-333333333333",
      "gateway_address": "gateway.internal.example:7443"
    }]
  }
}
```

For Kubernetes, create a dedicated namespace and an administrator ServiceAccount
whose Role can create, get, and delete ServiceAccounts, Opaque Secrets, and RoleBindings,
create `serviceaccounts/token`, and `bind` only the named target Roles or
ClusterRoles in that namespace. Kubernetes rejects RoleBinding creation when
the issuer lacks the bound role's permissions and lacks `bind`; a generic
`rolebindings:create` grant alone is insufficient. Give each allowed trstctl
role an existing, narrowly scoped Kubernetes Role or ClusterRole; trstctl creates
a namespace RoleBinding for each lease. Configure one `kubernetes_audience` that
the target API server accepts. Do not use a token meant for a different relying
party. The TokenRequest API rejects durations below 600 seconds, so Kubernetes
leases and `max_ttl` must be at least 10 minutes. trstctl requests the exact lease
duration, checks the response expiration, and binds the token to an Opaque Secret
with the same lease name and the returned Secret UID. Each created object carries
a lease ownership label, and the provider records its UID. Retries inspect the
label and delete with UID preconditions; an object with the same name but another
owner stops the operation instead of being removed. Revocation and expiry delete
that Secret first with its UID precondition, invalidating the token at the API server, then remove the
RoleBinding and ServiceAccount. A Kubernetes renewal creates a new bound token
and lease, revokes the predecessor, and returns the replacement credential once.
Update the workload with the replacement token and new lease ID. The renewal
response is withheld until the predecessor's provider removal is confirmed. The
requested replacement lifetime must be at least 10 minutes and fit within the
original lease's renewal limit. Example:

```json
{
  "type": "kubernetes",
  "endpoint": "https://kubernetes.internal.example:6443",
  "namespace": "trstctl-credential-leases",
  "bearer_token_ref": "file:/run/secrets/kubernetes-issuer-token",
  "kubernetes_audience": "https://kubernetes.default.svc.cluster.local",
  "kubernetes_tls_ca_ref": "file:/run/secrets/kubernetes-api-ca.pem",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "Role/lease-reader"},
  "max_ttl": "30m",
  "allow_private_endpoint": true,
  "private_egress_cidrs": ["10.45.0.7/32"]
}
```

The [guided setup](features/secrets.md) asks for the private API addresses
as individual IPs. Enter `10.45.0.7` for the private address in this
example. Leave the answer blank for public APIs. `--check-config` checks
literal addresses against the same outbound rules used at startup. It
does not contact the cluster or resolve host names. The live connection
checks the resolved address and verifies the TLS certificate.

Both file references must be mode 0600 and readable by the control-plane user.
If the endpoint is an internal alias that is absent from the API certificate,
set `kubernetes_tls_server_name` to a certificate SAN; this setting requires
`kubernetes_tls_ca_ref`. Keep the private CIDR list to the API server's actual
resolved address. Confirm the audience, CA, native permissions, token use, and
post-revocation rejection with `kubectl` against the target cluster.

For MySQL, set `admin_dsn_ref`, `database`, `addr`, and `account_host` explicitly.
`addr` is the server address returned to clients; `account_host` is the MySQL
account's allowed client host or network matcher. A missing `account_host` fails
startup instead of creating `user@'%'`. Patterns containing `%` or `_` require
`allow_wildcard_account_host: true`. Prefer a specific client IP, hostname, or
MySQL-supported IP netmask; the opt-in exists for deployments with changing
client addresses and gives every matching client a chance to authenticate with
the leased password. Review the network boundary before enabling it.

For Redis, `password_ref` is required and each `allowed_roles` name needs one
`redis_acl_roles` policy. Give a literal key namespace prefix, then list only
the commands that workload needs. trstctl appends the sole wildcard, so a
prefix of `payments:` grants `payments:*`; raw ACL syntax, global `~*`, command
categories, and administrative commands are refused. `ping` is added for
client connections. Redis `SELECT` is never granted: ACLs cannot restrict its
database argument, so a lease could otherwise access matching key prefixes in
other logical databases. Only `db: 0` is supported; use separate Redis
instances or distinct prefixes for separate authority domains. Configure
`redis_tls_server_name` to match the
Redis server certificate. `redis_tls_ca_ref` pins a private CA from a mode-0600
`file:` or tenant `secret://` reference; if omitted, system roots are used.
The administrator connection verifies TLS before sending its password, and
issued credentials use `rediss://`. Workload clients must trust the same CA; an
access gateway is given it with each session, so its host needs no copy.
For example:

```json
{
  "allowed_roles": ["reader", "writer"],
  "redis_tls_server_name": "redis.internal.example",
  "redis_tls_ca_ref": "file:/run/secrets/redis-ca.pem",
  "redis_acl_roles": {
    "reader": {"key_prefixes": ["payments:"], "commands": ["get", "mget"]},
    "writer": {"key_prefixes": ["payments:"], "commands": ["get", "set", "del"]}
  }
}
```

Redis must use a writable ACL file, with the task's administrator allowed to
run `ACL SETUSER`, `ACL DELUSER`, and `ACL SAVE`. trstctl saves each issue and
revoke before reporting provider completion, so an ordinary Redis restart
cannot resurrect a revoked user or discard a still-active lease. The
administrator password belongs in a mode-0600 `file:` reference or tenant
`secret://` reference; never inline it in JSON.
New Redis lease references retain the issuing `username_prefix`, server address,
TLS server name, CA digest and plaintext/TLS choice. Changing only the prefix
does not block revocation; repointing the provider or changing its TLS trust
causes revocation and access readback to fail closed before an ACL command.
Restore the original target settings to retry. Older bare-username leases have
no proof of their issuing server and need manual revocation there, followed by
an independent `ACL GETUSER` or login check.
`allow_plaintext_redis: true` is an explicit local-lab exception for a literal
loopback or private IP address. It cannot be combined with TLS settings and
returns a `redis://` lease for direct use. It cannot back an access gateway
session. Do not use it across an untrusted network.

For LDAP (A239), set `addr` (the directory's LDAPS `host:port`), `bind_dn` and
`password_ref` (an administrator allowed to add and delete entries under
`users_dn` and to change the role groups' members), `users_dn` (the container
leased entries are created in), and one `role_bindings` group DN per allowed
role. Each lease is an `inetOrgPerson` entry whose password the directory sets
and hashes itself (the Password Modify extended operation, RFC 3062), added to
the role's `groupOfNames` group; revocation removes it from the group and
deletes it, after which the directory refuses its bind. A `groupOfNames` can't
be empty, so keep one permanent member in each role group. The connection is
LDAPS verified against `tls_server_name` (required when `addr` is an IP address,
else `addr`'s host) and, optionally, a private CA from `tls_ca_ref` (a mode-0600
`file:` or tenant `secret://` reference). With `start_tls: true` (A239-L3), `addr` is
the directory's plain LDAP port (389) and the connection is upgraded with StartTLS,
verified the same way, before the administrator binds. A refused or failed upgrade
ends the connection: it never falls back to plaintext, and leases carry an `ldap://`
URL with `start_tls` set, so a client upgrades as well. `start_tls` is for generic
LDAP; `active_directory` keeps verified LDAPS. `allow_plaintext: true` permits plain
LDAP only to a literal loopback or private IP and forbids the TLS settings and
`start_tls`. With `dynamic_entries: true` (A239-L2, generic LDAP only), each lease's
entry also carries `objectClass: dynamicObject` and the directory keeps it for the
lease's time (the RFC 2589 Refresh operation, repeated at each renewal), then
deletes it on its own; the directory must serve Refresh (OpenLDAP's `dds` overlay)
with a maximum time to live (`dds-max-ttl`) of at least `max_ttl`, or the lease or
renewal is refused. A
lease's entry name derives from its lease ID, so a retry after an uncertain issue
replaces that one entry instead of leaving another.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "directory-leases",
  "type": "ldap",
  "addr": "ldap.internal.example:636",
  "bind_dn": "cn=trstctl-leases,ou=services,dc=example,dc=org",
  "password_ref": "file:/run/secrets/ldap-admin-password",
  "users_dn": "ou=leases,dc=example,dc=org",
  "tls_ca_ref": "file:/run/secrets/ldap-ca.pem",
  "allowed_roles": ["readonly"],
  "role_bindings": {"readonly": "cn=readers,ou=groups,dc=example,dc=org"},
  "max_ttl": "8h"
}
```

For TOTP (A239), set `seed_ref` to the shared secret in base32, as an
authenticator app enrolls it (a mode-0600 `file:` or tenant `secret://`
reference), and optionally `digits` (6, the default, 7 or 8), `period` (`30s`,
the default, or `60s`) and `algorithm` (`SHA1`, the default, `SHA256` or
`SHA512`). Each lease carries the current code and `valid_until`, the end of its
time step. `max_ttl` is required and must not exceed the period, and every
allowed role reads the same seed's codes, so `role_bindings` is not used. A code
can't be withdrawn or renewed; revoking the lease closes it, and the code lapses
at `valid_until`.

When the account's MFA is enrolled again, a seed kept in the tenant secret store
(`secret://`) is replaced through the API (A239-L5): `POST
/api/v1/secrets/leases/providers/{provider}/totp-seed` (`trstctl-cli secrets leases
totp-seed <provider> -f body.json`) takes the new `seed` and a `code` an
authenticator made from it now. The code proves the seed and the clocks (the
current step or one either side). Only then is the seed written, as the next
version of the reference, through the secret store's own write path: the caller
needs write access to that name, restricted environments included. The next
lease's code comes from it. A wrong code, or a seed that isn't base32 of at least
80 bits, is refused (422) and nothing is written. A seed in a `file:` reference is
replaced in the file (409).

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "ops-totp",
  "type": "totp",
  "seed_ref": "file:/run/secrets/ops-totp-seed",
  "allowed_roles": ["operator"],
  "max_ttl": "30s"
}
```

For SSH certificates (A239-L11, `ssh-certificate`), the provider signs with the control
plane's own SSH CA, so it takes no endpoint and no credential, and the served SSH protocol
(`protocols.ssh`) must be on for the same tenant. `ssh_roles` gives every allowed role the
certificate its leases carry: `principals` (the login or host names, one per entry),
`certificate_type` (`user`, the default, or `host`), and optional `extensions` and
`critical_options`. A user principal must also be listed in `protocols.ssh_user_principals`;
a host principal must be a literal name listed in `protocols.ssh_host_principals`.
These lists bound every direct user and host certificate the CA signs, including
leases; a lease for an unlisted principal fails. Each
lease gets a fresh Ed25519 key pair, prepared and sealed before the CA signs (a retry
certifies the same key), and a certificate valid for the lease's lifetime, keyed
`trstctl-<lease ID>`. Its credential is JSON with `private_key` (OpenSSH form),
`certificate`, `key_id`, `serial`, `principals`, `valid_before` and
`authority_fingerprint`. Revoking the lease revokes that key ID on the served KRL while
its certificate is still valid; a lease that ends after its certificate expired adds nothing,
so the KRL holds only early revocations. Renewal is refused.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "ssh-deploy",
  "type": "ssh-certificate",
  "allowed_roles": ["deploy-shell"],
  "ssh_roles": {
    "deploy-shell": {"principals": ["deploy"], "extensions": {"permit-pty": ""}}
  },
  "max_ttl": "1h"
}
```

For OAuth 2.0 access tokens (A239, `oauth-client-credentials`), set `endpoint` to
the authorization server's HTTPS token endpoint, `client_id` and
`client_secret_ref` to a confidential client that has only the scopes your roles
need, and `role_bindings` to each allowed role's space-separated scopes. `max_ttl`
is required: the longest lifetime the server gives this client's tokens. A lease
gets a new token (client credentials grant) and refuses one with any other scope,
or a lifetime past `max_ttl` or shorter than the lease. Set `revocation_endpoint`
(RFC 7009) so revoking a lease revokes its token; without it the token stays valid
until it expires and the revocation waits for that. Tokens can't be extended.
Set `client_auth` to `private_key_jwt` (A239-L7) to authenticate the client with a
JWT signed by its private key instead of a secret: `private_key_ref` names the key
(one unencrypted RSA or ECDSA PEM block, whose public half the authorization server
holds), `client_key_id` the `kid` it is registered under, if any, and
`client_secret_ref` is then not set. For an API that issues no client-credentials
tokens, set `refresh_token_ref` to a refresh token obtained once for the client and
list in `refresh_token_roles` the allowed roles whose leases are drawn with it (the
refresh-token grant, each narrowed to its role's scopes); the two go together. The
refresh token is never handed out, revoked or replaced: when the server stops
accepting it, put a new one at the reference.

For ClickHouse (A239, `clickhouse`), set `endpoint` to ClickHouse's HTTPS HTTP
interface, `admin_user` and `password_ref` to a user with access management that
may create and drop users and grant the bound roles, and `role_bindings` to an
existing ClickHouse role per allowed role (create the roles and their grants in
ClickHouse first). Each lease is a user named from `username_prefix` (default
`trstctl`) holding only that role, valid until `max_ttl` from its creation;
revocation drops it.

For Elasticsearch (A239, `elasticsearch`), set `endpoint` to the cluster's HTTPS
URL, `admin_user` and `password_ref` to a user allowed to manage API keys who
holds at least the bound index privileges, and `role_bindings` to
`"<index privileges> on <index patterns>"` per allowed role. Each lease is an API
key holding only that grant and expiring `max_ttl` after its creation; revocation
invalidates it.

For RabbitMQ (A239, `rabbitmq`), set `endpoint` to the management API's HTTPS URL,
`admin_user` and `password_ref` to a user tagged administrator, and `role_bindings`
to `"<permissions> on <queues or exchanges> in <vhost>"` per allowed role, where the
permissions are any of configure, write and read and the names match exactly. Each
lease is a user (named from `username_prefix`, default `trstctl`) with only those
permissions; revocation deletes it and closes its connections.
New lease references retain the issuing `username_prefix` and management
endpoint. A prefix edit still allows revocation; an endpoint change refuses it
before contacting another broker. Historical bare-user references cannot prove
their original broker: find and delete the user there, close its connections,
and verify new and held connections fail before reconciling the lease.

For Tailscale (A239, `tailscale`), set `bearer_token_ref` to an API access token
allowed to manage auth keys, optionally `tailnet` (default `-`, the token's own) and
`endpoint` (default `https://api.tailscale.com`), and `role_bindings` to each allowed
role's comma-separated ACL tags. Each lease is a single-use, ephemeral,
preauthorized auth key with those tags, valid for `max_ttl`; revocation deletes it.

For IBM API Connect (A239, `ibm-api-connect`), set `endpoint` to the platform API,
`client_id`, `client_secret_ref` and `api_key_ref` to the client and API key the
platform's api_key grant authenticates with (the key's user must manage the bound
apps' credentials), and `role_bindings` to the consumer app per allowed role,
`"<org>/<catalog>/<consumer-org>/<app>"`. Each lease is a credential on that app; its
authority is the app's subscriptions.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "apic",
  "type": "ibm-api-connect",
  "endpoint": "https://apic-platform.internal",
  "client_id": "toolkit",
  "client_secret_ref": "file:/run/secrets/apic-client",
  "api_key_ref": "file:/run/secrets/apic-api-key",
  "allowed_roles": ["partner"],
  "role_bindings": {"partner": "acme/sandbox/partners/orders-app"},
  "max_ttl": "8h"
}
```

For ElastiCache (A239, `aws-elasticache`) or MemoryDB (`aws-memorydb`), set `region`,
`access_key_id`, `secret_access_key_ref` (and `session_token_ref` for temporary
credentials) to an AWS principal allowed to create, modify and delete users and to
modify the user group or ACL, `user_group` to the ElastiCache user group or MemoryDB ACL
attached to the cluster, optionally `engine` (ElastiCache only: `redis` or `valkey`), and
`redis_acl_roles` per allowed role exactly as for the Redis provider: literal
`key_prefixes` and explicit safe `commands`. `endpoint` defaults to the region's API.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "orders-cache",
  "type": "aws-elasticache",
  "region": "us-east-1",
  "access_key_id": "AKIAEXAMPLE",
  "secret_access_key_ref": "file:/run/secrets/aws-cache-admin",
  "user_group": "orders-group",
  "allowed_roles": ["reader"],
  "redis_acl_roles": {"reader": {"key_prefixes": ["orders:"], "commands": ["get", "hget"]}},
  "max_ttl": "8h"
}
```

For Snowflake (A239, `snowflake`), set `endpoint` to the account URL,
`account` to the account identifier (`<orgname>-<accountname>`), `admin_user` and
`private_key_ref` to a user allowed to create, alter and drop users and grant the bound
roles (`USERADMIN` or `SECURITYADMIN`) and the private key of its registered key pair,
and `role_bindings` to Snowflake roles per allowed role (the first is the user's default
role). Each lease is a `TYPE = SERVICE` user with a key pair the provider generates; the
lease returns the private key, and Snowflake expires the user after `max_ttl` rounded up
to whole days if trstctl has not revoked it by then.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "warehouse",
  "type": "snowflake",
  "endpoint": "https://acme-prod.snowflakecomputing.com",
  "account": "acme-prod",
  "admin_user": "TRSTCTL_ADMIN",
  "private_key_ref": "file:/run/secrets/snowflake-admin.pem",
  "allowed_roles": ["analyst"],
  "role_bindings": {"analyst": "ANALYST"},
  "max_ttl": "8h"
}
```

For a GitHub App (A239, `github-app`), set `client_id` to the app's client ID,
`private_key_ref` to its private key (PEM), `installation_id` to the installation the
tokens are minted for, `max_ttl` to at most `1h` (GitHub ends installation tokens after
an hour), optionally `endpoint` (default `https://api.github.com`; GitHub Enterprise
Server is `https://<host>/api/v3`), and `role_bindings` to
`"<permission>:<level> on <repositories>"` per allowed role, naming each repository.
Each lease is a token with exactly those permissions on those repositories; revocation
ends it by presenting it, and a lease can't be extended.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "github",
  "type": "github-app",
  "client_id": "Iv1.0123456789abcdef",
  "private_key_ref": "file:/run/secrets/github-app.pem",
  "installation_id": "4242",
  "allowed_roles": ["ci"],
  "role_bindings": {"ci": "contents:read,metadata:read on api,web"},
  "max_ttl": "1h"
}
```

For SQL Server (A239, `mssql`), set `admin_dsn_ref` to a `sqlserver://` DSN of a login
allowed to manage logins and users, end sessions (`ALTER ANY CONNECTION`) and add role
members, `database` to the database leased logins get a user in, and `role_bindings` to
database roles per allowed role (comma separated, for example `db_datareader`). Each
lease is a login with a generated password (meeting SQL Server's password policy) and a
user in `database` in exactly those roles. For Azure SQL (`azure-sql`), the DSN names
the database itself and each lease is a contained database user there; no server login
is created.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "orders-sql",
  "type": "mssql",
  "admin_dsn_ref": "file:/run/secrets/sqlserver-admin-dsn",
  "database": "orders",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "db_datareader"},
  "max_ttl": "8h"
}
```

For Oracle Database (A239, `oracle`), set `admin_dsn_ref` to a go-ora URL
(`oracle://<user>:<password>@<host>:1521/<service>`, the service of the pluggable
database leases live in; options such as `SSL=true` go in its query) of an administrator
allowed to create, alter and drop users, grant the bound roles (or hold them `WITH ADMIN
OPTION`) and kill sessions (`ALTER SYSTEM` and `SELECT` on `V$SESSION`), and
`role_bindings` to existing Oracle roles per allowed role, as Oracle stores them (an
unquoted name is upper case), each carrying `CREATE SESSION` and the lease's privileges.
Each lease is an upper-case user granted exactly those roles; revocation locks it, kills its
sessions and drops it. With `allow_static_rotation: true`, a role may instead name two
existing users in `rotation_accounts` (A240).

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "orders-oracle",
  "type": "oracle",
  "admin_dsn_ref": "file:/run/secrets/oracle-admin-url",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "ORDERS_READER"},
  "max_ttl": "8h"
}
```

For SAP HANA (A239, `hana`), set `admin_dsn_ref` to a go-hdb URL
(`hdb://<user>:<password>@<host>:<port>`, the tenant database's SQL port; TLS options go in
its query; a host that is not loopback is always reached over TLS verified against the system roots, or the CA
the provider pins with `tls_ca_ref`, and the HANA server must offer TLS) of an administrator with `USER ADMIN`, `SESSION ADMIN` and `CATALOG READ` who
holds the bound roles `WITH ADMIN OPTION`, and `role_bindings` to existing HANA roles per
allowed role, as HANA stores them. Each lease is an upper-case user granted exactly those
roles, with no password lifetime; revocation deactivates it, disconnects its sessions and
drops it.

For Milvus (A239, `milvus`), set `endpoint` to the proxy's RESTful API
(`https://<host>:19530`), `admin_user` and `password_ref` to a user allowed to create
and drop users and grant roles (such as `root`), and `role_bindings` to existing Milvus
roles per allowed role (comma separated), each holding the privileges the lease should
carry, for example a role with `CollectionReadOnly` on one collection. Each lease is a
user granted exactly those roles; revocation drops it.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "vectors",
  "type": "milvus",
  "endpoint": "https://milvus.internal:19530",
  "admin_user": "root",
  "password_ref": "file:/run/secrets/milvus-root",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "orders_reader"},
  "max_ttl": "8h"
}
```

For Cassandra (A239, `cassandra`), set `addr` to one node's native-protocol `host:port`
with client encryption on (verified against `tls_server_name`, or `addr`'s host;
`tls_ca_ref` pins a private CA), `admin_user` and `password_ref` to a login role
allowed to create, alter and drop roles and grant the bound ones (`CREATE`, `ALTER`,
`DROP` and `AUTHORIZE` on `ALL ROLES`, or a superuser), and `role_bindings` to existing
Cassandra roles per allowed role (comma separated), each holding the permissions the
lease should carry, for example a role with `SELECT` on one keyspace. Only that node is
contacted. Each lease is a login role granted exactly those roles; revocation drops it.
`allow_plaintext` permits plaintext to a literal loopback or private IP only.
New lease references retain the issuing `username_prefix`, native-protocol
address and TLS identity. A prefix edit still permits revocation; a target edit
fails before contacting another node. Historical bare-role references lack
their original target: find and drop the exact role at that node and verify
new sign-ins fail before reconciling the lease.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "orders-cassandra",
  "type": "cassandra",
  "addr": "cassandra-1.internal:9142",
  "tls_ca_ref": "file:/run/secrets/cassandra-ca.pem",
  "admin_user": "trstctl_admin",
  "password_ref": "file:/run/secrets/cassandra-admin",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "orders_reader"},
  "max_ttl": "8h"
}
```

For Couchbase (A239, `couchbase`), set `endpoint` to the cluster's management REST
API (`https://<node>:18091`), `admin_user` and `password_ref` to a user allowed to
create and delete local users, and `role_bindings` to `"<roles> on <buckets>"` per
allowed role. The Community Edition grants data access only through
`bucket_full_access`; the Enterprise Edition's finer roles (`data_reader`,
`query_select`, ...) and `bucket:scope:collection` keyspaces work the same way. Each
lease is a local user with exactly those roles; revocation deletes it.
New lease references retain the issuing `username_prefix` and management endpoint.
Changing the prefix does not strand those leases; changing the endpoint refuses
revocation against a different cluster. Leases issued before this binding used a
bare user name and cannot prove their original target. Revoke those at their
original cluster and reconcile the lease; a new cluster's missing-user response
does not prove the old account was deleted.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "cache",
  "type": "couchbase",
  "endpoint": "https://cb-0.internal:18091",
  "admin_user": "trstctl_admin",
  "password_ref": "file:/run/secrets/couchbase-admin",
  "allowed_roles": ["orders"],
  "role_bindings": {"orders": "bucket_full_access on orders"},
  "max_ttl": "8h"
}
```

For Kafka (A239, `kafka`), set `addr` to a bootstrap broker's SASL_SSL listener,
`admin_user` and `password_ref` to a SCRAM-SHA-512 user allowed to alter user SCRAM
credentials and create and delete ACLs (ALTER on the cluster), optionally `tls_ca_ref`
and `tls_server_name` (required when `addr` is an IP address; every broker's certificate
must then carry it), and `role_bindings` to ACL clauses per allowed role:
`"<operations> on <resources>"` separated by `;`, where operations are `read`, `write`,
`describe`, `describe_configs`, `create`, `delete`, `alter` and `alter_configs`, and a
resource is `topic:`, `group:` or `transactional_id:` and a name (a name ending in `*` is
a prefix; a bare `*` is refused). Each lease is a SCRAM-SHA-512 user with exactly those
ACLs; revocation deletes the ACLs, then the credential. `allow_plaintext` permits
SASL_PLAINTEXT to a literal loopback or private IP only, and only to brokers advertised
at such addresses.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "events",
  "type": "kafka",
  "addr": "kafka-0.internal:9093",
  "admin_user": "trstctl_admin",
  "password_ref": "file:/run/secrets/kafka-admin",
  "tls_ca_ref": "file:/run/secrets/kafka-ca.pem",
  "allowed_roles": ["orders-consumer"],
  "role_bindings": {"orders-consumer": "read,describe on topic:orders; read on group:orders-app"},
  "max_ttl": "8h"
}
```

For MongoDB Atlas (A239, `mongodb-atlas`), set `project` to the Atlas project ID,
`client_id` and `client_secret_ref` to a service account allowed to manage the
project's database users, optionally `endpoint` (default `https://cloud.mongodb.com`),
`max_ttl` (at most `168h`), and `role_bindings` to `"<built-in role> on <databases>"`
per allowed role. Each lease is a database user with those roles that Atlas deletes
at `max_ttl` from its creation; revocation deletes it at once.

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "atlas",
  "type": "mongodb-atlas",
  "project": "5f1e2d3c4b5a69788796a5b4",
  "client_id": "mdb_sa_id_trstctl",
  "client_secret_ref": "file:/run/secrets/atlas-service-account",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "read on orders"},
  "max_ttl": "8h"
}
```

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "tailnet",
  "type": "tailscale",
  "bearer_token_ref": "file:/run/secrets/tailscale-api",
  "allowed_roles": ["ci"],
  "role_bindings": {"ci": "tag:ci"},
  "max_ttl": "1h"
}
```

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "broker",
  "type": "rabbitmq",
  "endpoint": "https://rabbit.internal:15671",
  "admin_user": "trstctl_admin",
  "password_ref": "file:/run/secrets/rabbit-admin",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "read on orders in /"},
  "max_ttl": "8h"
}
```

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "logs",
  "type": "elasticsearch",
  "endpoint": "https://es.internal:9200",
  "admin_user": "trstctl_keys",
  "password_ref": "file:/run/secrets/es-admin",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "read on logs-*"},
  "max_ttl": "8h"
}
```

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "warehouse",
  "type": "clickhouse",
  "endpoint": "https://clickhouse.internal:8443",
  "admin_user": "trstctl_admin",
  "password_ref": "file:/run/secrets/clickhouse-admin",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "orders_reader"},
  "max_ttl": "8h"
}
```

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "orders-api",
  "type": "oauth-client-credentials",
  "endpoint": "https://login.example.com/realms/prod/protocol/openid-connect/token",
  "revocation_endpoint": "https://login.example.com/realms/prod/protocol/openid-connect/revoke",
  "client_id": "trstctl-leases",
  "client_secret_ref": "file:/run/secrets/orders-api-client",
  "allowed_roles": ["reader"],
  "role_bindings": {"reader": "orders.read"},
  "max_ttl": "5m"
}
```

```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "id": "reports-api",
  "type": "oauth-client-credentials",
  "endpoint": "https://login.example.com/realms/prod/protocol/openid-connect/token",
  "revocation_endpoint": "https://login.example.com/realms/prod/protocol/openid-connect/revoke",
  "client_id": "trstctl-reports",
  "client_auth": "private_key_jwt",
  "private_key_ref": "file:/run/secrets/reports-api-client-key",
  "client_key_id": "trstctl-reports-1",
  "refresh_token_ref": "file:/run/secrets/reports-api-refresh",
  "refresh_token_roles": ["reader"],
  "allowed_roles": ["reader", "writer"],
  "role_bindings": {"reader": "reports.read", "writer": "reports.read reports.write"},
  "max_ttl": "5m"
}
```

AWS, GCP, and Azure sync targets can explicitly replace their static target
credential with tenant-owned workload identity. Set exactly the provider switch
(`aws_workload_identity`, `gcp_workload_identity`, or
`azure_workload_identity`) on the matching target. The switch is false by default
and forbids the corresponding static credential fields when true. The workload
proof itself stays behind a `file:` or tenant-scoped `secret://` reference.
Only the bounded secret-sync outbox worker opens and validates that proof, POSTs the
provider exchange, caches the locked short-lived token until its refresh boundary,
and feeds it into the existing hand-written target client. The request handler never
performs that egress. Air-gapped mode records `offline_disabled`, fails that queued
delivery once, and makes no token or target request.

Azure uses an Entra federated credential that accepts the already validated OIDC
proof directly as the OAuth `client_assertion`. This is simpler than a
certificate-signed assertion: it adds no private key or certificate custody. Create
the matching federated-credential binding on the Entra application, then configure
the Key Vault target:

```yaml
secret_integrations:
  sync_targets:
    - tenant_id: 11111111-1111-4111-8111-111111111111
      id: payments-azure-key-vault
      type: azure-key-vault
      endpoint: https://payments.vault.azure.net
      azure_workload_identity: true
      # Optional. When omitted, the source's azure_tenant_id selects:
      # https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
      # workload_identity_endpoint: https://login.microsoftonline.com/.../oauth2/v2.0/token
```

Create the tenant-scoped source through the console or
`trstctl-cli secrets syncs workload-identities create -f source.json`.
For Azure, the request sets `provider: "azure"`, `azure_tenant_id`, the Entra
application `client_id`, and an allowed Key Vault `target_scope` such as
`https://vault.azure.net/.default`. It also binds the exact OIDC `audience` and
`subject`, `target_id`, allowed remote-key prefixes, `workload_proof_ref`, and a
JWT/JWKS `trust_source_id`. Those routing fields are stored under PostgreSQL RLS;
proof bytes and minted bearer tokens are never stored in the source row, event, job,
or API response.

Every dynamic-provider and sync-target HTTP endpoint must use HTTPS in production.
`allow_private_endpoint` grants a named private destination; it never grants plaintext.
Local emulators may set `allow_insecure_loopback: true`, but only beside an `http://`
endpoint whose host is exactly `localhost`, an address in `127.0.0.0/8`, or `::1`.
The runtime client resolves and dials loopback only, so changing DNS or adding a private
CIDR cannot stretch this development switch to a LAN, VPC, metadata service, or public
host.

Provider-native repository webhooks are configured under `secrets.scan_webhooks`: each
entry has an `id` (one path segment; the hook's URL is
`/api/v1/secrets/scans/hooks/{id}`), the `tenant_id` whose scans it queues,
`provider` (`github`, `gitlab` or `bitbucket`, OD-3), and `secret_ref` (`file:` or
`secret://`) holding the hook's secret: the webhook secret GitHub or Bitbucket signs
deliveries with, or for GitLab the hook's signing token (`whsec_…`) or, for a hook
without one, its secret token. For private repositories (OD-1),
`clone_credential_ref` (`file:` or `secret://`) holds the operator-owned access token a pushed
repository's https clone authenticates with. `clone_origin` is required with it and
pins the exact canonical HTTPS origin, such as `https://git.example.com`, allowed to
receive that token; a signed push with a different clone host is refused.
`clone_credential_username` is the user
it clones as (default `x-access-token`, `oauth2` or `x-token-auth` by provider). Startup
refuses a duplicate id, a provider other than github, gitlab or bitbucket, an invalid
reference, an absent or malformed `clone_origin` for a clone credential, or a
`clone_credential_username` without a `clone_credential_ref`.
An operator may set `clone_private_egress_cidrs` beside an exact `clone_origin`
for a signed hook that clones from a private HTTPS host. These CIDRs come from
operator configuration, and the worker checks them again for each run. The
normalized webhook instead uses the deployment-wide ceiling above plus the
caller permission. Git refuses redirects and proxies, and its DNS pin is
recomputed before each network fetch.

Leaked-secret validity checks (P14) are configured under `secrets.validity_checks`:
`enabled` turns them on; `providers` names the providers whose checks run (`aws`,
alone when empty, and since P14-L1 `github`, `gitlab`, `slack`, `azure` and `gcp`);
`endpoints` maps a provider to the HTTPS base URL its check calls (defaults
`https://sts.amazonaws.com`, `https://api.github.com`, `https://gitlab.com`,
`https://slack.com`, `https://login.microsoftonline.com` and
`https://oauth2.googleapis.com`; a GitHub Enterprise Server's `https://host/api/v3` or a
self-managed GitLab's root instead); `allowlist` lists every destination a check may
call as `https://host[:port]` (empty declares the default of each provider whose checks
run); `rates` maps a provider to checks per second (default 5, at most 100). Startup
refuses an unknown or repeated provider, a non-HTTPS endpoint or allowlist entry, and a
rate out of range. A check whose endpoint is not in the allowlist is refused before it
is sent.

Machine-auth methods beyond the HMAC token are configured in the JSON/YAML config
file under `secrets.machine_auth`. Each entry names one method: `kubernetes`,
`aws-iam`, `gcp`, `azure`, `oidc`, or `jwt`. JWT-family methods require
`audience` plus `jwks_file` or `jwks_json`, and must set either `tenant_claim`
(credential-bound tenancy) or `tenant_id` (tenant-pinned config). AWS IAM must set
`tenant_id`, `server_id`, and `allowed_accounts` or `allowed_arns` because STS does not carry a
trstctl tenant claim. Choose a different `server_id` for each tenant method, such as
its stable DNS name plus tenant ID; duplicate values across tenants fail startup.
An AWS workload sets `X-Trstctl-AWS-IAM-Server-ID` to that
exact value **before** signing its STS `GetCallerIdentity` request and includes
the header in SigV4 `SignedHeaders`. A request signed for EKS, Vault, or another
trstctl deployment cannot log in. Each signed proof logs in once, including
across replicas and restarts; sign a fresh request for another login. The
`X-Amz-Date` and, for presigned requests, `X-Amz-Expires` must be current.
Every method must also choose exactly one permission source:
non-empty static `scopes`, or—for OIDC/generic JWT only—one signed
`scopes_claim`. Static scopes cannot be widened by a credential's generic `scope`
or `scopes` claim. Empty, duplicate, missing, or ambiguous scope configuration
fails startup instead of producing an inert or over-privileged session.
Set `issuer` for `oidc`, `jwt` and `kubernetes`; the verifier requires an exact
match to the signed token's `iss`. Set non-empty `allowed_projects` for `gcp`
even when `issuer` is pinned: Google's issuer and JWKS cover every project, so
the signed `google.compute_engine.project_id` must also match this list. For
`azure`, set `allowed_azure_tenants` to the Entra tenant IDs accepted by this
method, or pin `issuer` to a tenant-specific URL such as
`https://login.microsoftonline.com/<tenant-id>/v2.0`; the verifier then requires
the signed `tid` to match that issuer tenant. A shared `common`, `organizations`
or `consumers` issuer does not bind a tenant. Missing bindings fail startup and
the verifiers refuse issuerless or unbound methods even if constructed directly.
For a given tenant, each method name must resolve to one configuration. Two
entries with the same name are valid only when both have different fixed
`tenant_id` values. A tenant-claim entry applies across tenants and cannot
share its method name with another entry, so the login preview and exchange
always use the same verifier and permission source.
An `oidc`, `jwt`, `kubernetes`, `gcp` or `azure` login token, and an AWS IAM signed
request, is single-use: trstctl
records each accepted token (a digest of its issuer and `jti`, or of the whole token
when it has no `jti`, never the token) until it expires, and refuses the same token
again on any replica or after a restart. The record is taken only after every other
check passes, so a token refused for another reason never uses up a valid one. Those
platforms hand a workload the same token until they rotate it, so a client that logs in
more than once per rotation needs a fresh token each time — or, for a `kubernetes`,
`gcp` or `azure` method only, set `allow_token_reuse: true` and the same token logs in
again until it expires (A238-L8). The CSI secrets driver needs it: it presents the
kubelet's projected token until the kubelet rotates it. Reuse lets anyone who copies
such a token log in with it until it expires, so leave it off for every other method.
`exchange_uses` (M4-L4; 1 to 10, every method but `aws-iam`; unset means 1) is the same
choice for the token exchange (`POST /oauth2/token`): one subject token may make that
many exchanges before it expires. Login and exchange uses of a token share its record.
Each tenant holds at most `secrets.machine_auth_single_use_limit` live single-use records
(M4-L2; default 100,000, at most 10,000,000), shared by machine logins and the token
exchange. A token that would be one more is refused with 429 and a `Retry-After` until
the tenant's oldest record expires; it is not used up and works once there is room. A
replayed token is still refused as a replay. Each check counts the tenant's live records
up to the limit, and logins arriving at the same moment may each pass it, so the limit
can be exceeded by the logins in flight.

For `oidc` and `jwt`, `bound_subjects` (patterns for the subject claim) and `bound_claims`
(claim name to a list of values or patterns; all claims must match) say which workloads
of the issuer may log in and exchange tokens. An issuer that many customers share needs
one of them. See [Secrets](features/secrets.md#name-which-workloads-of-an-issuer-may-log-in).

For token exchange, a verified `kubernetes` method maps a service account to
`spiffe://<trust-domain>/ns/<namespace>/sa/<name>`. Other verified methods map
their principals under `/machine/<method>/`. If an `oidc` or `jwt` method and a
`kubernetes` method apply to the same tenant, set a non-empty
`principal_prefix` on the `oidc` or `jwt` method. Config validation rejects an
overlapping method without that prefix, including methods that use a tenant
claim and therefore apply to every tenant.
If an existing non-Kubernetes method issued a service-account-shaped subject,
its exchanged SPIFFE ID now uses `/machine/<method>/`; update relying-party
allow rules that named its old subject before rolling out the change.

Treat the credential-store KEK as the root that also protects the signer's sealed
audit-evidence handle: **protect it and back it up** (a lost KEK means sealed
credentials and software-backed signer keys cannot be opened) with the same care
described in the [disaster-recovery runbook](disaster-recovery.md). The
credential-store KEK is a local key file until a
[rotation](#rotating-the-deployment-kek) moves it under an operator wrapper; the
file still seals the signer's key store afterwards. Do not confuse it with Helm
`externalKMS`, which applies to the signer's CA key-store DEK wrapping described in
[Signer topology and CA custody](#signer-topology-and-ca-custody).
On reload, local KEK, auth-secret, and session-secret files are accepted only if
they are regular files, not symlinks, owned by the process user with
`0600`-or-stricter permissions or mounted as root-owned Kubernetes Secret files
readable by the pod's `fsGroup`, and all parent directories reject group/world
writes. Unsafe restored files fail startup instead of silently weakening key
custody.

## Backup

Event-log backups (`trstctl --backup`) are always integrity-protected (a SHA-256
trailer, plus an HMAC domain-derived from `TRSTCTL_SECRETS_KEK_FILE` when the
deployment KEK exists). They require the live deployment's external PostgreSQL DSN as well
as external NATS: PostgreSQL holds a shared history-generation barrier for the
complete export, preventing a concurrent privacy rewrite from changing which
JetStream generation is authoritative mid-backup. A **full** backup
(`trstctl --full-backup-dir`) additionally captures operational secrets — the
signer authorization secret and the sealed signer key store (including the
audit-evidence key) — so
production full backups require an operator-held encryption key.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE` | unset | Raw key-material file (32 random bytes, for example `head -c 32 /dev/urandom`, never itself copied into the backup; a new full backup refuses a file shorter than 32 bytes, while a restore still reads the shorter key an older backup used) used to AES-256-GCM-encrypt every sensitive full-backup artifact. Required for `--full-backup-dir` unless the override below is set. |
| `TRSTCTL_BACKUP_ALLOW_UNENCRYPTED` | `false` | Break-glass override that permits an unencrypted full backup for a lab/export case. The choice is recorded in the backup manifest so an auditor can see the locked box was not used. |
| `TRSTCTL_BACKUP_RESTORE_CARRY_UNCERTAIN` | `true` | `backup.restore_carry_uncertain` (also `--full-restore-carry-uncertain`): a full restore brings back a backup that holds deliveries whose outcome was unknown when it was taken. Their uncertainty marker stays (blocking offboarding, suspension, erasure and an in-place restore) until a tenant administrator reviews and releases it under `/api/v1/uncertain-deliveries`. `false` refuses such a backup before anything is written. |
| `TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` | unset | `backup.signer_key_store_dir` (set it for `--full-backup-dir` and `--full-restore-dir`): the directory that an external signer runs with as `--keystore`. The backup reads the signer's keys there (the process needs read access, and write access for a restore), and also captures the sealed control plane key from `TRSTCTL_SIGNER_KEY_STORE_DIR`. Unset means `TRSTCTL_SIGNER_KEY_STORE_DIR` is the signer's own directory, as with a child signer. |
| `TRSTCTL_BACKUP_DIRECTORY` | unset | Full-backup directory the served integrity check and scheduled full-set restore drill read. Empty means the control plane reports backup automation as externally managed. |
| `TRSTCTL_BACKUP_DRILL_INTERVAL` | `24h` | Scheduled full restore cadence. `0` explicitly disables scheduling; malformed durations fail startup. Equivalent config key: `backup.drill_interval`. |
| `TRSTCTL_BACKUP_DRILL_RPO` | `24h` | Largest measured backup age accepted without an objective-breach alert. Equivalent config key: `backup.drill_rpo`. |
| `TRSTCTL_BACKUP_DRILL_RTO` | `1h` | Largest isolated-target restore duration accepted without an objective-breach alert. This is a floor for a real incident, not an RTO promise. Equivalent config key: `backup.drill_rto`. |

See the [disaster-recovery runbook](disaster-recovery.md) for the full backup/restore
procedure, including what each artifact covers and how to restore a signer host.
Every scheduled result is signed by the isolated `audit-export` signer handle,
appended to tenant-isolated history, and available through
`trstctl-cli platform dr-posture`. Failed, skipped, and objective-breaching results
create an idempotent `notification.restore_drill` intent in the same PostgreSQL
transaction as that history row.

## Object store

An S3-compatible object store (AWS S3, MinIO, or another service that speaks
the S3 API) for durable artifacts: signed audit archive segments and scheduled
report and evidence-pack artifacts when `audit.archive_object_store` is set, and
full backup sets copied with `trstctl --full-backup-upload` and fetched back with
`--full-backup-download` ([disaster recovery](disaster-recovery.md#keep-a-copy-in-the-object-store)). The
control plane opens it at startup without a network call; `trstctl doctor`
proves its tenant-prefix confinement with the OBJ probes
([doctor runbook](operations/doctor.md)).
Objects are created, never replaced: every write is conditional
(`If-None-Match: *`) and carries its SHA-256 for the store to verify, and every
read is checked against that digest. Each tenant's objects live under its own
prefix (`tenant/<tenant-id>/`, or `silo/<tenant-id>/` for a tenant the Provider
isolates), beneath the optional deployment prefix.

| Variable | Config key | Default | Meaning |
| --- | --- | --- | --- |
| `TRSTCTL_OBJECT_STORE_ENDPOINT` | `object_store.endpoint` | — | Base URL, a bare `https://host[:port]` such as `https://s3.us-east-1.amazonaws.com` or `https://minio.internal:9000`. Plain `http` is accepted only for a loopback host with the opt-in below. Setting any object-store field requires the endpoint, bucket, access key ID and secret file. |
| `TRSTCTL_OBJECT_STORE_REGION` | `object_store.region` | `us-east-1` | Signing region. MinIO accepts the default. |
| `TRSTCTL_OBJECT_STORE_BUCKET` | `object_store.bucket` | — | Bucket name. Create it before pointing trstctl at it; trstctl never creates or reconfigures buckets. |
| `TRSTCTL_OBJECT_STORE_PREFIX` | `object_store.prefix` | — | Optional deployment root every object is stored under, so several deployments can share a bucket. |
| `TRSTCTL_OBJECT_STORE_PATH_STYLE` | `object_store.path_style` | `false` | Address `<endpoint>/<bucket>/<key>`; MinIO and most S3-compatible stores need it. |
| `TRSTCTL_OBJECT_STORE_ACCESS_KEY_ID` | `object_store.access_key_id` | — | Access key ID. |
| `TRSTCTL_OBJECT_STORE_SECRET_ACCESS_KEY_FILE` | `object_store.secret_access_key_file` | — | Private file (mode `0600`, safe parent directories) holding the secret access key. It is read once into locked memory; the secret is never accepted inline. |
| `TRSTCTL_OBJECT_STORE_SESSION_TOKEN_FILE` | `object_store.session_token_file` | — | Optional private file with a session token for temporary credentials. |
| `TRSTCTL_OBJECT_STORE_CA_FILE` | `object_store.ca_file` | — | PEM CA bundle that replaces the system roots for this endpoint (a private MinIO). The runtime distrust list still applies. |
| `TRSTCTL_OBJECT_STORE_ALLOW_INSECURE_LOOPBACK` | `object_store.allow_insecure_loopback` | `false` | Permit a plain-`http` loopback endpoint (local labs and tests). |
| `TRSTCTL_OBJECT_STORE_TIMEOUT` | `object_store.timeout` | `30s` | Deadline for one call that moves no payload, between `1s` and `10m`; a call that moves an object gets one more second per MiB. |
| `TRSTCTL_OBJECT_STORE_MAX_IN_FLIGHT` | `object_store.max_in_flight` | `8` | Concurrent calls per process, at most `64`. A call over the bound is refused at once instead of queued, so a slow store cannot hold the workers that read from it. |
| `TRSTCTL_OBJECT_STORE_OBJECT_LOCK_MODE` | `object_store.object_lock_mode` | — | `GOVERNANCE` or `COMPLIANCE`. With `object_lock_retention`, every object trstctl writes (audit archive segments, report artifacts, backup sets) carries S3 Object Lock retention in that mode. The bucket must have Object Lock enabled when it is created; `trstctl doctor` checks it (OBJ-LOCK). Off by default. |
| `TRSTCTL_OBJECT_STORE_OBJECT_LOCK_RETENTION` | `object_store.object_lock_retention` | — | How long after it is written an object cannot be deleted, a Go duration of at least `24h` (e.g. `61320h` for seven years). Set with `object_lock_mode`. The report retention leaves a report this lock protects and removes every version of it once the lock has ended. |

The client sends requests only to the configured origin and follows no
redirects. The endpoint may be on a private network; it does not pass through
the SSRF guard that tenant-supplied URLs do. Credentials are the static access
key above; instance roles and other SDK credential chains are not read. A single
object holds at most 5 GiB (no multipart upload).

## License

trstctl ships as a single binary. [Install, renew and move a license](license-lifecycle.md)
says what to do, step by step.

<!-- edition-ledger:begin enterprise-features -->
Enterprise features are FIPS artifact posture, HA support, BYOK, governance, tenant SAML/LDAP/SCIM (Enterprise SSO), audit anchoring, retention and compliance packaging, search across session recordings, cases for privileged access, recurring access reviews, central policy for several installations and Keys in an appliance's HSM.
<!-- edition-ledger:end enterprise-features -->

Paid features unlock through an offline, no-phone-home license check: the
file is verified locally against public keys baked into the binary at release time.
No configured file means the Free edition; a corrupt or untrusted file fails startup
loudly; an expired file still loads and walks a grace ladder so licensed read paths
stay observable.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_LICENSE_FILE` | unset (Free edition) | Path to the signed license file (Ed25519-verified offline, the AN-9 attach seam). |
| `TRSTCTL_LICENSE_ENVIRONMENT` | unset | Optional: `production` or `non_production`, the environment the operator expects. The license slot that names this installation decides; a stated value that disagrees fails startup. Requires `TRSTCTL_LICENSE_FILE`. |
| `TRSTCTL_LICENSE_DEPLOYMENT_ID` | retired | Startup refuses it. A license names the installation ID the control plane minted at its first start; `trstctl license install-id` prints it. |

The installation ID is not a secret and does not phone home. It is a random
value kept in the database and bound by the vendor's Ed25519 signature, so a
copied license file fails startup on any other installation. The license
clock never reads earlier than the latest time the installation recorded
seeing. See
[Editions](editions.md#signed-deployment-environment-entitlement) for the claim
shape and [Editions](editions.md#commercial-posture) for what is
included.

The related `TRSTCTL_PCAS_*` variable surface (settings covering delegation,
recovery, federation, KEM, checkpoints, monitors, and retirement for
patent-covered credential algorithm succession) is off by default. PCAS is part
of the core build and does not require an Enterprise or Provider license. The
[PCAS operations](runbooks/pcas-operations.md) runbook documents first use and
the checkpoint worker's exact startup settings. Other optional PCAS workers
require configured trust and custody inputs before a positive operator journey.
Delegation scope commands use the isolated signer transport and its persistent
keystore. The old `pcas.delegation` block and
`TRSTCTL_PCAS_DELEGATION_*` control-plane settings are rejected with a migration
hint because they never configured the separate signer. The
[PCAS operations](runbooks/pcas-operations.md#delegation-scopes-and-signer-floor)
runbook shows queued commands, signer-confirmed readback, and how to handle
older unconfirmed rows.

## Conditional managed-key adapters (six served providers)

<!-- edition-ledger:begin paid-byok -->
> **Needs an Enterprise license:** BYOK (`byok`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, keys that are already in an HSM or a KMS keep signing, renewing and revoking, and no new one is made there.
<!-- edition-ledger:end paid-byok -->

The managed-key lifecycle is off by default and requires an Enterprise license plus
startup configuration. AWS KMS, Azure Key Vault / Managed HSM, GCP Cloud KMS,
PKCS#11, TPM 2.0, and YubiHSM 2 are all required/census-served through the shipped
cgo HSM signer artifact. “Conditional” means the route is inert until the operator
selects and provisions a provider; it no longer means library-only. The control
plane records a tenant event and PostgreSQL outbox command, while the isolated signer
constructs the provider and performs the private operation. The control-plane process
never receives provider credentials.

The **Certificate authorities → Key custody** console reads
`GET /api/v1/managed-keys/custody` to show this startup configuration as a secret-free
plan. It names environment variables and signer-only file-reference requirements for
all six providers; it does not accept their values. After startup configuration is
applied and the control plane and isolated signer are restarted, the console calls
`POST /api/v1/managed-keys/preview`. That request is effect-free: it writes no event or
projection and makes no provider call. Generation stays locked until the preview
confirms the selected provider is one the deployment runs (and, for a pinned tenant,
its pin), the lifecycle is attached, and the exact plan is ready.

### Several providers at once

A deployment can run several providers together, for example a PKCS#11 HSM for one
tenant and AWS KMS for another. List them in `managed_keys.providers`
(`TRSTCTL_MANAGED_KEYS_PROVIDERS=pkcs11,aws`) and configure each one's block;
`managed_keys.provider` stays the default. The isolated signer builds every listed
provider at startup and records each key's provider in its journal. A key is created
under the provider its generate request names. `managed_keys.tenant_providers` pins a
tenant to one provider (`TRSTCTL_MANAGED_KEYS_TENANT_PROVIDERS=<tenant-id>:pkcs11,...`):
that tenant's preview and generate accept only its pin, and the console starts on it.
Every key reports its provider in the response and the inventory. Rotate, revoke,
zeroize and verify-custody find the key's provider from its handle, or take
`provider` in the request when the same handle exists under two providers. An
external signer's `--managed-keys-config` lists the same providers.

```yaml
managed_keys:
  enabled: true
  provider: pkcs11
  providers: [pkcs11, aws]
  tenant_providers:
    - {tenant_id: 11111111-1111-4111-8111-111111111111, provider: pkcs11}
    - {tenant_id: 22222222-2222-4222-8222-222222222222, provider: aws}
  pkcs11: {module_path: /usr/lib/softhsm/libsofthsm2.so, token_label: trstctl, user_pin_file: /run/secrets/pkcs11-pin}
  aws: {region: us-east-1, access_key_id: AKIA..., secret_access_key_file: /run/secrets/aws-kms-secret}
```

### Keys per tenant

A device holds few keys and every tenant on a shared deployment draws from the same
device: a TPM offers a few dozen persistent handles and a YubiHSM 2 holds 256
objects. So one tenant may hold a limited number of managed keys under each
provider. Without a setting the limit is 4 on `tpm2`, 16 on `yubihsm2`, 32 on
`pkcs11` and 100 on each cloud provider. `managed_keys.tenant_key_limits` changes it
per provider (`TRSTCTL_MANAGED_KEYS_TENANT_KEY_LIMITS=tpm2:2,pkcs11:64`), from 1 to
100000.

A new key counts from the moment its generation is accepted. Rotation needs
one free slot because the provider retains the old key and creates a successor.
Superseded and revoked keys still count. Failed generations and rotations normally count
for one hour to slow repeated allocations. A queued request or an unconfirmed
cloud deletion still holds its slot after that hour.

AWS KMS and Google Cloud KMS use a reservation in the signer journal before
sending the create request. A lost response or an unreadable key keeps the
operation queued and the slot reserved. Read the operation's status URL.
Replaying the original idempotency key returns the original receipt. Keep the journal, AWS account, region and endpoint or Google project,
key ring and endpoint unchanged across restarts. The signer checks the
configured location. It cannot infer the AWS account from a regional endpoint
when credentials change.

#### Check an unconfirmed cloud key

A lost reply can mean the provider created the key. Keep the operation ID
from the accepted request. Do not submit a fresh request or change the
signer journal. The original worker can look up the same object again.

1. With `keys:read`, run `trstctl-cli managed-keys operation <operation-id>`
   or GET the receipt's `status_url`. A normal wait shows `queued`. When
   the signer cannot confirm creation after its retries, the status stays
   `queued` and `next_action` gives search values. With `lifecycle:read` and
   `keys:read`, open **Operations** or
   `GET /api/v1/operations/ledger/managed_key_operation:<operation-id>`.
   The outcome reads **Uncertain**. These search values do not prove a
   key exists. During rotation, `key_id` names the original key.
2. With `audit:read`, follow `audit_url` on this control plane. Otherwise,
   give the operation ID to an audit reader. Match the tenant, operation,
   action and algorithm in `managed_key.command.requested`. Expect no final
   event until the outcome is known. An empty search cannot prove absence.
3. Ask a provider administrator to check the original account and audit
   history. For AWS KMS, search the original region for the exact
   `trstctl-managed-key-operation` tag in `next_action`. Check `trstctl-tenant`
   and the expected alias against the original creation record. Follow the
   [AWS alias recovery procedure](features/issuance-and-cas.md#restore-an-aws-key-alias)
   for a missing alias. For Google Cloud KMS, append the reported
   `cryptoKeys/…/cryptoKeyVersions/1` path to the original project, location
   and key ring. Check the parent key's `trstctl-tenant` label, the version,
   its public key and algorithm. A matching name alone cannot establish ownership.
4. Restore read access to that location and check the same operation again.
   On `completed`, match `result_key_id` against provider inventory. On
   `failed`, follow the returned recovery guidance. If records conflict or
   no key can be found, preserve the reservation and escalate with the
   operation ID and provider evidence. An inconclusive request can remain
   queued indefinitely. The signer will not repeat a dispatched create.
   Do not delete a suspected key or edit the database or journal.

#### Check a rejected cloud key

When AWS KMS or Google Cloud KMS returns a new key but the first signing
challenge fails, the signer records the allocated key before requesting
cleanup. It never activates that key. A failed rotation leaves the source
key unchanged. Check the `managed_key.command.failed` audit event for the
operation ID, provider and `deletion_pending` flag. Read its error to tell
a pending deletion from an unconfirmed cleanup request. In the latter case,
the provider might still have an enabled key. The signer will not send a
second destructive request on replay.

Ask the provider administrator to check the AWS operation and tenant tags
or the Google key name and tenant label against the provider audit trail. Check the key or version
state and deletion schedule directly. Preserve evidence of any remaining
cleanup and final destruction alongside the original operation. Keep the
signer journal and database intact. Provider deletion does not automatically
return a slot. For Azure-specific recovery, see the Key Vault instructions
below.

At the limit, both `POST /api/v1/managed-keys` and an approved
`POST /api/v1/managed-keys/rotate` return `409`. The approval remains unused.
A confirmed local zeroization frees a slot. To increase capacity, raise the limit
on both the control plane and signer and restart them. An external signer's
`--managed-keys-config` carries the same `tenant_key_limits`. The isolated signer
checks its own journal before asking a device to allocate a key.

The providers are read at startup; adding or removing one needs a restart of the
control plane and the signer. A key under a provider the deployment no longer runs
stays in the inventory but cannot be changed until that provider returns.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_MANAGED_KEYS_ENABLED` | `false` | Enterprise. Enables licensed managed-key event/outbox assembly. When false, the routes fail closed; no provider is constructed. |
| `TRSTCTL_MANAGED_KEYS_PROVIDER` | `aws` | Enterprise. Default custody provider: `aws`, `azure-key-vault`, `gcp-kms`, `pkcs11`, `tpm2`, or `yubihsm2`; a key goes to it when the request does not name one. Selection is startup-static ordinary interface injection, not a runtime plugin engine. |
| `TRSTCTL_MANAGED_KEYS_PROVIDERS` | the provider above | Enterprise. Comma-separated providers the deployment runs at once; each one's settings below are required. |
| `TRSTCTL_MANAGED_KEYS_TENANT_PROVIDERS` | unset | Enterprise. Comma-separated `<tenant-id>:<provider>` pins; a pinned tenant's keys go only to its provider. The tenant ID must be the canonical lowercase hyphenated UUID; any other spelling is refused at startup because it would pin nobody. |
| `TRSTCTL_MANAGED_KEYS_TENANT_KEY_LIMITS` | `tpm2:4`, `yubihsm2:16`, `pkcs11:32`, cloud providers `100` | Enterprise. Comma-separated `<provider>:<limit>` pairs: how many managed keys one tenant may hold under that provider (1 to 100000). |
| `TRSTCTL_MANAGED_KEYS_AWS_REGION` | unset | Enterprise. AWS region for KMS, for example `us-east-1`. Required when enabled. |
| `TRSTCTL_MANAGED_KEYS_AWS_ENDPOINT` | unset | Enterprise. Optional absolute HTTPS endpoint override, used for VPC endpoints or partitions. Leave unset for regional AWS KMS. |
| `TRSTCTL_MANAGED_KEYS_AWS_ALLOW_INSECURE_LOOPBACK` | `false` | Enterprise. Development-only plaintext opt-in. It is accepted only when the AWS endpoint is `http://localhost`, `http://127.0.0.0/8`, or `http://[::1]`; resolved non-loopback addresses still fail at dial time. |
| `TRSTCTL_MANAGED_KEYS_AWS_ACCESS_KEY_ID` | unset | Enterprise. AWS access key id. Required for the current served AWS KMS backend. |
| `TRSTCTL_MANAGED_KEYS_AWS_SECRET_ACCESS_KEY` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use the file variant. |
| `TRSTCTL_MANAGED_KEYS_AWS_SECRET_ACCESS_KEY_FILE` | unset | Enterprise. File containing the AWS secret access key. Startup reads it, constructs the backend, and wipes the temporary file buffer. |
| `TRSTCTL_MANAGED_KEYS_AWS_SESSION_TOKEN` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use the optional file variant. |
| `TRSTCTL_MANAGED_KEYS_AWS_SESSION_TOKEN_FILE` | unset | Enterprise. Optional file containing the temporary session token. |
| `TRSTCTL_MANAGED_KEYS_AWS_PRIVATE_EGRESS_CIDRS` | unset | Enterprise. Comma-separated private CIDRs explicitly granted to an AWS private/VPC endpoint. Metadata and link-local destinations remain blocked. |
| `TRSTCTL_MANAGED_KEYS_AZURE_VAULT_URL` | unset | Enterprise. Azure Key Vault or Managed HSM vault URL, for example `https://trstctl-prod.managedhsm.azure.net`. Required when provider is `azure-key-vault`. |
| `TRSTCTL_MANAGED_KEYS_AZURE_ENDPOINT` | unset | Enterprise. Optional absolute HTTPS endpoint override for private endpoints. Leave unset for the vault URL. |
| `TRSTCTL_MANAGED_KEYS_AZURE_ALLOW_INSECURE_LOOPBACK` | `false` | Enterprise. Development-only plaintext opt-in restricted to a loopback `vault_url` or endpoint; it cannot authorize private-network or public HTTP. |
| `TRSTCTL_MANAGED_KEYS_AZURE_BEARER_TOKEN` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use the file variant. |
| `TRSTCTL_MANAGED_KEYS_AZURE_BEARER_TOKEN_FILE` | unset | Enterprise. File containing the Azure bearer token. Startup reads it, constructs the backend, and wipes the temporary file buffer. Omit it when the signer uses workload identity. |
| `TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_TENANT_ID` | unset | Enterprise. Entra tenant UUID for workload identity (`managed_keys.azure.workload_identity.tenant_id`). With the client ID and federated token file it replaces the bearer token: the signer exchanges the platform's projected token for short-lived Entra tokens itself, reusing each until shortly before it expires, and exchanges once as it starts so `/readyz` names a provider that cannot authenticate (A169-L2); when the platform rotates the token file, the next request exchanges the rotated token at once rather than reusing the access token minted from the old one (A169-L3). Exactly one of the bearer token (or its file) and workload identity may be set. |
| `TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_CLIENT_ID` | unset | Enterprise. Entra application (client) UUID whose federated credential trusts the platform's token. |
| `TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_FEDERATED_TOKEN_FILE` | unset | Enterprise. Projected token the platform rotates, for example a Kubernetes service-account token at `/var/run/secrets/azure/tokens/azure-identity-token`. Re-read at each exchange; trstctl creates no assertion of its own. |
| `TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_AUTHORITY_HOST` | `https://login.microsoftonline.com` | Enterprise. Entra authority for sovereign clouds. |
| `TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_SCOPE` | from the vault URL | Enterprise. Token scope; defaults to `https://managedhsm.azure.net/.default` for a Managed HSM pool and `https://vault.azure.net/.default` otherwise. |
| `TRSTCTL_MANAGED_KEYS_AZURE_PRIVATE_EGRESS_CIDRS` | unset | Enterprise. Comma-separated private CIDRs explicitly granted to an Azure private endpoint. Metadata and link-local destinations remain blocked. |
| `TRSTCTL_MANAGED_KEYS_GCP_PARENT` | unset | Enterprise. GCP Cloud KMS key-ring resource, for example `projects/P/locations/L/keyRings/R`. Required when provider is `gcp-kms`. |
| `TRSTCTL_MANAGED_KEYS_GCP_ENDPOINT` | unset | Enterprise. Optional absolute HTTPS endpoint override for private service endpoints. Leave unset for `https://cloudkms.googleapis.com/v1`. |
| `TRSTCTL_MANAGED_KEYS_GCP_ALLOW_INSECURE_LOOPBACK` | `false` | Enterprise. Development-only plaintext opt-in restricted to an HTTP loopback endpoint; it cannot authorize private-network or public HTTP. |
| `TRSTCTL_MANAGED_KEYS_GCP_BEARER_TOKEN` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use the file variant. |
| `TRSTCTL_MANAGED_KEYS_GCP_BEARER_TOKEN_FILE` | unset | Enterprise. File containing the GCP bearer token. Startup reads it, constructs the backend, and wipes the temporary file buffer. |
| `TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_AUDIENCE` | unset | Enterprise. Workload identity pool provider for workload identity (`managed_keys.gcp.workload_identity.audience`), `//iam.googleapis.com/projects/N/locations/global/workloadIdentityPools/POOL/providers/PROVIDER`. With the subject token file it replaces the bearer token: the signer exchanges the platform's projected OIDC token at GCP Security Token Service for short-lived access tokens itself, reusing each until shortly before it expires, and exchanges once as it starts so `/readyz` names a provider that cannot authenticate (A169-L2); when the platform rotates the token file, the next request exchanges the rotated token at once rather than reusing the access token minted from the old one (A169-L3). Exactly one of the bearer token (or its file) and workload identity may be set. |
| `TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_SUBJECT_TOKEN_FILE` | unset | Enterprise. Projected OIDC token the platform rotates, for example a Kubernetes service-account token whose audience the pool provider accepts. Re-read at each exchange; trstctl creates no assertion of its own. |
| `TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_SERVICE_ACCOUNT` | unset | Enterprise. Optional service account email to impersonate through IAM Credentials, so Cloud KMS sees that account; without it the federated token is used directly. |
| `TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_STS_ENDPOINT` | `https://sts.googleapis.com/v1/token` | Enterprise. Security Token Service endpoint (a private service endpoint). |
| `TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_IMPERSONATION_ENDPOINT` | IAM Credentials `generateAccessToken` for the service account | Enterprise. Impersonation endpoint override; needs a service account. |
| `TRSTCTL_MANAGED_KEYS_GCP_PRIVATE_EGRESS_CIDRS` | unset | Enterprise. Comma-separated private CIDRs explicitly granted to a GCP private service endpoint. Metadata and link-local destinations remain blocked. |
| `TRSTCTL_MANAGED_KEYS_PKCS11_MODULE_PATH` | unset | Enterprise. Native PKCS#11 module path, for example `libsofthsm2.so`, nShield `cknfast`, or Luna `Cryptoki`. Required when provider is `pkcs11`. |
| `TRSTCTL_MANAGED_KEYS_PKCS11_TOKEN_LABEL` | unset | Enterprise. Initialized token label to log in to. Required when provider is `pkcs11`. |
| `TRSTCTL_MANAGED_KEYS_PKCS11_USER_PIN` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use the file variant. |
| `TRSTCTL_MANAGED_KEYS_PKCS11_USER_PIN_FILE` | unset | Enterprise. File containing the PKCS#11 user PIN. Startup reads it, constructs the backend, and wipes the temporary file buffer. |
| `TRSTCTL_MANAGED_KEYS_PKCS11_KEY_LABEL_PREFIX` | `trstctl-pkcs11` | Enterprise. Label prefix for generated token objects. |
| `TRSTCTL_MANAGED_KEYS_TPM2_PATH` | unset | Enterprise. Linux TPM device (for example `/dev/tpmrm0`) or swtpm Unix socket. Required for `tpm2`. |
| `TRSTCTL_MANAGED_KEYS_TPM2_OWNER_AUTH` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use `OWNER_AUTH_FILE` when hierarchy auth is required. |
| `TRSTCTL_MANAGED_KEYS_TPM2_OWNER_AUTH_FILE` | unset | Enterprise. Optional file containing TPM owner-hierarchy authorization. |
| `TRSTCTL_MANAGED_KEYS_TPM2_KEY_AUTH` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use `KEY_AUTH_FILE`. |
| `TRSTCTL_MANAGED_KEYS_TPM2_KEY_AUTH_FILE` | unset | Enterprise. Optional file containing authorization assigned to generated signing objects. |
| `TRSTCTL_MANAGED_KEYS_TPM2_PERSISTENT_HANDLE_BASE` | `0x81010000` | Enterprise. First signer-owned persistent handle. The first 256 handles remain the legacy fresh-key bank; operation-aware keys deterministically probe the remaining persistent range and carry the full durable-operation digest in immutable `TPM Public.AuthPolicy`. Foreign occupied handles are skipped, never adopted or overwritten. |
| `TRSTCTL_MANAGED_KEYS_YUBIHSM2_MODULE_PATH` | unset | Enterprise. Path to Yubico's `yubihsm_pkcs11` module. Required for `yubihsm2`. |
| `TRSTCTL_MANAGED_KEYS_YUBIHSM2_TOKEN_LABEL` | unset | Enterprise. Token/connector label selected through the vendor PKCS#11 ABI. |
| `TRSTCTL_MANAGED_KEYS_YUBIHSM2_USER_PIN` | unset | Enterprise. Inline compatibility input. The isolated child-signer path rejects it; use the file variant. |
| `TRSTCTL_MANAGED_KEYS_YUBIHSM2_USER_PIN_FILE` | unset | Enterprise. File containing the YubiHSM authentication value/PIN. |
| `TRSTCTL_MANAGED_KEYS_YUBIHSM2_KEY_LABEL_PREFIX` | `trstctl-pkcs11` | Enterprise. Label prefix for generated YubiHSM signing objects. |

| Provider | Shipped binding | Required proof substrate |
| --- | --- | --- |
| `aws` | AWS SDK v2 asymmetric KMS | Faithful SigV4 KMS emulator |
| `azure-key-vault` | Azure Keys/Managed HSM data plane | Local HTTP tests with software keys. Live vault and hardware behavior need separate validation. |
| `gcp-kms` | GCP Cloud KMS REST data plane | Faithful resource/digest emulator |
| `pkcs11` | Native cgo PKCS#11 module | SoftHSM plus independent `pkcs11-tool` readback |
| `tpm2` | `google/go-tpm` persistent object driver | swtpm plus independent `tpm2-tools` readback |
| `yubihsm2` | Yubico PKCS#11 connector ABI | SoftHSM-backed vendor-ABI emulator |

Development-only LocalStack shape (not conformance or shipped-runtime proof):

```bash
export TRSTCTL_MANAGED_KEYS_ENABLED=true
export TRSTCTL_MANAGED_KEYS_PROVIDER=aws
export TRSTCTL_MANAGED_KEYS_AWS_REGION=us-east-1
export TRSTCTL_MANAGED_KEYS_AWS_ENDPOINT=http://127.0.0.1:4566
export TRSTCTL_MANAGED_KEYS_AWS_ALLOW_INSECURE_LOOPBACK=true
export TRSTCTL_MANAGED_KEYS_AWS_ACCESS_KEY_ID=test
printf '%s' test > /tmp/localstack-kms-secret
chmod 0600 /tmp/localstack-kms-secret
export TRSTCTL_MANAGED_KEYS_AWS_SECRET_ACCESS_KEY_FILE=/tmp/localstack-kms-secret
```

Private endpoint CIDR grants control *where* HTTPS may go. They never weaken TLS.
The three `ALLOW_INSECURE_LOOPBACK` switches are deliberately separate and accept
only loopback HTTP for a same-host emulator.

Example production shape:

```yaml
managed_keys:
  enabled: true
  provider: aws
  aws:
    region: us-east-1
    access_key_id: AKIA...
    secret_access_key_file: /etc/trstctl/aws-kms-secret-access-key
```

For an Azure Managed HSM, set `vault_url` to the pool URL, even when
`endpoint` sends traffic through a private gateway. The signer requests
`RSA-HSM` or `EC-HSM` for a Managed HSM and `RSA` or `EC` for an ordinary
vault. This is a trstctl request preference. Microsoft’s 7.4 examples also show
[unsuffixed RSA](https://github.com/Azure/azure-sdk-assets/blob/go/security/keyvault/azkeys_afbe036428/go/sdk/security/keyvault/azkeys/testdata/recordings/TestCRUD/RSA_MHSM.json) and
[unsuffixed EC](https://github.com/Azure/azure-sdk-assets/blob/go/security/keyvault/azkeys_afbe036428/go/sdk/security/keyvault/azkeys/testdata/recordings/TestCRUD/EC_MHSM.json)
requests returning the corresponding hardware key type. The signer checks that each new key can sign before
marking it active.
For P-256, P-384 and P-521 it uses SHA-256, SHA-384 and SHA-512 respectively.

For Managed HSM, the signer checks that the public key returned by Azure
identifies itself as `RSA-HSM` or `EC-HSM`. If the response omits the type,
the signer requests the exact key version once. If the protected type or
public key is still missing, check the pool URL and whether the gateway
passes the Azure key fields through. A matching type and a successful
signature do not independently attest hardware custody.

A managed Azure key ID includes the vault, key name and version. Changing
`vault_url` leaves existing keys in their original vault. If a key stops
working after a configuration change, check the original vault URL and
the exact version before retrying. A proxy override belongs in `endpoint`.
Disabling a key targets that version. Azure key deletion applies to all
versions under its name. Soft-delete and purge protection can retain key
material after deletion. Reserve operation-generated key names exclusively
for trstctl. Prevent other writers from creating versions under those names.
The signer checks the latest version and sends DELETE in separate requests.
A version another writer adds between the check and DELETE could be lost.

The signer verifies each managed signature against the public key recorded
at creation. If an older completed operation contains an invalid signature,
the signer reports `DataLoss`. Preserve the journal and investigate the
key and request history before starting a new operation.

When Azure creates a key, the signer reserves its name in the tenant's
quota, then records its exact version and public key before asking it to
sign a challenge. Rotation also needs a free slot for the successor. The
previous key keeps working until the new key proves possession. A pending
key cannot sign application requests. Keep the signer journal when restarting.
Use the original operation ID to check progress. A new request can create a
different key.

For a throttled or interrupted challenge, the outbox retries the same
operation after backoff. A provider retry hint can extend the pause up to
15 minutes. If the retry budget expires, the worker asks the signer to
retire only that pending key. The signer checks the latest version, tenant
tag and public key before deleting the Azure name. A soft-deleted key
still counts against the tenant limit in the API and signer.

For a failed proof, check the `managed_key.command.failed` audit event for
`deletion_pending`. Have the vault administrator match the operation, tenant,
key name and version to the vault audit log, including the deleted-key
inventory and any later purge record. Record independent confirmation of
purge with the original operation ID. trstctl does not automatically reclaim
this slot after purge. Preserve the journal and database. If more capacity
is needed, review the impact on all tenants sharing that provider, raise
`managed_keys.tenant_key_limits` on both services and restart them. This
increases capacity and leaves the historical reservation intact.

If the create reply was lost and the signer cannot establish a version,
or the provider identity changed, automatic cleanup stops. Compare the
original operation and tenant with the provider inventory. Restore access
to the original vault, verify all versions and reconcile any untracked
object with the vault administrator. A failed request alone does not prove
that Azure deleted the key. Keep the original journal until the signer
can confirm the outcome. Upgrade the signer and control plane together.
An older signer cannot reconcile a pending proof.

Example Azure Managed HSM configuration

```yaml
managed_keys:
  enabled: true
  provider: azure-key-vault
  azure:
    vault_url: https://trstctl-prod.managedhsm.azure.net
    bearer_token_file: /etc/trstctl/azure-kv-token
```

Example GCP Cloud KMS shape:

```yaml
managed_keys:
  enabled: true
  provider: gcp-kms
  gcp:
    parent: projects/prod/locations/us/keyRings/trstctl
    bearer_token_file: /etc/trstctl/gcp-kms-token
```

Example PKCS#11 HSM shape:

```yaml
managed_keys:
  enabled: true
  provider: pkcs11
  pkcs11:
    module_path: /usr/lib/softhsm/libsofthsm2.so
    token_label: trstctl-prod
    user_pin_file: /etc/trstctl/pkcs11-user-pin
    key_label_prefix: trstctl-ca
```

Example TPM 2.0 shape:

```yaml
managed_keys:
  enabled: true
  provider: tpm2
  tpm2:
    path: /dev/tpmrm0
    owner_auth_file: /etc/trstctl/tpm-owner-auth
    key_auth_file: /etc/trstctl/tpm-key-auth
    persistent_handle_base: 2164326400 # 0x81010000
```

Example YubiHSM 2 shape:

```yaml
managed_keys:
  enabled: true
  provider: yubihsm2
  yubihsm2:
    module_path: /usr/lib/yubihsm_pkcs11.so
    token_label: trstctl-prod
    user_pin_file: /etc/trstctl/yubihsm-auth
    key_label_prefix: trstctl-ca
```

Static no-cgo signer builds fail closed if `pkcs11` or `yubihsm2` is selected.
Use the published artifact built by `deploy/docker/Dockerfile.signer-hsm`; its
release profile enables cgo and installs `/usr/local/bin/trstctl-signer-hsm`.

When the licensed attach seam succeeds, operators with `keys:write` can exercise
`POST /api/v1/managed-keys` and the rotate/revoke/zeroize API and CLI shapes. The first
attempt at a destructive action opens an approval request. A principal with
`keys:approve` other than the requester approves it (two under regulated governance or a
higher `ca.policy.required_approvals`), and the requester repeats the action. Requests
require `Idempotency-Key`; the requester must replay that same key after approval,
because a different key creates and supersedes a different immutable request. The
console retains its key in first-party storage for the signed-in tenant, requester,
key, and action until the provider effect is terminal. Clearing site storage or
switching browser profiles requires a new request and a new approval. Lifecycle
events omit private bytes; tenant projections
use PostgreSQL RLS; and provider work is delivered by the durable outbox to the
separate signer. The signer writes an fsync-backed operation intent before provider I/O.
Every shipped provider also carries that identity into provider state: an atomic AWS tag,
deterministic Azure/GCP resource identity, deterministic PKCS#11 `CKA_ID` (including
YubiHSM), or a full-width TPM public tag plus deterministic handle probing. If a provider
commits and the signer dies before journaling the response, restart finds the same effect;
revoke/zeroize likewise confirm the provider accepted the effect rather than blindly
repeating a mutation. For cloud KMS, zeroize returns `deletion_pending`: signing is
blocked, while provider-held material may remain until its retention period ends.
Check the provider's deletion deadline with its stock client. `zeroized` is reserved
for confirmed local device destruction; older cloud events remain immutable and are
presented conservatively as `deletion_pending` by the API and console. Managed-key
outbox circuits are partitioned by provider and current key (or
operation ID before a key exists), so one unavailable key does not stall every managed-key
command. All six exact backend census rows are `SERVED + REQUIRED`.
For an externally deployed signer, mount the same file-backed provider descriptor
and pass it with `--managed-keys-config` plus the signed `--license`; never copy a
credential into argv or an inline JSON field.

## Signer topology and CA custody

The private-key operations run in a separate, sacred process, so the CA keys never
live in the API process. Its issuing **CA key is persisted, sealed at rest** (R3.2)
so a restart preserves the CA instead of silently rotating it. The signer can run
two ways:

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_SIGNER_MODE` | `child` | `child`: the control plane supervises `trstctl-signer` as a child process (single binary). `external`: it connects to a **separately deployed** signer service over a UDS (`TRSTCTL_SIGNER_SOCKET`) or, across nodes, mTLS (`TRSTCTL_SIGNER_MTLS_ADDRESS`). |
| `TRSTCTL_SIGNER_SOCKET` | — | The signer's Unix-domain socket. In `external` mode set **either** this **or** `TRSTCTL_SIGNER_MTLS_ADDRESS`; in `child` mode, if unset, the control plane creates a private `0700` directory with a random name under the temp directory and puts the socket there (removed on exit). An operator-chosen socket must sit in a directory only the service account can use: the signer sets its parent directory to `0700`. The path may have at most 103 bytes on macOS and 107 on Linux (the system limit of 104 and 108, with the end byte); a longer one stops the control plane and the signer at the start. |
| `TRSTCTL_SIGNER_CALL_TIMEOUT` | `10s` | Bounds every signer RPC that lacks a tighter caller deadline (OPS-TIMEOUTS-001), so a hung signer fails closed instead of stalling issuance. Accepts `1s`..`2m`. |
| `TRSTCTL_SIGNER_KEY_STORE_DIR` | `data/signer/keys` | Directory where the signer **seals its keys at rest** (child mode passes it to the signer; in external mode set it on the signer service). With an external signer, a replica keeps its own sealed control plane key (`agid-control-plane`) in the directory that this names. A full backup and a restore use `TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` for the signer's own directory. |
| `TRSTCTL_SIGNER_AUTH_SECRET_FILE` | `data/signer/sign-auth.bin` | Signer-side content-authorization verifier secret. The signer uses it to verify dual-control tokens before using privileged handles. Do not mount it into the control plane in production. |
| `TRSTCTL_SIGNER_AUTHORITY_ADDRESSES` | — | `host:port` of the [approval authority](approval-authority.md), or two separated by a comma, tried in this order. |
| `TRSTCTL_SIGNER_AUTHORITY_SERVER_NAME` | `trstctl-authority` | The name in the authority's certificate. |
| `TRSTCTL_SIGNER_AUTHORITY_CERT_FILE` / `TRSTCTL_SIGNER_AUTHORITY_KEY_FILE` | — | The control plane's certificate and key for that channel. |
| `TRSTCTL_SIGNER_AUTHORITY_CA_FILE` | — | The CA that the authority's certificate chains to. |
| `TRSTCTL_SIGNER_AUTHORITY_PIN` | — | Hex SHA-256 of the authority's public key. |
| `TRSTCTL_PRODUCTION` | `false` | Declares a production installation: the start is refused while any [evaluation setting](production.md#evaluation-settings) remains. |
| `TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND` | — | Independent approval-token command used by the control plane in production. The command receives sign-intent JSON on stdin and returns the raw token as base64 on stdout. |
| `TRSTCTL_SIGNER_TENANT_APPROVERS_DIR` | — | Child-signer directory of `<tenant-id>.pem` files: the public keys of each listed tenant's own sign approver. A CA key sealed to a listed tenant signs only with that tenant's fresh approval. An external signer takes the directory as `--tenant-approvers` on its own host. See [When someone else runs your control plane](custody.md#when-someone-else-runs-your-control-plane). |
| `TRSTCTL_SIGNER_TENANT_APPROVAL_COMMAND` | — | Absolute path of the messenger command that carries a signing request to the tenant's approver. It receives the request JSON on stdin and returns the approval as base64 on stdout; a non-zero exit is the tenant's refusal. Required when `TRSTCTL_SIGNER_TENANT_APPROVERS_DIR` is set. |
| `TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER` | `true` in single-node eval defaults | Evaluation-only escape hatch that lets the control plane mint signer tokens from `TRSTCTL_SIGNER_AUTH_SECRET_FILE`. Production-like external NATS deployments reject it; use `TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND` instead. |
| `TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX` | `false` | Local-development-only escape hatch for running child signer mode on non-Linux hosts. Without it, `trstctl-signer` refuses startup when process hardening, UDS peer UID checks, and locked memory are unavailable. Do not set it in production. |
| `TRSTCTL_SIGNER_TRUST_OPERATOR_COMMAND` | empty | Public instructions shown on the HTTPS first-boot waiting page for an external signer. The Helm chart fills in its namespace and signer deployment. trstctl displays the command as text. The signer operator runs it after checking the public key fingerprint. |
| `TRSTCTL_SIGNER_AUTO_TRUST` | `auto` | Child mode only. `auto`: on first boot, when the signer holds no trust for the control plane's AGID verdict key, the control plane runs the signer's own one-shot command (`trstctl-signer --agid-provision-trust`) against the same key store, then keeps starting. It never re-provisions: a key that differs from trust the signer already holds stops startup with the manual command. `off`: keep the manual signer-operator step. External signers are never provisioned this way. |
| `TRSTCTL_SETUP_FIRST_RUN` | `auto` | `auto`: on an install with no tenant, no identity provider (OIDC, SAML, LDAP, Kerberos or NTLM) and no `TRSTCTL_MANAGED_OFFERING_PROVIDER_TENANT_ID`, the leader registers one default organization named "My organization" and issues a one-time setup secret for its first administrator. `off`: do nothing (provider and multi-organization deployments). |
| `TRSTCTL_SETUP_SECRET_TTL` | `60m` | How long a setup secret works. Between `1m` and `24h`. A restart while the install is unclaimed issues a new secret and ends the old one. |
| `TRSTCTL_SETUP_PRINT_LINK` | `auto` | `auto`: print the link to stderr when it is a terminal, otherwise write the link file. A terminal inside a container (a pseudo-terminal that a log driver captures, detected by `/.dockerenv`, `/run/.containerenv` or `KUBERNETES_SERVICE_HOST`) counts as a log sink, so `auto` writes the file there; use `always` to print. `always`: print even without a terminal, and also write the file (for a disposable evaluation stack). `never`: only the file. |
| `TRSTCTL_SETUP_SECRET_FILE` | — | Optional file holding a randomly generated setup secret for automation. Use 26 Crockford base32 characters. Grouping hyphens are allowed. The code must contain at least 12 distinct symbols and no run of eight consecutive symbols in alphabet order. The service reads the file without printing the code. It expires 24 hours after first boot, even across restarts. |
| `TRSTCTL_SETUP_LINK_FILE` | `data/setup/first-admin-link.txt` | Where a start without a terminal writes the link (directory `0700`, file `0600`). `trstctl setup-link` reads this file. |
| `TRSTCTL_SIGNER_MTLS_ADDRESS` | — | `host:port` of a separately-hosted signer's **mTLS** listener. When set (in `external` mode), the control plane reaches the signer over TLS 1.3 mutual auth with **both-ways certificate pinning** instead of a UDS. Mutually exclusive with `TRSTCTL_SIGNER_SOCKET`. |
| `TRSTCTL_SIGNER_MTLS_SERVER_NAME` | — | The signer certificate's expected SAN, verified by the control plane. **Required** when `TRSTCTL_SIGNER_MTLS_ADDRESS` is set. |
| `TRSTCTL_SIGNER_MTLS_CERT_FILE` / `TRSTCTL_SIGNER_MTLS_KEY_FILE` | — | The control plane's own **client** certificate and key (PEM) presented on the mTLS channel. Required with `…_MTLS_ADDRESS`. |
| `TRSTCTL_SIGNER_MTLS_PEER_CA_FILE` | — | PEM CA bundle anchoring the **signer's** certificate. Required with `…_MTLS_ADDRESS`. |
| `TRSTCTL_SIGNER_MTLS_PEER_PIN` | — | Hex SHA-256 of the **signer** certificate's public key, pinned by the control plane. Required with `…_MTLS_ADDRESS`. |
| `TRSTCTL_SIGNER_TENANT_KEK_CONFIG` | — | Signer-local tenant KEK file a child signer receives as `--tenant-kek-config`: the PKCS#11 token and the HSM keys that wrap tenant domain KEKs (see [Tenant domain keys under an HSM](#tenant-domain-keys-under-an-hsm)). Needs the cgo signer and the BYOK license; an external signer takes the flag directly. |
| `TRSTCTL_KMS_WRAP_CONFIG` | — | The configuration file of `trstctl-kms-wrap`, the adapter the signer runs for `--kms-wrap-command`: one block per provider, credentials as file paths (see [Signer topology and CA custody](#signer-topology-and-ca-custody)). Set it in the signer's environment; Helm sets it from `externalKMS.adapterConfigSecret`. |
| `TRSTCTL_CA_CERT_FILE` | `data/ca/issuing-ca.crt` | Where the issuing CA's self-signed certificate is persisted, so the control plane **reuses the same CA cert** across restarts. |
| `TRSTCTL_CA_PUBLIC_CERT_FILE` | — | Optional certificate-only mirror of the issuing CA. Use this to give an unprivileged bootstrap client the public trust anchor without mounting the private control-plane data volume. The control plane republishes it from `TRSTCTL_CA_CERT_FILE` on every successful CA bind. |


### The approval-token command

In production the control plane does not hold the signer's authorization
secret. It runs `signer.auth_token_command` (`TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND`)
once per privileged signature and passes it the intent as JSON on stdin:

```json
{"key_handle": "...", "purpose": 3, "hash": "SHA-256", "padding": "",
 "digest_b64": "...", "message_b64": "...", "tenant_id": "...",
 "principal": "...", "operation_id": "..."}
```

`message_b64` is the content the digest was taken over (a certificate or CRL
body), or absent with `message_omitted` set to `too_large` or `unavailable`.
`tenant_id`, `principal` and `operation_id` are what the control plane asserts;
an authority checks them against its own records. Purpose `-12` is a gated key
destruction.

The command prints the token as base64 on stdout. The token is HMAC-SHA256,
keyed with the raw bytes of the signer's authorization secret (the signer's
`--auth-secret` file, `sign-auth.bin`), over this byte string:
`trstctl/sign-intent/v1` and a zero byte; then the key handle, the purpose as a
4-byte big-endian two's-complement integer, the hash name, the padding name and
the digest, where every field except the purpose is preceded by its length as a
4-byte big-endian integer. The signer recomputes it and refuses a privileged
signature without a match.

trstctl ships such an authority: [the approval authority](approval-authority.md),
reached with `signer.authority` settings instead of this command. Use the command
only when you have an approval service of your own.

The command is a messenger. The decision belongs to an authority outside the
control plane's reach (its own host or service holding the secret), which
hashes `message_b64` itself, compares the result with `digest_b64`, and
decides on what the content says. A command that mints from the digest alone
approves whatever a compromised control plane hashes. This example shows the
token format and checks only that the message matches the digest, so it is for
a lab:

```python
#!/usr/bin/env python3
"""Lab approval-token command: approves every intent whose message matches its digest."""
import base64, hashlib, hmac, json, os, struct, sys

SECRET_FILE = os.environ.get("TRSTCTL_APPROVER_SECRET_FILE", "/etc/trstctl/approver/sign-auth.bin")
HASHES = {"SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512}


def framed(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def main() -> int:
    intent = json.load(sys.stdin)
    digest = base64.b64decode(intent["digest_b64"])
    message = intent.get("message_b64")
    if message is not None and intent["hash"] in HASHES:
        if HASHES[intent["hash"]](base64.b64decode(message)).digest() != digest:
            print("the message does not match the digest", file=sys.stderr)
            return 1
    canonical = (b"trstctl/sign-intent/v1\x00" + framed(intent["key_handle"].encode())
                 + struct.pack(">I", intent["purpose"] & 0xFFFFFFFF)
                 + framed(intent["hash"].encode()) + framed(intent["padding"].encode())
                 + framed(digest))
    with open(SECRET_FILE, "rb") as secret_file:
        key = secret_file.read()
    sys.stdout.write(base64.b64encode(hmac.new(key, canonical, hashlib.sha256).digest()).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

A non-zero exit is a refusal: the signature is not made and the operation
reports that the approval was refused.

### An external signer over mTLS

To run the signer as its own service on another host or container (for
example the HSM signer image), start it with an mTLS listener and pin the
control plane's client certificate:

```bash
trstctl-signer-hsm --mtls-listen=:9443 \
  --mtls-cert=/etc/trstctl/signer-mtls/signer.pem --mtls-key=/etc/trstctl/signer-mtls/signer.key \
  --mtls-peer-ca=/etc/trstctl/signer-mtls/peer-ca.pem --mtls-peer-pin=<hex SHA-256 of the control plane's public key> \
  --keystore=/data/signer/keys --kek=/etc/trstctl/kek/kek.bin --auth-secret=/data/signer/sign-auth.bin \
  --license=/etc/trstctl/license/license.json --license-install-id=<installation ID>
```

`--keystore` needs the key that seals it: `--kek` with a local key file, or
`--kms-provider`, `--kms-key-ref` (and the adapter configuration in
`TRSTCTL_KMS_WRAP_CONFIG`) for the KMS or HSM wrap below; the signer refuses to
start with neither.

and point the control plane at it with `TRSTCTL_SIGNER_MODE=external`,
`TRSTCTL_SIGNER_MTLS_ADDRESS`, `TRSTCTL_SIGNER_MTLS_SERVER_NAME`, its own
client certificate (`TRSTCTL_SIGNER_MTLS_CERT_FILE` and `..._KEY_FILE`), the
signer's CA (`TRSTCTL_SIGNER_MTLS_PEER_CA_FILE`) and the signer's public-key pin
(`TRSTCTL_SIGNER_MTLS_PEER_PIN`). Each side pins the other's exact public key; a
certificate the CA signed but with another key is refused at the handshake.

The signer creates `sign-auth.bin` on first start if it is missing. Give the
approval authority a copy and configure `signer.auth_token_command` on the
control plane. For an evaluation only, you may instead copy `sign-auth.bin` to
the control plane, set `TRSTCTL_SIGNER_AUTH_SECRET_FILE` to it and
`TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER=true`; the control plane then mints
its own tokens, which production deployments refuse. Once the control plane
reaches the signer, complete the signer's one-time trust step. Set
`TRSTCTL_SIGNER_TRUST_OPERATOR_COMMAND` to the command your signer operator runs
(for example `trstctl-signer --agid-provision-trust ...` on the signer host): the
control plane then waits on its HTTPS first-boot page, which shows that command
and the key fingerprint to check. Without it, the first start stops with an
error that names the same command.

### Evaluating with SoftHSM

The HSM signer image (`trstctl-signer-hsm`) carries the SoftHSM library but no
token tools. To evaluate the PKCS#11 key-store wrap without a hardware HSM,
initialize a SoftHSM token on a volume with the agent PKCS#11 image
(`deploy/docker/Dockerfile.agent-pkcs11`), which has `softhsm2-util` and
`pkcs11-tool`, then mount the same volume into the signer. Write a
`softhsm2.conf` whose `directories.tokendir` is the mounted path:

```text
directories.tokendir = /tokens
objectstore.backend = file
log.level = ERROR
```

```bash
docker volume create trstctl-hsm-tokens
docker run --rm --user 0 -v trstctl-hsm-tokens:/tokens --entrypoint chown <agent-pkcs11 image> 65532:65532 /tokens
docker run --rm --user 65532:65532 -v trstctl-hsm-tokens:/tokens -v "$PWD/softhsm2.conf:/etc/softhsm/softhsm2.conf:ro" \
  -e SOFTHSM2_CONF=/etc/softhsm/softhsm2.conf --entrypoint softhsm2-util <agent-pkcs11 image> \
  --init-token --free --label trstctl --so-pin <security officer PIN> --pin <user PIN>
docker run --rm --user 65532:65532 -v trstctl-hsm-tokens:/tokens -v "$PWD/softhsm2.conf:/etc/softhsm/softhsm2.conf:ro" \
  -e SOFTHSM2_CONF=/etc/softhsm/softhsm2.conf --entrypoint pkcs11-tool <agent-pkcs11 image> \
  --module /usr/lib/softhsm/libsofthsm2.so --token-label trstctl --login --pin <user PIN> \
  --keygen --key-type AES:32 --label trstctl-signer-keystore --sensitive
```

These PINs appear in your shell history, which is acceptable for a lab token
only; a production HSM is initialized with its vendor's tools. The signer image
runs as uid 65532, so the token volume, `softhsm2.conf` and the PIN file must be
readable by that user; mount the directory that holds `softhsm2.conf` rather
than the single file (a single-file bind mount can fail on Docker Desktop). The
signer finds the adapter's `pkcs11` block through `TRSTCTL_KMS_WRAP_CONFIG`. Write the user
PIN to a `0600` file for the adapter's `user_pin_file`, name the token in the
adapter's `pkcs11` block (`module_path: /usr/lib/softhsm/libsofthsm2.so`,
`token_label: trstctl`), and start the signer from the HSM image with the token
volume, `SOFTHSM2_CONF`, `--kms-provider=pkcs11` and
`--kms-key-ref=trstctl-signer-keystore`. A wrong PIN, a missing token or a
missing key stops the signer at startup with the reason. A local KMS stand-in
reached over plain HTTP needs `allow_insecure_loopback` in the adapter's
provider block, and works only on a loopback address.

### Tenant names under the platform CA

Before registering a second tenant, assign each tenant the DNS suffixes the
deployment operator controls for it in the configuration file:

```json
{
  "ca": {
    "tenant_dns_namespaces": {
      "11111111-1111-1111-1111-111111111111": ["apps.example.test"],
      "22222222-2222-2222-2222-222222222222": ["payments.example.test"]
    }
  }
}
```

These grants cover the built-in platform CA's common names and DNS SANs on API,
protocol, and secret-PKI issuance. A tenant's certificate profile may narrow a
grant but cannot widen it. Malformed or cross-tenant overlapping suffixes refuse
startup. The shared platform CA has no multi-tenant grant for IP, email, or URI SANs;
use an explicitly selected tenant authority for those names and the tenant SPIFFE
issuer for workload identities. A private or external CA needs no grant.

`trstctl --check-config` lists the names of each organization, so a mistake shows before
a certificate is refused. It reads only the settings, not the database, so it cannot warn
about an organization that is listed and not registered, or registered and not listed:
compare its list with the organization IDs that `trstctl token create` printed.
[A worked example](journeys/onboard-a-team.md#a-second-organization-from-its-first-token-to-its-first-administrator-in-the-console)
takes a second organization from its names to its first administrator.

A deployment with one tenant needs none either. As soon as there are two, the platform
CA signs only assigned names, so:

- Registering the second tenant is refused while nothing is assigned and the first one
  has live certificates from this CA. They could no longer renew. Assign the names,
  restart the control plane, and register the tenant again. `trstctl token create
  --allow-unassigned-names` and `allow_unassigned_names` in the provider API go on
  without them, for example when the first tenant is about to move to its own CA.
- A request for a name that is not assigned is refused when it is made, with the code
  `builtin_ca_names_refused` and the name. A renewal of such a certificate fails at once
  with that reason instead of being tried again and again.

In Helm deployments, the signer key store uses local KEK custody by default:
`kek.existingSecret` or eval-only `kek.generate=true` mounts
`/etc/trstctl/kek/kek.bin` and the chart passes `--kek` to `trstctl-signer`.
Regulated deployments can instead wrap the key store's data keys under a key
held by AWS KMS, Google Cloud KMS, Azure Key Vault (or Managed HSM), or a
PKCS#11 HSM. This is an Enterprise capability (the `byok` license feature): the
signer refuses `--kms-provider`, `--kms-key-ref` and `--kms-wrap-command`, in
every mode, unless it is given a license that carries `byok`, and the
`trstctl_core` signer refuses them outright. A local KEK (`--kek`) is free and
never needs a license. A license past its expiry and grace period still opens a
key store that is already KMS-wrapped (the feature turns read-only, it is not
withdrawn), so a lapsed installation is never locked out of its keys. Taking the
keys back out of KMS custody onto a local KEK needs no license (see below).

The signer has no database, so it is given the license file and the installation
ID that `trstctl license install-id` prints: `--license`, `--license-install-id`
and optionally `--license-environment`. The Helm chart does this from the
`license` values (`license.existingSecret`, `license.installID`), which it also
mounts in the control plane; with `externalKMS.enabled=true` it refuses to render
unless both are set. The operator does the same from `spec.license.secret` and
`spec.license.installID`, and refuses `spec.externalKMS.enabled` without them.
A control plane that starts its own child signer passes the license it already
loaded.

```yaml
externalKMS:
  enabled: true
  provider: awskms        # awskms | gcpkms | azurekv | pkcs11
  keyRef: arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f5a-6b7c-8d9e-0f1a2b3c4d5e
  wrapCommand: "/usr/local/bin/trstctl-signer kms-wrap"   # the shipped adapter (the default)
  adapterConfigSecret: trstctl-kms-wrap                   # config.json plus credential files
  timeout: 10s
```

With `externalKMS.enabled=true`, the chart passes `--kms-provider`,
`--kms-key-ref`, `--kms-wrap-command`, and `--kms-timeout` to the signer and does
not mount the local KEK Secret. The signer invokes the adapter without a shell
as `<wrapCommand> wrap|unwrap <provider> <keyRef>`, with data-key bytes only on
stdin/stdout; a non-zero exit or a timeout fails the operation closed. Missing
provider/keyRef/command values, unsupported provider names, a relative command
path, or the shipped adapter without `adapterConfigSecret` fail at template time.
Before it serves, the signer wraps and unwraps a random value through the
adapter, so a missing, disabled or unreachable key stops startup with the
provider's own reason (for example AWS KMS's `DisabledException`) rather than a
generic seal error at the first key load.

The adapter is a mode of the signer binary: `trstctl-signer kms-wrap wrap|unwrap
<provider> <keyRef>`. The signer starts it by running its own executable again
(found with the operating system's own path for the running program, never
through `PATH`) as a separate child process, so the cloud KMS and HSM client code
never runs in the process that holds signing keys. Leave `--kms-wrap-command`
unset to use it, both when serving and for `--rewrap-keystore`. A command that
names either signer binary with `kms-wrap` (the chart's default
`/usr/local/bin/trstctl-signer kms-wrap`) means the same built-in adapter, also in
the HSM signer image, whose binary is `trstctl-signer-hsm`. Earlier releases shipped a separate `trstctl-kms-wrap` program:
a `--kms-wrap-command` (or `kms_wrap_command`, or Helm `wrapCommand`) that names
it still works for one release, with a deprecation warning, while that file
exists, and falls back to the signer's own mode once it is gone. An operator's
own adapter is named by absolute path as before. The core-only signer build
(`trstctl_core`) does not link the provider clients and so has no built-in
adapter. The chart
mounts `adapterConfigSecret` at `/etc/trstctl/kms-wrap` and points the adapter at
its `config.json` through `TRSTCTL_KMS_WRAP_CONFIG` (outside Helm, set that
variable for the signer, or put `--config <file>` in the wrap command). The file
holds one block per provider, with credentials only as file paths:

```json
{
  "aws":    {"access_key_id": "AKIA…", "secret_access_key_file": "/etc/trstctl/kms-wrap/aws-secret",
             "session_token_file": "", "region": "", "endpoint": "", "private_egress_cidrs": []},
  "gcp":    {"bearer_token_file": "/etc/trstctl/kms-wrap/gcp-token", "endpoint": ""},
  "azure":  {"bearer_token_file": "/etc/trstctl/kms-wrap/azure-token", "algorithm": "RSA-OAEP-256"},
  "pkcs11": {"module_path": "/usr/lib/softhsm/libsofthsm2.so", "token_label": "trstctl",
             "user_pin_file": "/etc/trstctl/kms-wrap/pin"}
}
```

| Provider | `keyRef` | What wraps | Credentials |
|---|---|---|---|
| `awskms` | a symmetric key's ARN (the region comes from it) or key ID with `region` set | KMS `Encrypt`/`Decrypt` with the encryption context `trstctl:purpose`; `Decrypt` names the key, so a blob from another key is refused | access key ID plus a secret file, optional session token file; or a `credential_source` (IRSA web identity, ECS/EKS Pod Identity container credentials, an EC2 instance role, or the default chain) |
| `gcpkms` | `projects/P/locations/L/keyRings/R/cryptoKeys/K` (the CryptoKey, not a version) | Cloud KMS `encrypt`/`decrypt` with associated data and CRC32C checks both ways | an OAuth access token file you keep fresh (workload identity) |
| `azurekv` | `https://<vault>/keys/<name>[/<version>]` | `wrapkey`/`unwrapkey` with RSA-OAEP-256 for an RSA key, or `A256KW`/`CKM_AES_KEY_WRAP_PAD` for a Managed HSM AES key; without a version the current one wraps, and each data key records the version that wrapped it, so rotating the key's version keeps older ones opening | an access token file for `https://vault.azure.net` you keep fresh |
| `pkcs11` | the `CKA_LABEL` of a non-extractable AES-256 key on the token | AES-256-GCM on the token, bound to the key store's purpose | the token's user PIN file |

**Azure RSA keys give no integrity.** An RSA-OAEP-256 wrap needs only the key's public half, so someone who can write the wrapped data key can forge one. Unwrap pins the configured algorithm, but for integrity use a Managed HSM AES key with `A256KW`. `algorithm` has no default for new wraps: left empty, the adapter still opens data keys wrapped earlier under RSA-OAEP-256 but refuses to wrap new ones until you choose.

**AWS credentials.** `credential_source` says where the AWS adapter's
credentials come from. `static` (the default) is `access_key_id` with
`secret_access_key_file` and an optional `session_token_file`. The other
sources take no static key and read the environment variables the AWS SDKs
read, so the platform's own identity works unchanged:

```json
{"aws": {"credential_source": "default_chain", "region": "us-east-1"}}
```

| `credential_source` | Reads | Typical platform |
|---|---|---|
| `web_identity` | the projected token in `AWS_WEB_IDENTITY_TOKEN_FILE` for `AWS_ROLE_ARN`, exchanged at the regional STS endpoint (`AssumeRoleWithWebIdentity`); `role_arn`, `web_identity_token_file`, `role_session_name` and `sts_endpoint` override them | EKS with IRSA |
| `container` | `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (on `169.254.170.2`) or `AWS_CONTAINER_CREDENTIALS_FULL_URI`, with the token in `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` when set | ECS task roles, EKS Pod Identity |
| `instance_metadata` | the instance role over IMDSv2 (a session token, then the role, then its credentials); `AWS_EC2_METADATA_SERVICE_ENDPOINT` overrides the address and `AWS_EC2_METADATA_DISABLED=true` turns it off | EC2 instance profiles |
| `default_chain` | web identity when it is configured, else container credentials, else instance metadata, the order the AWS SDKs use | any of the above |

The adapter resolves the credentials each time the signer runs it and keeps
them in locked memory for that one operation. STS is reached under the same
egress rules as KMS. Metadata endpoints are reached only by a client that
dials AWS's link-local credential addresses (`169.254.169.254`,
`fd00:ec2::254`, `169.254.170.2`, `169.254.170.23`, `fd00:ec2::23`) or a
loopback agent, by address, with no proxy and no redirects. A container on EC2
needs the instance's IMDSv2 hop limit at 2 to reach the metadata service. In
the chart's isolated topology, give the signer pod its own service account
(`signer.serviceAccount.create=true` with IRSA's
`eks.amazonaws.com/role-arn` annotation, or `signer.serviceAccount.name` for an
existing account a Pod Identity association covers), so only the signer holds
the role; in the sidecar topology the signer shares `serviceAccount`.

`pkcs11` needs the adapter's cgo build, which ships in the HSM signer image
(`trstctl-signer-hsm`) next to the signer; the standard image's static adapter
refuses `pkcs11` with that pointer. In the chart, `signer.hsm.enabled=true`
runs the signer from that image and its `trstctl-signer-hsm` in either topology
(A200-L3), and the chart refuses `externalKMS.provider=pkcs11` with the shipped
adapter without it. The image carries SoftHSM only, so mount the vendor's
PKCS#11 module and client files with `signer.hsm.volumes` and
`signer.hsm.volumeMounts` and name the module in the adapter's `pkcs11` block:

```yaml
signer:
  hsm:
    enabled: true
    image:
      digest: sha256:<the release's trstctl-signer-hsm digest>
    volumes:
      - name: hsm-client
        hostPath: {path: /opt/vendor/pkcs11, type: Directory}
    volumeMounts:
      - name: hsm-client
        mountPath: /opt/vendor/pkcs11
        readOnly: true
externalKMS:
  enabled: true
  provider: pkcs11
  keyRef: trstctl-signer-keystore
  adapterConfigSecret: trstctl-kms-wrap   # its pkcs11.module_path names /opt/vendor/pkcs11/<module>.so
```

Endpoints follow the managed-key rules: HTTPS,
or HTTP to loopback only with `allow_insecure_loopback`, and private addresses
only inside `private_egress_cidrs`. Both belong inside the provider's block, for
example `{"aws": {"endpoint": "http://127.0.0.1:4566", "allow_insecure_loopback": true, …}}`
for a KMS stand-in on the same machine. You may still name your own adapter in
`wrapCommand`; it must speak the same contract.

A key store the local KEK already sealed moves onto the adapter with a one-shot
re-wrap (A200-L2). Stop the signer (scale it to zero), then run it once with the
key store, the KEK that sealed it, and the adapter it moves to:

```sh
trstctl-signer --rewrap-keystore \
  --keystore /data/signer/keys \
  --kek /etc/trstctl/kek/kek.bin \
  --kms-provider awskms \
  --kms-key-ref arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f5a-6b7c-8d9e-0f1a2b3c4d5e
```

It probes the adapter first, then copies the key store beside itself with every
sealed file's data key unwrapped by the KEK and wrapped by the adapter (keys,
journals, import seeds and KEM custody alike; payloads are never opened and every
other byte is kept). It checks that each moved data key comes back unchanged
from the adapter, that every signer key opens under it, and that the key store
did not change while it was copied. Only then does it rename the original to
`<keystore>.pre-rewrap-<UTC time>`, the rollback copy the KEK still opens, and
put the re-wrapped copy in its place. Any failure (a file the KEK did not seal,
a link, a running signer writing, an adapter that answers with another key)
leaves the key store as it was. The key store must be a directory below its
volume's mount point, as the chart's `/data/signer/keys` is. Run it as the
signer's user with the KEK Secret, the adapter configuration and the signer's
data volume mounted, then start the signer with `externalKMS.enabled=true` (no
`--kek`). Keep the rollback copy and the KEK until the signer has served from
the re-wrapped store. The move onto the adapter is KMS custody, so this run needs
the license (`--license`, `--license-install-id`).

The reverse move, off the adapter and onto a local KEK, needs no license: it only
takes keys out of Enterprise custody. Stop the signer, then give the adapter that
sealed the store and `--rewrap-to-kek`, and no `--kek`:

```sh
trstctl-signer --rewrap-keystore \
  --keystore /data/signer/keys \
  --kms-provider awskms \
  --kms-key-ref arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f5a-6b7c-8d9e-0f1a2b3c4d5e \
  --rewrap-to-kek /etc/trstctl/kek/kek.bin
```

It probes the adapter, re-wraps every sealed file onto the KEK file (created with
mode 0600 when absent), keeps the KMS-wrapped store as
`<keystore>.pre-rewrap-<UTC time>` and then start the signer with `--kek` and no
`--kms-*`. The checks are the ones above. Only exactly this shape skips the
license check (`--rewrap-keystore`, `--kms-provider` and `--kms-key-ref`,
`--rewrap-to-kek`, no `--kek`); the signer still refuses to serve, or to wrap new
material, under KMS without the license.

**Upgrade note.** An installation without a license that already keeps its signer
key store under `--kms-*` (Helm `externalKMS.enabled=true`) cannot start the
signer after upgrading to a release that has this gate. Before upgrading, either
add a license that carries `byok` (and `--license-install-id`), or move the keys
back onto a local KEK with the command above while the old release is still
running.

### The signer's own KEK

The signer seals CA keys under a key-encryption key (KEK) that the control
plane cannot read (C0032). The control plane has its own KEK
(`secrets.kek_file`) for stored credentials. Kept apart, a control-plane
compromise plus a stolen copy of the key store does not add up to a CA key.

- **Helm, production:** `signer.kek.existingSecret` names a Secret only the
  signer mounts. It is required unless `externalKMS.enabled=true` (Enterprise,
  BYOK license).
- **Helm, evaluation (`kek.generate=true`):** the chart creates and keeps a
  signer-only Secret.
- **Compose:** the signer keeps its KEK in the `signerkek` volume, which no
  other service mounts. It still creates the control plane's KEK file in the
  shared `secrets` volume (`--create-deployment-kek`), because the control
  plane mounts that volume read-only.
- **Single binary (child signer):** evaluation only; the signer child uses
  the deployment KEK.

An install whose key store was sealed under the shared deployment KEK moves
once. Either way the original store is kept beside the new one as
`<keystore>.pre-rewrap-<UTC time>`, which the old KEK still opens.

- Automatic: start the signer with `--kek <its own KEK file>` and
  `--kek-migrate-from <the old KEK file>`. Before it serves, it re-seals the
  key store onto its own KEK, then writes `<keystore>.kek-settled` and never
  migrates again. A signer that starts on an empty key store only writes the
  marker. A key store that is under its own KEK already, wholly or in part, as
  a restored one is, keeps those files and moves only the rest; a key that
  opens under neither KEK stops the start with its name, and nothing changes. The Compose stacks pass the flag always; the chart passes it in an
  evaluation install and, in production, while
  `signer.kek.migrateFromDeploymentKek=true` (set it for one rollout, then
  remove it so the signer stops mounting the deployment KEK).
- By hand, with the signer stopped:

  ```sh
  trstctl-signer --rewrap-keystore \
    --keystore /data/signer/keys \
    --kek /etc/trstctl/kek-previous/kek.bin \
    --rewrap-to-kek /etc/trstctl/kek/kek.bin
  ```

  The destination file is created (mode 0600) when it does not exist. The
  checks are the ones described for the adapter re-wrap above.

`signer.kek.shared=true` keeps the old shared KEK and is not recommended.
Back up the signer's KEK with the key store's recovery set, apart from the
control plane's KEK.

Back up the sealed key store, the signer custody input, and the CA cert together
(the CA-key recovery set) per the [disaster-recovery runbook](disaster-recovery.md).
For local-KEK mode that custody input is the signer KEK Secret; for externalKMS
mode it is access to the same provider keyRef plus the adapter, its configuration
and the provider credentials. The
`deploy/docker/docker-compose.yml` in the source checkout
runs the signer as its **own service** in `external` mode.

## Regulated CA governance mode

The individual issuance controls — the OPA/Rego policy gate, four-eyes dual
control, a bound default certificate profile, revocation publication, and FIPS — can
each be enabled on their own. For a compliance deployment that is error-prone: a
single missing control silently weakens the posture. `ca.governance_mode=regulated`
is the **one coherent switch** that closes that gap. In regulated mode the binary
**fails startup** unless **all** of these are present together, each with an
actionable error naming the field to set:

- the **OPA policy gate** is on (`ca.policy.enabled=true`);
- **four-eyes dual control** is on (`ca.policy.require_approval=true`) with at least
  **two** distinct approvers (`ca.policy.required_approvals` unset, defaulting to 2,
  or `>= 2`) — a single approver is rejected;
- a **default certificate profile** is bound (`ca.default_profile`);
- **revocation publication** is configured through `ca.publication_base_url`
  or a custom `ca.crl_distribution_points` or `ca.ocsp_servers` publisher so
  the built-in CA signs a status link into new leaves,
- and, when `ca.require_fips=true` is declared, the **FIPS 140-3 module is active**
  (the binary was built with `GOFIPS140=v1.0.0` / `make fips-build`, or run with
  `GODEBUG=fips140=on`).

In `regulated` mode, CA key ceremonies also need at least two custodian approvals
besides the opener, whatever the request asks for (see `ca.ceremony_min_approvals`).
A CA created in trstctl issues nothing in this mode until the separate
`ca.hierarchy_revocation_base_url` is set; the start does not ask for it, because it does
not know whether you will have such a CA. It must be the externally reachable HTTP(S) origin of this
control plane. Set it before creating an online intermediate so its signed
certificate carries the parent's CRL and OCSP addresses. Each subsequent leaf
carries its own issuer's addresses. Existing and imported certificates keep
their original extensions. The built-in CA's global status pointers are
never copied onto managed CA leaves.

A **complete** regulated config boots normally. The default posture
(`ca.governance_mode` unset, or `standard`) imposes no coupling, so existing
single-node deployments are unaffected.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_CA_GOVERNANCE_MODE` | `standard` | `standard` (or unset): the controls are independent. `regulated`: fail startup unless the policy gate, four-eyes dual control, a bound default profile, revocation publication, and any declared FIPS requirement are **all** present together. |
| `TRSTCTL_CA_POLICY_ENABLED` | `false` | `ca.policy.enabled`: turns on the served OPA/Rego policy gate (default-deny) for issue, deploy and revoke. Required by `regulated` mode. |
| `TRSTCTL_CA_POLICY_REQUIRE_APPROVAL` | `false` | `ca.policy.require_approval`: turns on served dual control. An issue or revoke is refused with `403` until a distinct approver approves it (`ca.policy.required_approvals`, one approver by default, two when regulated). The identity-issue approval is bound to the request's `Idempotency-Key`; a retry with a new key opens a new approval. A lone operator uses [single-operator mode](features/policy-and-governance.md#single-operator-mode). Required by `regulated` mode. |
| `TRSTCTL_CA_POLICY_REQUIRED_APPROVALS` | `0` (one approver; two when regulated) | `ca.policy.required_approvals`: how many distinct approvals, besides the requester's, an issue or revoke needs when `require_approval` is on. `0` is the two-person way, one approver, or two under regulated governance, which refuses fewer. |
| `TRSTCTL_CA_DEFAULT_PROFILE` | unset | `ca.default_profile` selects the named certificate profile for served issuance. Required by `regulated` mode. For ACME, EST, CMP and SCEP, [check the tenant's active profiles](features/enrollment-protocols.md#which-profile-signs-a-new-certificate) before leaving this unset. Multiple active profiles require an explicit choice. |
| `TRSTCTL_CA_REQUIRE_FIPS` | `false` | In `regulated` mode, additionally require the FIPS 140-3 module to be active (build with `GOFIPS140=v1.0.0` or run with `GODEBUG=fips140=on`); otherwise startup fails closed. Ignored outside regulated mode. |
| `TRSTCTL_CA_CEREMONY_MIN_APPROVALS` | `0` (floor of 1) | Fewest custodian approvals, besides the opener, that a CA key ceremony (root, intermediate, rekey, cross-sign, import) may require. A ceremony request may ask for more but never fewer; preview and start both refuse a lower `threshold` with 422. `regulated` mode raises the floor to at least 2. A re-key ceremony drafted by the CA calendar (`ca.rollover_draft_band_months`) always needs at least 2 approvals, because the calendar is the opener and is not a person. A request that sends `0`, as the console does, takes this floor: one approver besides the opener (two people) unless raised. |
| `TRSTCTL_CA_ROLLOVER_DRAFT_BAND_MONTHS` | `0` (off) | `ca.rollover_draft_band_months`: when an active signer-backed authority's remaining life enters this CA calendar band (`36`, `24`, `12`, `6` or `3`), the lifecycle sweep opens a `rekey_ca` ceremony for it with the reviewed plan (the authority's profile and lifetime, a scheduled-rollover reason) at the approval floor, opened by `trstctl:ca-calendar` so every custodian may approve it. The calendar is not a person, so it needs at least two human approvals; in single-operator mode the tenant's only operator approves it alone with the `single_operator` mark. Nothing changes until custodians approve and a person executes the re-key; an authority that cannot be re-keyed online records why. Any other value is refused at startup. |
| `TRSTCTL_CA_PUBLICATION_HTTP_ADDR` | unset (off) | `ca.publication_http_addr`: a second listener, such as `:8080`, that serves only the public CRL, OCSP and CA certificate routes over plain HTTP. See [publishing issuer and revocation links](#publishing-issuer-and-revocation-links-for-the-built-in-ca). |
| `TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL` | unset | HTTP(S) origin for the exact issuer's CRL and OCSP URLs in new managed leaves and new or re-keyed online intermediates. Use a relying-party-reachable control-plane address. Required before managed CA leaf issuance in `regulated` mode; without it, `standard` mode issues leaves with no managed CA status pointer. |

## Publishing issuer and revocation links for the built-in CA

Set `TRSTCTL_CA_PUBLICATION_BASE_URL=https://pki.example.test` or set
`ca.publication_base_url` in the server JSON. Use your actual client-facing
HTTP or HTTPS origin, including the port if needed. Leave out paths, credentials,
query strings and fragments. Choose a name clients can reach even during a
certificate incident. If you use HTTPS, clients need a working trust path to
that service before fetching the issuer or checking status.

**Plain HTTP for stock clients.** Many revocation clients fetch these addresses only
over `http://`, NGINX's OCSP stapling among them, and the console listener speaks only
HTTPS. Set `TRSTCTL_CA_PUBLICATION_HTTP_ADDR=:8080` (`ca.publication_http_addr`)
to open a second listener, and use its address as the origin, for example
`http://pki.example.test:8080`, or `http://pki.example.test` when port 80 is
forwarded to it. It serves the routes in the table below and answers everything
else with 404: no console, API, sign-in or health check. The objects are signed, so
a client detects a changed one; the listener shares the per-client and capacity
limits of the main one. A start fails if the address cannot be opened. On
Kubernetes use the chart's `publication` values.

Run `trstctl --check-config` with the same settings as the service. Check
`ca.publication`, restart the service and issue a new certificate. Only new
certificates can carry the new links. If you use a reverse proxy, forward
these routes to the control plane without requiring an interactive login.

| Signed link | Public route | What to verify |
| --- | --- | --- |
| CA Issuers | `GET /aia/<issuer-DER-SHA256>.cer` | The DER certificate matches the intended issuing CA and verifies the leaf. |
| Online Certificate Status Protocol (OCSP) | `POST /ocsp/<tenant-id>` | A signed response addresses the exact issuer and serial. |
| CRL Distribution Points | `GET /crl/<tenant-id>.crl` | The signed revocation list covers that tenant URL. |

The origin selects where links point. The startup check does not test client
reachability. Confirm the signed links with `openssl x509 -in leaf.pem -text -noout`
and [check revocation from a relying client](journeys/automate-fleet-tls.md).
Use a separately trusted issuer to verify downloads. Downloading a certificate
alone never establishes trust. The built-in issuer route serves the current
public certificate by fingerprint. Before replacing that issuer, retain its
original certificate and status services at their original URLs while clients
still use the old certificates.

**Offline or custom publishing.** With no publication settings the built-in CA
omits these links. Distribute trust and revocation data separately. The issue
previews (identity Issue, issuance requests) say so before anything is issued,
for the built-in CA and for managed CAs without
`ca.hierarchy_revocation_base_url`. The CA page shows a warning while active
managed CAs issue without links, and `GET /api/v1/ca/authorities` marks each
authority with `leaf_revocation_links`. Sites with their own publishers can keep using
`ca.issuer_urls`, `ca.crl_distribution_points` and `ca.ocsp_servers` instead.
The server rejects mixing those settings with the single origin. Regulated
deployments require revocation publication. Managed CAs use the separate
`ca.hierarchy_revocation_base_url` setting. Upstream issuers control their own
extensions.

### Check revocation with standard software

A certificate that names a CRL address can be checked by any standard verifier.
Fetch the list and the CA certificate, then point the verifier at them. Attested
certificates, agent identities and ephemeral certificates come from the built-in
CA. Workload API certificates come from the Workload API CA of the tenant, whose
list is at another address. Each certificate names its own, so read it from the
certificate:

```sh
openssl x509 -in leaf.pem -noout -ext crlDistributionPoints,authorityInfoAccess
curl -fsS -o ca.crl.der http://pki.example.test/crl/$TENANT.crl          # built-in CA
curl -fsS -o ca.crl.der http://pki.example.test/crl/$TENANT/spiffe.crl   # Workload API CA
openssl crl -inform DER -in ca.crl.der -out ca.crl.pem
```

`ca.pem` is the CA certificate that signed the leaf. Refresh `ca.crl.pem` from a
scheduled job and reload the server: a server that keeps an old file accepts what
was revoked since, and most refuse everything once the list is past its next
update time.

OpenSSL:

```sh
openssl verify -CAfile ca.pem -CRLfile ca.crl.pem -crl_check leaf.pem
```

**LibreSSL, and `/usr/bin/curl` on macOS** with `--crlfile`, check every certificate of the chain, the root too. A root
names no list address, so they accept a root's list only while it carries no scope (no issuing distribution point).
The lists of your organization's own roots carry none, and so does the built-in CA's while one organization uses it.
Once a second organization shares the built-in CA, each organization's list covers only its own certificates and keeps
its scope; these clients then answer `different CRL scope` for a good certificate as well. OpenSSL and NGINX accept the
list. Where such clients matter, issue from a CA of your organization.

NGINX, for client certificates:

```nginx
ssl_client_certificate /etc/pki/ca.pem;
ssl_crl                /etc/pki/ca.crl.pem;
ssl_verify_client      on;
```

Apache HTTP Server:

```apache
SSLCACertificateFile   /etc/pki/ca.pem
SSLCARevocationFile    /etc/pki/ca.crl.pem
SSLCARevocationCheck   leaf
SSLVerifyClient        require
```

HAProxy:

```haproxy
bind :443 ssl crt /etc/pki/server.pem ca-file /etc/pki/ca.pem crl-file /etc/pki/ca.crl.pem verify required
```

**Certificates issued before you set a publication address** name none, and no
later setting changes a signed certificate. For the built-in CA, a standard
verifier then refuses them against its list with `different CRL scope`, good and
revoked alike. After you set the address, replace them: issue new certificates and
revoke the old ones. Short-lived certificates also end by themselves. Until then,
ask the status responder directly:

```sh
openssl ocsp -issuer ca.pem -cert leaf.pem -url http://pki.example.test/ocsp/$TENANT -CAfile ca.pem
```

A Workload API certificate issued before the address was set is checked by the
list of its CA as shown above. Certificates of chain-bound agent delegation are
signed inside the signer by an agent CA that publishes no list: a receiving
service asks for their status instead (see the agent delegation guide).

## Served AI surface and model adapter

The AI/RCA/MCP surface is off by default. MCP investigation tools are read-only when
enabled; MCP write tools require the separate `TRSTCTL_AI_MCP_WRITE_TOOLS=true`
operator opt-in. The control plane serves the tools as authenticated REST routes
(`GET /api/v1/mcp/tools`, `POST /api/v1/mcp/tools/{tool}`); a standard Model Context
Protocol client connects through `trstctl-cli mcp serve`, which speaks the MCP stdio
transport (JSON-RPC 2.0: `initialize`, `tools/list`, `tools/call`) and forwards every
call to those routes with the caller's own token, so tenant scope, RBAC, rate limits
and audit apply unchanged. Verified with the official MCP SDK client. The model adapter is separately off by default: with
`TRSTCTL_AI_MODEL_MODE=off` (or unset), query/RCA still return grounded citations, but
no prompt leaves the process.
`GET /api/v1/ai/status` reports the live enabled state, model mode, endpoint host,
egress class, and redaction/refusal posture without echoing the full endpoint URL.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AI_ENABLE_API` | `false` | Serve `/api/v1/ai/status`, `/api/v1/ai/query`, `/api/v1/ai/rca`, and `/api/v1/mcp/tools*` behind auth/RBAC. |
| `TRSTCTL_AI_MCP_IDENTITY` | — | Workload identity label the MCP server presents. |
| `TRSTCTL_AI_MCP_WRITE_TOOLS` | `false` | Expose guarded MCP write tools (`issue_certificate`, `rotate_certificate`). They act on a lifecycle identity through its transition route, so the policy gate and dual control apply; calls still require `certs:issue` and an `Idempotency-Key`, and are audited as `mcp.tool.write` (proposals awaiting approval as `mcp.tool.proposed`). |
| `TRSTCTL_AI_RATE_MAX` | `60` | Per-caller MCP tool-call budget per window. |
| `TRSTCTL_AI_RATE_WINDOW_SECONDS` | `60` | MCP tool-call rate window in seconds. |
| `TRSTCTL_AI_MODEL_MODE` | `off` | `off`, `local`, or `cloud`. `off` means no model adapter and no prompt egress. |
| `TRSTCTL_AI_MODEL_RUNTIME` | — | Local runtime label, required with `mode=local`: `ollama` or `vllm`. |
| `TRSTCTL_AI_MODEL_PROVIDER` | — | Cloud/gateway provider label, required with `mode=cloud`. |
| `TRSTCTL_AI_MODEL_ENDPOINT` | — | Completion endpoint. Local `http://` endpoints must be loopback; otherwise use HTTPS. Cloud endpoints must be HTTPS. URL userinfo is rejected so credentials are not stored in config. |
| `TRSTCTL_AI_MODEL_NAME` | — | Model name sent to the configured endpoint. Required with `mode=local` or `mode=cloud`. |
| `TRSTCTL_AI_MODEL_ALLOW_EGRESS` | `false` | Required as `true` with `mode=cloud`; invalid for `off` and `local`. |

Ollama local mode sends the native generate shape to the endpoint. vLLM and cloud
mode send an OpenAI-compatible chat-completions shape. Every model path goes
through the boundary redactor and residual-secret refusal gate before the HTTP
request is made; if no model is configured, the answer remains citation-grounded
and air-gapped.

## Served protocol listeners

ACME, EST, SCEP, CMP, SPIFFE, SSH, and KMIP protocol surfaces are opt-in until they are
explicitly bound to a tenant. That startup check is intentional: a public protocol
endpoint must know the tenant it acts for before it is exposed. KMIP is a raw mTLS TCP
listener, not an HTTP route, so it additionally requires server certificate/key files
and a client CA trust anchor, unless client registrations serve each tenant's own
clients.

For the blank evaluation stack, `TRSTCTL_PROTOCOLS_PROFILE=eval` is a bounded shortcut:
it assembles ACME, EST, SCEP, CMP, SSH, TSA, and SPIFFE for exactly
`TRSTCTL_PROTOCOLS_EVAL_TENANT_ID`. Startup registers that explicitly configured
evaluation tenant through the event log before first issuance; a later startup
verifies its retained registration. It cannot automatically recreate a previously
registered tenant after erasure or missing projection state. Production settings
and arbitrary SSO tenant claims do not create tenants. Those responders stay behind a closed runtime gate
until a tenant-authenticated operator activates them in the first-run wizard or with
`POST /api/v1/setup/protocols/activate`. Activation appends an immutable tenant event
before the HTTP routes and SPIFFE socket become reachable. SSH status, certificate
preview, issuance and new privileged SSH sessions wait for that same activation.
Restarting the server replays the saved decision. The shortcut never enables KMIP.
The profile also turns on the workload socket, and a Unix socket path has a hard
length limit: 103 bytes on macOS and 107 on Linux, measured on the real location
(`/private/tmp/...`, not `/tmp/...`, on macOS). When the socket sits under a long
working directory, startup stops with a path-too-long error. Set
`TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH` to a short absolute path in a private
`0700` directory, for example `/run/trstctl-spiffe/workload.sock` on Linux or
`/private/tmp/trstctl-spiffe/workload.sock` on macOS, and start again.
Production can omit `PROFILE` and use
the individual toggles below. To try a full certificate journey against an endpoint
of your own, from discovery to a signed audit export, run
[`trstctl evaluate`](operations/evaluate.md).

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_PROTOCOLS_PROFILE` | — | Set to `eval` only for the guided evaluation profile. Empty keeps the exact individual, default-off production toggles. The profile needs a short workload socket path: see `TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH` below. |
| `TRSTCTL_PROTOCOLS_EVAL_TENANT_ID` | — | Required with `PROFILE=eval`; binds every eval responder and its activation event to one tenant. |
| `TRSTCTL_PROTOCOLS_EVAL_SPIFFE_TRUST_DOMAIN` | `eval.trstctl.local` | SPIFFE trust domain used by the eval profile. The explicit SPIFFE setting below remains the production control. |
| `TRSTCTL_PROTOCOLS_ACME_ENABLED` / `…_TENANT_ID` | `false` / — | Serve ACME at `/directory` + `/acme/...` for the named tenant. |
| `TRSTCTL_PROTOCOLS_ACME_EAB_REQUIRED` | `false` | Require RFC 8555 External Account Binding on ACME `newAccount`; `/directory` advertises `externalAccountRequired`. |
| `TRSTCTL_PROTOCOLS_ACME_EAB_KEY_ID` | — | Public EAB `kid` accepted by the ACME server. The single env shortcut configures one key; JSON config can carry multiple `protocols.acme_eab.keys`. |
| `TRSTCTL_PROTOCOLS_ACME_EAB_HMAC_KEY` / `…_FILE` | — | Byte-backed HS256 HMAC key for the EAB `kid`; use the file form for production secret injection. The key file holds the key bytes themselves (surrounding whitespace is trimmed), not base64. The ACME client is given the base64url encoding of the same bytes, without padding. Use at least 16 random bytes. |
| `TRSTCTL_PROTOCOLS_ACME_VALIDATION_PRIVATE_CIDRS` | — | `protocols.acme_validation.private_cidrs`: comma-separated private or loopback networks (for example `172.28.0.0/24`) that ACME HTTP-01 and TLS-ALPN-01 validation may connect to. Each must lie inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `fc00::/7` or `::1/128` and be a network address. Empty (the default) validates public addresses only. Link-local and cloud metadata addresses stay refused, and a redirect is checked by the same rule. See [ACME for a private network](features/acme-and-dns.md#acme-for-a-private-network). |
| `TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER` | — | `protocols.acme_validation.resolver`: a DNS server as `host:port` (for example `172.28.0.53:53`) that answers every DNS lookup of validation and of the DNS-01 preflight (challenge TXT, the CNAME of a delegation, CAA, HTTP-01 host names), for orders at trstctl and at external CAs, for a network whose names the control plane's own resolver does not know. CAA is read from the name up to its top-level domain, and a lookup that fails (timeout, SERVFAIL, REFUSED) refuses the order, so use a resolver that answers for the parent zones too. Before an external CA is asked, this resolver also says where the zone's name servers are; when it is set and the published record is never seen, the CA is not asked. See [DNS-01](features/acme-and-dns.md#proving-control-without-a-web-server-dns-01-f69). Empty uses the system resolver. |
| `TRSTCTL_PROTOCOLS_ACME_DNS_PERSIST_ISSUER_DOMAINS` | — | Comma-separated issuer domain names (`protocols.acme_dns_persist.issuer_domain_names`) that turn on dns-persist-01: an applicant's standing `_validation-persist` TXT record must name one of them and its ACME account. Empty keeps the challenge off. |
| `TRSTCTL_PROTOCOLS_ACME_DNS_PERSIST_ACCOUNTURI_FORM` | `account_url` | How a dns-persist-01 record names its account (`protocols.acme_dns_persist.accounturi_form`): `account_url` takes the account URL; `hashed` takes draft-ietf-acme-dns-persist-02's hashed `accounturi`, advertises `accountHashPrefix` in the directory and refuses an account URL (P1-ACCOUNTURI). |
| `TRSTCTL_PROTOCOLS_ACME_DNS01_PRIVATE_EGRESS_CIDRS` | — | Operator ceiling for tenant DNS-01 provider endpoints (`protocols.acme_dns01_private_egress_cidrs`). Each comma-separated CIDR must fit inside a private or loopback range. Empty denies private DNS-01 egress. A tenant config must separately set `allow_private_endpoint: true` and narrower `private_egress_cidrs`, and its writer needs `egress:private`. The outbox worker checks the current ceiling again on every attempt. HTTP providers use a guarded client; use HTTPS when sending credentials. The RFC 2136 provider sends UDP to its guarded `server`. |

Each `protocols.acme_eab.keys[]` entry can set `allowed_identifiers`, `profile`,
`max_orders`, an RFC 3339 `not_after`, and `disabled`. DNS scopes accept exact
names and `*.suffix`, including the apex. Mail scopes accept `@domain`,
`@*.domain`, and exact mailboxes (P15-L3). The server refuses and records
orders outside the scope, past the quota, or after the validity window. Set
the scope and profile pin in per-key structured config. See
[ACME external account bindings](features/acme-and-dns.md).

For an internal ACME profile with `acme_auth_mode: trust_authenticated`, set
`protocols.acme_eab.required: true` and pin each internal enrollment credential
to that profile in `protocols.acme_eab.keys[].profile`. Set `allowed_identifiers`
to the intended internal names. Put the HMAC key in a 0600 file and reference it
with `protocols.acme_eab.keys[].hmac_key_file`. Set `ca.default_profile` when
the internal profile should be the mount default. Accounts still need a
matching pin on that mount. The server checks the current pin and active
profile both when it admits the order and when it finalizes the certificate.

An ACME order accepts at most 100 distinct identifiers. The source order budget
is checked before domain-validation policy lookups. Pending authorizations and
challenges have separate account and external-account-credential shares; invalid
or deactivated work releases its pending share while its event history remains.

| `TRSTCTL_PROTOCOLS_ACME_MAX_NONCES` | `4096` | Maximum outstanding ACME replay nonces retained by the tenant-bound ACME mount. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNTS` | `2048` | Maximum ACME accounts retained by the tenant-bound ACME mount. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_ORDERS` | `4096` | Maximum pending ACME orders retained before the server returns ACME `rateLimited` (429). Invalidated orders no longer spend the pending share. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_AUTHORIZATIONS` | `8192` | Maximum pending ACME authorizations retained across pending orders. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_CHALLENGES` | `24576` | Maximum pending ACME challenge records retained across pending authorizations. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_ORDERS_PER_ACCOUNT` | `128` | Per-account pending-order cap, independent from source-IP budgets. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_AUTHORIZATIONS_PER_ACCOUNT` | `200` | Per-account share of pending authorizations. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_CHALLENGES_PER_ACCOUNT` | `600` | Per-account share of pending challenges. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_AUTHORIZATIONS_PER_EAB` | `400` | Pending authorizations shared by every account bound to one external account credential. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_CHALLENGES_PER_EAB` | `1200` | Pending challenges shared by every account bound to one external account credential. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNT_MUTATIONS_PER_ACCOUNT` | `60` | Per-account update/key-change budget per hour. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNT_MUTATIONS_PER_TENANT` | `600` | Tenant-wide update/key-change budget per hour. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_NEW_NONCES_PER_SOURCE` | `120` | Per-source newNonce budget per source window. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_NEW_ACCOUNTS_PER_SOURCE` | `20` | Per-source account-creation budget per source window. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_NEW_ORDERS_PER_SOURCE` | `60` | Per-source order-creation budget per source window. |
| `TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNT_MUTATIONS_PER_SOURCE` | `60` | Per-source account update/key-change budget per source window. |
| `TRSTCTL_PROTOCOLS_ACME_SOURCE_WINDOW_SECONDS` | `600` | Source-budget window for ACME nonce/account/order creation. |
| `TRSTCTL_PROTOCOLS_ACME_NONCE_TTL_SECONDS` | `600` | TTL for unused ACME replay nonces before the request-time janitor drops them. |
| `TRSTCTL_PROTOCOLS_ACME_STATE_TTL_SECONDS` | `86400` | TTL for pending ACME order/authorization/challenge state before the request-time janitor drops it. |
| `TRSTCTL_PROTOCOLS_EST_ENABLED` / `…_TENANT_ID` | `false` / — | Serve EST at `/.well-known/est/...` for the named tenant. |
| `TRSTCTL_PROTOCOLS_EST_MTLS_ADDR` | — (off) | Also serve EST renewals on a second HTTPS listener at this address that requires a client certificate issued by the enrollment CA. On it, `/.well-known/est/simplereenroll` renews a certificate that EST enrollment obtained from the platform issuing CA for the EST mount's tenant, authenticated by that certificate alone (no bootstrap token): the certificate must list clientAuth (and not anyExtendedKeyUsage), be issued directly by the enrollment CA, be known to the issued-certificate ledger and neither revoked nor pending revocation there (as the OCSP responder reads it), and match a non-revoked inventory row of the tenant; the renewal CSR must carry the certificate's identifiers. `/simpleenroll` and `/serverkeygen` answer `403` on this listener (enroll on the main listener with the bootstrap credential); `/cacerts` and `/csrattrs` still answer. The main listener never requests a client certificate, so browsers are not prompted. Uses the same server identity and TLS floor as the main listener; refused under `server.tls.mode=disabled`. |
| `TRSTCTL_PROTOCOLS_SCEP_ENABLED` / `…_TENANT_ID` | `false` / — | Serve SCEP at `/scep` for the named tenant. |
| `TRSTCTL_PROTOCOLS_SCEP_PLAIN_HTTP` | `false` | `protocols.scep_plain_http`: also serve SCEP on the plain-HTTP publication listener (`ca.publication_http_addr`) for clients such as `sscep` and network devices that speak SCEP only over `http`. SCEP messages are signed and encrypted themselves (RFC 8894). The listener serves nothing else of the API, and not the per-device challenge page. Needs `ca.publication_http_addr` and SCEP enabled, or startup fails. See [SCEP over plain HTTP](features/enrollment-protocols.md#scep-over-plain-http). |
| `TRSTCTL_PROTOCOLS_CMP_ENABLED` / `…_TENANT_ID` | `false` / — | Serve CMP at `/cmp` for the named tenant. |
| `TRSTCTL_PROTOCOLS_CMP_CLIENT_TRUST_ANCHOR_FILE` | — | PEM trust anchors for client PKIMessage protection. Without anchors, served CMP refuses every request, so set this before the first one. CMP serves `p10cr` only. |
| `TRSTCTL_PROTOCOLS_CMP_RENEWAL_ENROLLMENT_PROTOCOLS` | `cmp` | Comma-separated enrollment paths whose certificates may protect a CMP request, in addition to CMP's own: `est`, `scep`. A certificate that CMP issued can always renew over CMP, whatever else is listed, so `est` alone means CMP and EST. The settings file key is `protocols.cmp_renewal_enrollment_protocols`. Use it for devices that move to CMP from those protocols. A certificate another path issued is refused with `cmp_renewal_path_denied`. |
| `TRSTCTL_PROTOCOLS_CMP_ALLOW_RA_ENROLLMENT` | `false` | Let an authenticated CMP client enroll names that its own protection certificate does not carry, as a registration authority does. Off, a CSR may ask only for names that the protection certificate asserts. |
| `TRSTCTL_PROTOCOLS_CMP_CLIENT_CRL_FILE` | — | PEM bundle of complete, current CRLs signed by each external issuer on a CMP protection chain. Required for external CA leaves; reread per request. A trstctl-issued protection leaf instead uses the tenant's live CA ledger. |
| `TRSTCTL_PROTOCOLS_TSA_ENABLED` / `…_TENANT_ID` | `false` / — | Serve RFC 3161 timestamp evidence for the named tenant through the signer-held timestamping key, instead of minting inventory certificates. |
| `TRSTCTL_PROTOCOLS_RA_KEY_FILE` | `data/protocols/ra-transport.key` | Sealed SCEP/CMP RA identity: the SCEP encryption key and the three CA-issued RA certificates (the reply-signing keys stay in the signer). Put this on shared persistent storage in HA so replicas use the same cached-client RA material. The server rewrites it when it renews the identity. |
| `TRSTCTL_PROTOCOLS_TSA_CERT_FILE` | `data/protocols/tsa.crt` | Where the TSA's timestamping certificate is persisted, so it stays stable across restarts and is shared across HA replicas. Required when TSA is enabled. |
| `TRSTCTL_PROTOCOLS_KMIP_ENABLED` / `…_TENANT_ID` | `false` / — | Serve the KMIP mTLS listener for the named tenant: AES-256 symmetric keys, and RSA/ECDSA key pairs that sign and verify on the server (see [Secrets](features/secrets.md)). |
| `TRSTCTL_PROTOCOLS_KMIP_ADDR` | `:5696` | TCP listen address for KMIP. |
| `TRSTCTL_PROTOCOLS_KMIP_CERT_FILE` | — | PEM server certificate chain for the KMIP listener. Required when KMIP is enabled. |
| `TRSTCTL_PROTOCOLS_KMIP_KEY_FILE` | — | PEM private key for the KMIP listener certificate. Required when KMIP is enabled. |
| `TRSTCTL_PROTOCOLS_KMIP_CLIENT_CA_FILE` | — | PEM CA bundle used to verify KMIP client certificates. Required when KMIP is enabled, unless client registrations are on; then it serves the CA-issued clients of `…_TENANT_ID`. Certificates signed by the deployment's issuing CA must also have good standing in that tenant's issuer ledger on each handshake and frame. External client CA revocation is not checked; use a tenant-dedicated CA, remove a registered client, or replace the trust bundle and restart the listener in client-CA mode. |
| `TRSTCTL_PROTOCOLS_KMIP_CLIENT_REGISTRATIONS` | `false` | Serve every tenant's registered KMIP clients on this listener: a client's first request binds its own certificate with its tenant's one-time enrollment (`/api/v1/kmip/clients`). The tenant ID and client CA become optional. |
| `TRSTCTL_PROTOCOLS_KMIP_SHARED_OBJECTS` | `false` | Let every KMIP client of a tenant use every object of that tenant, for clusters that share keys. Off by default: an object is usable only by the client that created it (a registration, or a CA-issued client's subject). Owners are recorded and audited either way; objects recorded before owners existed stay usable by every client. |
| `TRSTCTL_PROTOCOLS_SPIFFE_ENABLED` / `…_TENANT_ID` | `false` / — | Serve the SPIFFE Workload API UDS for the named tenant. Requires `TRSTCTL_PROTOCOLS_SPIFFE_TRUST_DOMAIN`. |
| `TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH` | `/run/trstctl-spiffe/workload.sock` | Absolute UDS path for the SPIFFE Workload API when enabled. The socket directory must be owned by the control-plane uid and mode `0700`; the server creates a missing final directory but does not change permissions on an existing one. Its ancestors must be owned by root or the service uid and must not let other users replace path entries. A root-owned sticky temporary ancestor is accepted for an explicitly configured test path. The server refuses a symlink, regular file, foreign-owned socket, or live listener already at the socket path; an owned stale socket is removed. An unsafe path stops startup rather than leaving an advertised Workload API unserved. Prepare a private directory before enabling SPIFFE on a nonroot host without write access to `/run`. |
| `TRSTCTL_PROTOCOLS_SPIFFE_TRUST_DOMAIN` | — | SPIFFE trust domain, for example `example.org`. Required when SPIFFE is enabled. |
| SPIFFE X.509 trust certificate | `<TRSTCTL_CA_CERT_FILE>.spiffe-<tenant-id>` | Public certificate for the enabled tenant's signer-held Workload API CA. Persist and restore it with signer custody across restarts and serving nodes; a missing or mismatched certificate stops startup. The Workload API bundle contains this tenant certificate, not the platform issuing CA. |
| `TRSTCTL_PROTOCOLS_SPIFFE_OIDC_ISSUER_URL` | — | Public https base URL (no trailing slash, query or user) at which the token-exchange tenant's OpenID issuer is published as `<base>/oidc/<tenant-id>`, so clouds can trust exchanged workload tokens (N5). Empty publishes no issuer. |
| `TRSTCTL_PROTOCOLS_SPIFFE_JWT_KEY_ALGORITHM` | `ES256` | Algorithm of the JWT-SVID and exchanged-token signing keys the signer creates: `ES256` (ECDSA P-256) or `RS256` (RSA-2048) for a relying party that accepts only RS256 (OD-6). Applies to keys created from then on (the first key and each rotation's); a key already in the signer keeps its algorithm. |
| `TRSTCTL_PROTOCOLS_SPIFFE_SERVE_LOCAL_WORKLOADS` | `false` | Keep the control plane's own Workload API socket issuing SVIDs to workloads on the control-plane machine (`protocols.spiffe.serve_local_workloads`). Off, the socket serves trust bundles and JWT validation only and refuses `FetchX509SVID`/`FetchJWTSVID`, naming the host agent's `--workload-api-socket`; every refusal and, when on, every issuance is recorded as `spiffe.workload_api.local_socket_used`. The eval profile turns it on. |
| `TRSTCTL_PROTOCOLS_SPIFFE_X509_SVID_TTL` | `1h` | Lifetime of a Workload API X.509 identity, from `5m` to `24h` (`protocols.spiffe.x509_svid_ttl`; an entry can set its own). |
| `TRSTCTL_PROTOCOLS_SSH_ENABLED` / `TRSTCTL_PROTOCOLS_SSH_TENANT_ID` | `false` / — | Serve the SSH CA JSON endpoints and KRL for the named tenant. |
| `TRSTCTL_PROTOCOLS_SSH_USER_PRINCIPALS` | — | Comma-separated login names that a direct SSH user certificate may name, matched exactly (`protocols.ssh_user_principals`). Empty refuses direct user certificates. |
| `TRSTCTL_PROTOCOLS_SSH_HOST_PRINCIPALS` | — | Comma-separated host names that the CA may certify, matched exactly (`protocols.ssh_host_principals`). Empty turns host certificates off. |
| `TRSTCTL_PROTOCOLS_SSH_USER_CERTIFICATE_RULES` | — | JSON list saying who may ask the direct SSH user certificate route for which listed login names, and for how long: `[{"roles":["operator"],"principals":["deploy"],"max_ttl":"1h"}]`. See [SSH](features/ssh.md). |

Before restarting a host that serves CMP, run `trstctl --check-config` as the
service account with the same settings and file mounts. This includes the
evaluation profile. The check reads each configured client trust and revocation
file (regular PEM files up to 2 MiB each, with at most 32 revocation lists).
If it names a setting, correct that path, its read permissions or the file
contents and check again before restarting.

A summary showing `unset (enrollment refused)` means the CMP listener can run
but has no trusted client identities. Set
`TRSTCTL_PROTOCOLS_CMP_CLIENT_TRUST_ANCHOR_FILE` to the intended public
certificates. For devices signed by an external CA, also set
`TRSTCTL_PROTOCOLS_CMP_CLIENT_CRL_FILE`. The check parses certificates and
checks revocation list scope and dates. Complete a permitted enrollment with
a real client to verify the actual chain, revocation signatures, issuer coverage
and tenant policy. Replace revocation lists atomically before they expire.
The service rereads them on external enrollment. Restart to change trust anchors.

Host agents deliver workload identities through `protocols.spiffe.entries` in the
config file (there is no environment variable for a list). Each entry binds a
workload's SPIFFE ID, inside `protocols.spiffe.trust_domain`, to the selectors the
host agent must observe of the calling process and to the agent, by the name it
enrolled with, whose `--workload-api-socket` may deliver it:

```yaml
protocols:
  spiffe:
    enabled: true
    tenant_id: 11111111-1111-1111-1111-111111111111
    trust_domain: example.org
    entries:
      - spiffe_id: spiffe://example.org/payments
        selectors: ["unix:uid:1000", "unix:path:/usr/local/bin/payments"]
        agent: host-a
```

Every selector must be observed: `unix:uid:<n>`, `unix:gid:<n>` or
`unix:path:<executable>`; a bare `unix` would match every process on the host and is
refused. On Linux the agent observes `unix:path` only when it can verify that the
live connecting process shares the agent's mount namespace. The kernel's UID and
GID selectors remain available when the executable path cannot be verified.
An entry that names `unix:path` must also name `unix:uid`: the path is the
executable at attestation time and does not separate the processes of one user,
so a path-only entry is refused at load.
The control plane scopes each entry to that agent's own certificate identity,
so no other agent can obtain it and the control plane's own socket never serves it.
An entry outside the trust domain, in the reserved `/_trstctl` namespace, with no
selectors or no agent, or repeated for the same agent is refused at start. Entries are
read at start, so a change takes a restart. A host agent learns the change at its next
heartbeat after that restart: it stops serving an identity whose entry is gone, closes
the streams that carry it and forgets the key, and renews one whose entry changed.
`trstctl-cli workloads identities list` shows for each host when it took the change.
To switch an identity off without a restart, revoke it; it stays off until a release
(see [What to do when an identity leaked](runbooks/leaked-identity.md#workload-api-identity)).

An X.509 identity lasts one hour. Set `protocols.spiffe.x509_svid_ttl`
(`TRSTCTL_PROTOCOLS_SPIFFE_X509_SVID_TTL`) from `5m` to `24h`, or `x509_svid_ttl`
on one entry. A workload renews at half of the lifetime. A shorter time ends a
leaked copy sooner for receivers that do not check revocation, and asks more often.

## Agent mTLS channel

The served agent gRPC channel is a real listener the control plane exposes for
steady-state agent heartbeat, renewal, and command fan-out (WIRE-004 / OPS-005) —
separate from the one-shot bootstrap enrollment path, which always works. It is
**off by default**; enabling it without a configured signer (the agent CA is
custodied there) is a startup error. At startup the agent CA's key must pass the
weak-key checks and the signer must prove it holds that key by signing a fresh
challenge; either failure stops startup with `startup binding agent CA (signer
handle "agent-ca"): ...` naming the check.

Both the gRPC and HTTPS renewal listeners request a 24-hour server certificate
from the existing agent CA. Each listener renews when half of its current leaf's
remaining validity has elapsed. Certificate renewal retains the same local
transport key and CA trust; connected agents do not need new trust bundles.
The transport key is held in locked memory and destroyed when the listener stops.
The gRPC agent verifies the CA chain, configured server name, and the control
plane's `spiffe://trstctl/system/agent-channel` URI SAN. Gateway serving
certificates carry their gateway agent URI instead, and the gateway issuer
reserves the configured agent-channel server name. Upgrade the control plane
before agents that require this URI SAN.

The agent writes its own identity key (`--key`) to a new private file and renames it over
the old one, so an existing file's looser mode or owner is replaced and a symbolic link at
that path is replaced, not written through. On Unix the agent refuses to start from a key
that is a link or not a regular file, that other accounts can read, or that its group can
write (group read stays allowed for a Kubernetes `fsGroup` volume): run `chmod 600` on the
key file of an existing install that has a looser mode.

A failed signer request keeps the previous certificate until its actual expiry.
One worker per listener retries between once a second and once every 30 seconds;
TLS handshakes do not wait for those requests. Expiry still blocks fresh verified
connections. Restoring the signer lets the worker recover without a control-plane
restart. Monitor the
[listener expiry and issuance metrics](observability.md#metrics) before expiry
interrupts agent claims and application-certificate delivery. The agent CA itself lasts
10 years and is renewed for the same key; agents learn the new certificate by themselves
([details](operations.md#the-certificates-trstctl-signs-for-itself)).

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_AGENT_CHANNEL_ENABLED` | `false` | Mounts the served agent mTLS gRPC channel on `TRSTCTL_AGENT_CHANNEL_ADDR`. Requires a configured signer. |
| `TRSTCTL_AGENT_CHANNEL_ADDR` | `:9443` | The agent channel's mTLS gRPC listen address. |
| `TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS` | empty | Exact externally reachable `host:port` the API returns with a one-time enrollment token and the console places in `--server`. This is intentionally separate from the listen address because Compose, Kubernetes Services, load balancers, and tunnels can remap the port. When empty, the console refuses to guess a runnable command. A non-loopback host also requires `TRSTCTL_AGENT_CHANNEL_SERVER_NAME`. |
| `TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR` | `:9444` | Dedicated embedded-client HTTPS renewal listener. Served only when the channel is enabled, uses the same signer-custodied agent CA, and requires a verified agent client certificate. |
| `TRSTCTL_AGENT_CHANNEL_SERVER_NAME` | empty (loopback SANs only) | DNS SAN the channel's server certificate carries — the name agents pin/verify as their `--server-name`. Loopback SANs are always added so a co-located agent can verify a `localhost` connection. |
| `TRSTCTL_AGENT_CHANNEL_CA_CERT_FILE` | `data/ca/agent-ca.crt` | Where the agent CA certificate is persisted, so an agent's pinned signer key does not change on restart. The shipped container sets `WORKDIR /`, so this default resolves to the persistent `/data/ca/agent-ca.crt`; Compose and Helm also set that absolute path explicitly. |
| `TRSTCTL_AGENT_CHANNEL_HEARTBEAT_INTERVAL` | `30s` | Next-beat hint returned to agents. Agents wait between 80 and 100 percent of the hint between heartbeats, so a fleet never beats in step. Each agent may sustain one heartbeat per 75 percent of the hint, plus a burst of eight; a faster agent is answered `ResourceExhausted` with a retry delay and nothing is recorded. |
| `TRSTCTL_AGENT_CHANNEL_CLOCK_SKEW_WARNING` | `2m` | How far an agent's clock may be from the control plane's, measured on each heartbeat, before the agent is flagged: the heartbeat's answer tells the agent, the Agents page and `GET /api/v1/agents` name it, and `trstctl_agents_clock_skewed_total` (alert `TrstctlAgentClockSkew`) counts it. Agents still time their own certificate renewal by their own clock. |
| `TRSTCTL_AGENT_CHANNEL_RENEW_EXPIRED_FOR` | `0` (never) | How long after its certificate has ended an agent may still renew it, at most `720h`. The agent can do nothing else with that certificate, and only its latest one counts. Off, an agent that was cut off for more than a day [enrolls again with a new token](troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off). Set it to bring a whole fleet back after an outage, or for hosts that are often off for days. |
| `TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS` | empty | Comma-separated, explicit allowlist of estate-touching jobs agents may claim. Empty fails closed. |
| `TRSTCTL_AGENT_CHANNEL_MAX_LIVE_CLAIMS_PER_AGENT` | `0` (no quota) | Most leases one agent may hold at once. At the cap the channel withholds new claims for that agent until a lease completes, fails or lapses; the Agents page shows the held count against it. The shared agent bulkhead still bounds the channel as a whole. |
| `TRSTCTL_AGENT_CHANNEL_UPGRADE_PUBLISHER_KEY_FILE` | empty | Path to the upgrade publisher's Ed25519 public key (one `PUBLIC KEY` PEM block). Empty permits observe-only campaigns but refuses staged campaigns with executable artifacts. Each artifact must carry a signature over its sha256. Without it, official builds of the control plane trust the official agent release key. |
| `TRSTCTL_AGENT_CHANNEL_RELEASES_DIR` | `/usr/share/trstctl/agent-releases` when present | Folder of official agent releases, one folder per version, that campaigns roll out and agents download from this control plane. See [official agent builds](install.md#official-agent-builds). |
| `TRSTCTL_AGENT_CHANNEL_PROBE_SCANNED_CERTIFICATES` | `false` | Keep the public bytes of certificates relays find in network scans, with the first issuers served after them, and check each such certificate's own serial at its CRL and OCSP endpoints during revocation health probing. Adds outbound CRL and OCSP requests from relays. |

**Which work agents may claim.** `agent_channel.claimable_job_kinds`, or its
comma-separated `TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS` environment form,
lists the estate-touching job kinds enrolled agents may lease and execute:
`connector.deploy`, `connector.test`, `connector.rollback`, `endpoint.renew`,
`endpoint.contain`, `endpoint.purge`, `connector.takedown`,
`endpoint.verify`, `discovery.run`, `revocation.probe`, `adcs.inventory`,
`adcs.ca_database`, `adcs.forest_read`, `adcs.revoke`, `adcs.request.decide`, `trust.distribute`, `cmdb.sync`, `mdm.sync`,
`ticket.sync`, and `agent.upgrade`.
Enabling `endpoint.contain` also enables `endpoint.recovery_check`, the
read-only check of whether a stopped listener can come back that a replacement
reads after a containment. Enabling `endpoint.renew` also enables
`endpoint.installation_check`, the read-only check that a certificate the
requester installed is in place with its own key and served on the listener
before managed renewal starts. Enabling `endpoint.renew`, `connector.deploy` or
`endpoint.verify` also enables `endpoint.local_verify`, the hourly check in which a
host's own agent looks again at a listener that only that host can reach, such as
`127.0.0.1:443`.

Empty is the default and means the job ledger is served but hands nothing out.
Enable a kind when its agent-side executor ships; enabling one earlier fills the
queue with work nothing can perform while the control plane's own worker stops
doing it. Anything outside that list is dropped even if you write it here, so
`ca.issue` and `notification.expiry` cannot be moved onto a host — those are the
control plane's own effects. `GET /api/v1/operations/jobs` and the Operations
console show what is waiting, what an agent holds, and how long the oldest job has
waited.

**Who published the upgrade.** `agent_channel.upgrade_publisher_key_file`, or
`TRSTCTL_AGENT_CHANNEL_UPGRADE_PUBLISHER_KEY_FILE`, pins the Ed25519 public key
of whoever publishes agent builds. Opening a staged upgrade campaign requires
this key and refuses any artifact that does not carry that publisher's signature
(`artifacts[].signature`, base64). The signed message is six fields, each ended
by one zero byte: `trstctl.agent-upgrade.v1`, `trstctl-agent`, the campaign's
`target_version`, the artifact's `os` and `arch` in lower case, and its
`sha256` in lower-case hex. A signature therefore covers one build of one
version for one platform; the same digest under another version or platform
label is refused, by the control plane and by the agent, which checks its own
platform. A signature over the digest alone, the earlier form, is refused:
re-sign published artifacts. An observe-only campaign has
no artifacts and needs no key. Each agent trusts the key in its
owner's consent file, else the official one
([upgrade agents](install.md#upgrade-agents-from-the-control-plane)).
The agent verifies the signature before fetching and the digest before staging.
Opening or resuming a campaign and assigning rollout rings require
`agents:relay.grant`; routine `agents:write` can pause a running campaign but
cannot start or resume executable delivery. A scoped automation token needs the
privileged grant even for an observe-only campaign, because its ring membership
and later resume controls the same fleet rollout.

**Access gateways upgrade too, after draining (A278).** A gateway-role agent started with
`--self-upgrade` takes `agent.upgrade` (and its `agent.self_check`) like host agents and
network relays. A gateway in a gateway pool drains first: while its upgrade is queued it
takes no new sessions, and it is handed the upgrade only once the sessions it owns have
ended — their recordings finalized and sealed — so an upgrade cuts no session. The
campaign waits for a draining gateway, bounded by its sessions' deadlines, rather than
scoring it silent.

**Revocation checks for scanned certificates.** `agent_channel.probe_scanned_certificates`,
or `TRSTCTL_AGENT_CHANNEL_PROBE_SCANNED_CERTIFICATES`, is off by default. When on, a
relay's TLS discovery sweep returns the public bytes of each leaf it finds and of up to
four issuers served after it, the control plane keeps only bytes that hash to what the
relay reported, and the revocation health scheduler checks each such certificate's own
serial at its CRL distribution points and OCSP responders against the served issuer that
signed it, when the tenant already holds that issuer or it is signed by one the tenant
holds (a certificate and CA a scanned host made for itself are never probed); up to 256
scanned certificates per tenant per sweep. The relay fetches the URLs a scanned
certificate names, so run such a relay with `--relay-egress-allow` (C0474). A `cloud_certificate`
discovery run keeps the same public bytes under the same rule: the certificate the
provider returned, only when it hashes to the certificate it listed, and up to four
issuers returned after it. AWS ACM and GCP Certificate Manager return the chain; Azure
Key Vault returns the certificate alone, so its issuer must be one the tenant knows. The
answers appear on the certificate's detail. Relays older than the setting return no
bytes.

**How much one agent may hold.** `agent_channel.max_live_claims_per_agent`, or
`TRSTCTL_AGENT_CHANNEL_MAX_LIVE_CLAIMS_PER_AGENT`, caps the unexpired leases a
single agent may hold at once. At the cap the channel withholds new claims for
that agent until one of its leases completes, fails or lapses; below it a claim
batch is trimmed to the slots left. Zero, the default, sets no per-agent quota
and leaves the shared agent bulkhead as the only cap. The Agents page shows each
agent's live claims against the quota, so a withheld claim is visible there
rather than inferred from a queue that stops moving.

The evaluation Compose stack enables only `discovery.run`, `endpoint.verify`, and
`connector.test`, matching the safe actions its blank-stack console offers. It does
not enable `connector.deploy`; an evaluation install must not gain appliance-write
authority merely because it started successfully. A host-family `connector.test`
uses the enrolled host agent's local exec profile to validate roots and commands and
performs only a read-only TLS handshake; it cannot write or reload. Production
remains empty and fail-closed until an operator chooses each kind.

See [Getting started](getting-started.md) for the blank Compose stack's published
agent-channel port and the local CA-pinning steps to reach it from an agent CLI.

**Control-plane HTTPS trust.** Agent enrollment, SSH KRL retrieval, CSI secrets,
and secret rendering accept the configured API CA with normal hostname checks.
When their verified chain ends at the signer-custodied `trstctl Agent CA`, the
leaf must also carry the control-plane agent-channel URI SAN. The agent's gRPC
channel uses the same role check. A bundle containing both the API CA and agent
CA therefore keeps the two server identities distinct. Startup rejects a
persisted agent CA certificate whose signing profile or subject no longer
matches that identity.

**Private HTTPS targets reached by a network relay.** The agent's
`--ca-bundle` authenticates the control plane only. If an appliance, CMDB, or
other relay target uses an internal CA that the relay host does not already
trust, start the network agent with `--relay-claim --relay-ca-bundle
/path/to/appliance-ca.pem`. The relay adds the PEM certificates to the host's
normal HTTPS trust roots; it still checks the URL hostname, requires TLS 1.2 or
newer, and refuses credential-bearing redirects. An unreadable or invalid PEM
stops the agent at startup. After startup the relay re-reads the file when it
changes (checked at most every five seconds, before the next request): a valid
replacement is trusted from the next connection with no restart, and an
unusable replacement keeps the bundle that worked and is reported, with the
digest and load time of the bundle in force, in the agent's census on the Agents
page (`reported_relay_ca_bundle` on `GET /api/v1/agents`). Keep the
control-plane CA and appliance CA in separate files so adding appliance trust
does not silently expand bootstrap trust. Windows service installation retains
the relay CA path across service restarts.

**What a relay may reach.** A relay does not run the control plane's SSRF guard,
because the private devices in its segment are exactly what that guard refuses.
It runs its own egress policy on every connection it opens to run a job:
appliance and API calls, endpoint checks, discovery scans, directory (LDAP)
reads and its TLS probes. Link-local addresses, cloud instance metadata
(`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), unspecified and
multicast addresses are always refused. To refuse everything else as well, list
what the relay may reach:

```bash
trstctl-agent --relay-claim --relay-egress-allow 10.20.0.0/16,192.0.2.7,198.51.100.9:8443 ...
```

Entries are CIDRs, addresses and `address:port` pairs (`[fd00::5]:443` for IPv6).
Host names are refused, since a connection sees only the address a name resolved
to. Each request's named destination is checked before it is sent, so a request
carried by `HTTPS_PROXY` is checked too, and each dial's resolved address when it
connects. A refusal is reported with the job, naming the address and the reason.
With an allowlist, list the local listeners a host job reloads (`127.0.0.1`) as
well. The agent prints the policy in force at startup and reports it on its
heartbeat: the Agents page shows what each relay's job connections may reach
(`reported_relay_egress` on `GET /api/v1/agents`, with `restricted` false for a
relay without an allowlist), and Windows service installation retains it across
restarts.

### Diagnose a failed deployment

**Why a deploy failed.** On the relay that handled the job, match the job
number and attempt to the failed step. A certificate can be issued while its
installation fails. Even a completed installation can leave the previous
certificate running. Check the application after recovery.

The control plane receives a fixed message when a connector fails. An
appliance could otherwise echo a credential into the job history. The local log
keeps the newest 200 failed deployments, including installation and live
verification failures during renewal. It records the time, job and attempt,
connector, target, failed step, reason and next action. The steps are `intent`,
`executor`, `redeem`, `material`, `connector`, `configuration`, `reload`,
`sandbox`, `predecessor` and `verify`. Redeemed values, PEM blocks and the
values of authorization headers and credential-shaped fields are removed before
anything is written. The file is mode 0600, beside `--key` as
`deploy-failures.jsonl` unless `--deploy-failure-log` names it, and Windows
service installation retains that flag. Read it on the host:

```bash
trstctl-agent --show-deploy-failures --key /var/lib/trstctl-agent/agent.key
```

If the service uses a custom history file, pass the same absolute path.

```bash
trstctl-agent --show-deploy-failures --deploy-failure-log /var/lib/trstctl-agent/deploy-failures.jsonl
```

A missing log means the history is unavailable at that path. An empty log
means this file contains no failures. Check the selected relay and the path
used by its running service. Relative paths depend on the working directory.
A request refused before deployment, such as a signing refusal, can have a
job record without any installation attempt.

A failed service action may report a permission problem, missing file, busy
listener or syntax error. These are hints from the action. Command output stays
private. Check the configuration and service account on that host, compare the
installed files and the live certificate, and check the latest job result.
A successful retry does not erase the failed attempt.

### Relay-local CRL and OCSP cache

A certificate enrolled with the `network` role may serve revocation data to an
isolated segment. Start it with `--revocation-cache-config <file>`. The JSON file is
limited to 1 MiB, rejects unknown fields, and contains public issuer certificates
and routes—not private keys, tokens, or bind credentials:

```json
{
  "listen": "10.42.0.12:8088",
  "segment": "plant-7",
  "refresh_interval": "5m",
  "issuers": [
    {
      "id": "manufacturing-root",
      "issuer_file": "/etc/trstctl/manufacturing-root.pem",
      "crl": {
        "upstream_url": "https://pki.internal/crl/manufacturing.crl",
        "local_path": "/crl/manufacturing"
      },
      "ocsp": {
        "upstream_url": "https://ocsp.internal/manufacturing",
        "local_path": "/ocsp/manufacturing"
      }
    }
  ]
}
```

Issuer and segment IDs are bounded tokens, every local path must be unique, and the
refresh interval must be between one minute and 24 hours. RFC 1918 and IPv6 ULA
upstreams are allowed because an internal CA is the normal case; loopback,
link-local, metadata-service, multicast, CGNAT, credentials-in-URL, and DNS-rebind
targets remain refused. CRLs are fetched on the refresh interval. OCSP is fetched on
demand and only nonce-free responses are reused. The listener serves no stale or
unverified bytes.

The first mTLS heartbeat already contains the relay's signed, metadata-only cache
status. Read it at `GET /api/v1/revocation/caches` or Protocols → Revocation cache by
segment. That status includes segment, issuer fingerprint, local path, signed time
window, validation time, and request counts. It never includes the upstream URL,
issuer/response bytes, or OCSP request. The older `--crl-cache-*` flags remain for a
single CRL; pair them with `--revocation-cache-segment` so their heartbeat has an
operator-defined segment identity.

An agent runs the shipped connector families it executes — host connectors on
its own machine, appliance and cloud connectors as a network relay — in the WASM
connector sandbox by default: each deploy, readback, rollback, takedown, dry run
or appliance-key operation runs in a fresh instance of the embedded, digest-pinned
connector module, whose only effects are the operations its grant allows, performed
by the agent through the host profile or the relay's HTTP client.
`--connector-isolation=in_process` runs them as trusted code in the agent process
instead; a Windows service keeps the choice across SCM restarts.

On startup the agent prepares the embedded connector module before claiming
deployments, renewals, rollbacks, connector tests or takedowns. These jobs keep
their attempt and lease available while the module compiles. The agent can
send heartbeats and claim independent work, including Windows account
rotation, during this time.

A host exec profile may also name the host's TPM for renewal keys a profile requires
to be TPM-held (TPM-O1): `host_key_tpm` with `tpm_path` (empty uses `/dev/tpmrm0`,
then `/dev/tpm0`), the absolute paths of the TPM attestation key's handle file
(`attestation_key`) and certificate chain (`attestation_cert_chain`), and optional
`attestation_key_auth_file` and `owner_auth_file`. A profile with `host_key_tpm`
must also name allowed roots. See
[Keep host keys in the host's TPM](features/deployment-connectors.md#keep-host-keys-in-the-hosts-tpm).

`key_copies` lets this host give a copy of a new private key to a named agent, for
a named device, in an ordered rollout. Without an entry no key leaves the host, and the entry counts
only while no other account than an administrator can change the profile; see
[a key that two named places share](custody.md#a-key-that-two-named-places-share).

A host exec profile may also carry the host's own rule for the certificates it
installs, `certificate_trust`:

```json
"certificate_trust": {
  "pinned_roots_file": "/etc/trstctl/pinned-roots.pem",
  "allowed_dns_names": ["app-1.example.com", "*.payments.example.com"],
  "allowed_ip_ranges": ["10.20.0.0/16"],
  "allowed_uri_prefixes": ["spiffe://example.com/ns/payments/"]
}
```

With it set, the agent installs a delivered certificate only when its chain leads
to a CA root in `pinned_roots_file`, it is valid now, and every name it carries is
in one of the lists. An exact DNS entry matches that name only; `*.suffix` matches
any name under the suffix, at any depth, and a wildcard certificate name under it.
A list left out allows no name of that kind, and a certificate with a mail address
or another name form the lists cannot express is refused. The check runs before any
key is handled or file written, and the refusal is reported as the job's failure.
The profile is a file on the host: no job, target or control-plane setting can
widen it. Obtain the roots file from the CA's owner directly, not from the control
plane's API, so the host does not depend on whoever runs the control plane to say
which CA it trusts. A profile whose rule cannot be enforced (an unreadable roots
file, a root that is not a CA certificate, no allowed name at all) stops the agent
at startup.

`certificate_trust` may also carry `tenant_approval`, with the tenant's ID
(`tenant_id`) and the absolute path of its sign approver public keys
(`approver_keys_file`). The agent then installs a certificate only with a receipt
showing that approver approved that exact certificate. See
[When someone else runs your control plane](custody.md#when-someone-else-runs-your-control-plane).

For host connector execution, `trstctl-agent --host-exec-profile <file>` also
initializes an encrypted two-generation predecessor ledger. Set
`--host-rollback-dir <absolute-directory>` to choose its durable location; when
omitted it is `host-rollbacks` beside `--key`. Back up or persist that directory
with the agent identity. If it is lost, the exact host predecessor cannot be
reconstructed by the control plane and rollback is refused.

Before restoring a predecessor, the agent requests `rollback_authorize` over its
existing mTLS job channel. The control plane checks the exact job, agent, live
claim attempt, predecessor revocation state, and any bound identity's revocation
or retirement state. The agent opens its saved material only after acceptance.
Use updated control-plane and agent binaries together: an older server does not
understand this request, so an updated agent refuses restoration. Ordinary lease
extension also requires the current claim attempt; an expired or stale attempt
cannot renew its lease. Host rollback still redeems no control-plane credential.

The agent keeps one terminal job report at a time in encrypted `pending-reports`
state beside `--key` until the control plane acknowledges it. A report the control
plane keeps after the job's claim lapsed (a late receipt: the job is offered again as
a new attempt) settles the report but is not acceptance (B4-O1), so a host renewal
keeps its retained key and certificate for the re-offered attempt, which reuses them;
they are released once a report is accepted. If that report cannot
be opened under the agent's current registration (after re-enrollment against a
rebuilt control plane, a changed `--ca-bundle` file or `--server-name`, a missing
sealing key, or damage), the agent keeps running with job claims paused. Heartbeats,
its own certificate renewal and inventory continue. Its executor census reports the
reason (`reported_pending_report_error` on the agent, shown on Agents), and a deploy
or host migration bound to it is refused with HTTP 409 naming the agent. To deliver
the report, restore the previous settings. Otherwise stop the agent and run it once
with the same flags plus `--set-aside-pending-report`: it moves the report, intact and
unsent, to `pending-reports/set-aside-<UTC>.state` and exits, and claims resume when
the agent starts. A report the agent can still send is never moved, unless the control plane refused it: a
report that the control plane keeps refusing is set aside by the agent itself after 15
minutes, with a line in its log, an alert, and the end of its job on the control plane
(the reason is `report_set_aside`), and `--set-aside-pending-report` takes it at once. At
most four set-aside reports are kept. A set-aside report is never sent under the new
registration; the control plane that issued its job retries or fails that job when
the lease expires. To recover one set aside by mistake, stop the agent, restore the
previous settings, and move the file back to `pending-reports/pending.state`.

The control plane validates the complete heartbeat report before recording it.
An invalid executor census returns gRPC `InvalidArgument`; it does not update the
agent's reported capabilities or enter the event log. Correct the agent report
and retry the heartbeat.

## WASM plugins

The WASM plugin surface is off by default. When enabled, the binary admits only signed
modules whose detached Ed25519 signature verifies against the configured trusted keys.
CA plugins become external CA entries of type `wasm-ca`; DNS-provider plugins become a
served ACME DNS-01 provider that tenant provider configs can select; connector plugins
handle matching deployment work from the outbox.
Each CA module also requires a deployment-owned `[plugins.ca_bindings."module-name"]`
section with `tenant_id`, `authority_id`, and `dns_suffixes`. The authority must
already exist as an active managed CA in that tenant; its persistent key stays in
the isolated signer. Startup refuses an unbound CA module or overlapping tenant DNS
namespaces. These bindings are set in the config file, not by a tenant API.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_PLUGINS_ENABLED` | `false` | Load signed WASM plugins at startup. |
| `TRSTCTL_PLUGINS_CA_DIR` | — | Directory containing signed CA plugin modules: `<name>.wasm`, its `<name>.wasm.sig` and its `<name>.wasm.version`. The signature covers a structured statement, not the bare bytes; see the plugin authoring guide. |
| `TRSTCTL_PLUGINS_DNS_DIR` | — | Directory containing signed DNS-provider plugin pairs. Each module becomes a served ACME DNS-01 provider that tenant provider configs can select. |
| `TRSTCTL_PLUGINS_CONNECTOR_DIR` | — | Directory containing signed connector plugin pairs. |
| `TRSTCTL_PLUGINS_DIR` | — | Legacy connector-plugin directory alias. Ignored when `TRSTCTL_PLUGINS_CONNECTOR_DIR` is set. |
| `TRSTCTL_PLUGINS_TRUSTED_KEY_FILES` | — | Comma-separated PEM Ed25519 public keys trusted to sign plugin artifacts. Required when plugins are enabled. |
| `TRSTCTL_PLUGINS_PINNED_DIGESTS` | — | Optional comma-separated SHA-256 artifact digests that must match admitted modules exactly. |
| `TRSTCTL_PLUGINS_HIGH_WATER_FILE` | — | Required when plugins are enabled. A file you own, outside the plugin directories, where the control plane records the newest version and digest it admitted for each module. A signed older module, or a different build at an admitted version, is refused. |
| `TRSTCTL_PLUGINS_CAPABILITIES` | — | Comma-separated capabilities granted to loaded plugins, such as `fs.write` or `net.dial`. Empty grants no privileged host operation. |
| `TRSTCTL_PLUGINS_PATH_PREFIXES` | — | Optional comma-separated filesystem prefixes constraining `fs.read` and `fs.write`. |

## SPIRE upstream authority plugin

When SPIRE should keep serving workload SVIDs but trstctl should own the upstream CA,
configure SPIRE's `UpstreamAuthority "trstctl"` plugin. SPIRE passes this as HCL
`plugin_data` to the `trstctl-spire-upstream-authority` process; these are not trstctl
environment variables.

| Field | Required | Meaning |
| --- | --- | --- |
| `endpoint` | yes | Base URL of the trstctl control plane, for example `https://trstctl.example.com:8443`. The plugin calls `/api/v1/ca/authorities/{id}/intermediates/csr` for SPIRE's X.509 CA and `/api/v1/spiffe/upstream-jwt-keys` for its JWT signing keys; a trstctl without the JWT key route leaves those keys in SPIRE's own bundle. |
| `ca_bundle_file` | no | PEM CA bundle used only to verify the HTTPS trstctl endpoint. Set this to trstctl's published internal trust file for a self-signed/private deployment; omit it to use the host's normal trust store. Plain HTTP cannot use this field. |
| `allow_private_cidrs` | no | Exact private network ranges the endpoint is allowed to resolve into, for example `["10.96.42.15/32"]`. Private addresses are blocked by default; link-local, metadata, multicast, unspecified, CGNAT, and IPv6 unique-local addresses remain blocked even if listed. Prefer a host-sized `/32` or `/128` over a whole network. |
| `ca_authority_id` | yes | The trstctl CA authority that signs SPIRE's intermediate CA CSR. |
| `token_file` | yes | File containing a trstctl API token with `issuers:write` and `issuers:read` on the owning tenant (the intermediate CSR route and JWT key publication need `issuers:write`; the JWT key refresh and the local bundle subscription, which lists the CA authorities to find the root `ca_authority_id` chains to, need `issuers:read`). Mount it as a secret file readable only by the SPIRE server process. The token's subject is the principal a standing approval (OD-8) names, so give each SPIRE server its own token. JWT key publication and the key list also need that standing approval at `ca_authority_id`; the key takes the approval's trust domain, and the plugin is served only that trust domain's keys. |
| `common_name` | no | Subject common name for the SPIRE intermediate; defaults to `SPIRE Server CA`. |
| `ttl_seconds` | no | Intermediate CA TTL. If SPIRE sends a preferred TTL, the plugin honors SPIRE's value for that mint. Under a standing approval, a TTL longer than the approval's `ttl_seconds` is refused. |
| `max_path_len` | no | Path length for the SPIRE intermediate; use `0` so it can sign workload leaves but not another CA below it. |
| `permitted_dns_domains` | no | Optional DNS name constraints copied into the intermediate CA profile. Under a standing approval, omitting this field excludes every DNS name from the signed CA; an explicit list must be part of the reviewed grant. |
| `extended_key_usages` | no | Optional extended key usages to request for the intermediate profile. Under a standing approval, only `serverAuth` and `clientAuth` are accepted; omitting the field signs both. |
| `idempotency_prefix` | no | Prefix for the stable `Idempotency-Key`; defaults to `spire-upstream`. |
| `jwt_key_refresh_seconds` | no | How often an open JWT key subscription, and the local bundle subscription SPIRE keeps open (A205-L3), ask trstctl for keys published since and for the root `ca_authority_id` chains to; defaults to `30`. |

Example:

```hcl
UpstreamAuthority "trstctl" {
  plugin_cmd = "/opt/spire/plugins/trstctl-spire-upstream-authority"
  plugin_data {
    endpoint = "https://trstctl.example.com:8443"
    ca_bundle_file = "/run/secrets/trstctl-server-ca.pem"
    allow_private_cidrs = ["10.96.42.15/32"]
    ca_authority_id = "11111111-1111-1111-1111-111111111111"
    token_file = "/run/secrets/trstctl-spire-token"
    common_name = "SPIRE Server CA"
    ttl_seconds = 3600
    max_path_len = 0
    permitted_dns_domains = ["example.org"]
  }
}
```

## Rate limiting

A per-tenant, PostgreSQL-backed rate limiter sheds load on the guarded routes
(429 + `Retry-After`). See [Operations & resilience](operations.md) for the model
and the bulkheads it complements.

ACME also has protocol-local abuse budgets above because its public nonce/account/order
routes are not REST API routes. The protocol bulkhead limits concurrent work; the
ACME quota knobs bound retained ACME protocol state. Account registration, update,
and key change accept JWS bodies of at most 16 KiB. Account contacts must be at most
ten `mailto:` addresses of at most 254 bytes each. Account updates and key changes
share 600-per-hour tenant and 60-per-hour account budgets backed by PostgreSQL in
served deployments, plus a 60-per-10-minute source budget. Read-only account lookups do not spend these
write budgets.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_RATE_LIMIT_ENABLED` | `true` | Turn per-tenant rate limiting on/off. |
| `TRSTCTL_RATE_LIMIT_REQUESTS` | `600` | Burst/budget per window, per tenant. |
| `TRSTCTL_RATE_LIMIT_WINDOW` | `1m` | The refill window (Go duration). |

When enabled, `requests` must be positive and `window` a valid positive duration,
or the control plane fails fast at startup.

## Bulkheads

Each subsystem runs on its own bounded worker pool. `workers` caps concurrent
work; `queue` caps accepted backlog before trstctl rejects fast with structured
backpressure. Every value must be positive. Defaults are conservative for a
single-node or small HA deployment; larger fleets should raise only the subsystem
that is actually saturating.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_BULKHEAD_API_WORKERS` / `TRSTCTL_BULKHEAD_API_QUEUE` | `8` / `256` | Cheap REST/API work. Keep this protected from heavy query, protocol, and agent waves. |
| `TRSTCTL_BULKHEAD_PROJECTIONS_WORKERS` / `TRSTCTL_BULKHEAD_PROJECTIONS_QUEUE` | `2` / `128` | Served event-log projection tail ownership and restart work. A saturated projections pool sheds tail starts and retries, while the durable cursor preserves ordered projection. Raise workers only when PostgreSQL and NATS have headroom. |
| `TRSTCTL_BULKHEAD_OUTBOX_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_QUEUE` | `4` / `256` | Default for every outbox family and the independent “other” lane (`ca.*`, revocation, DNS automation, ITSM, discovery, and plugin-owned destinations). Existing deployments can keep using only this pair. |
| `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_ISSUE_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_ISSUE_QUEUE` | `32` / `256` | Orders at external CAs (`external-ca.issue`). Sized for waiting: an order whose CA validates by DNS waits here until the record can be seen. With such a CA configured, up to 8 orders per CA and 16 per organization run at once, of which at most 4 work at any moment; the others wait without a database session. |
| `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_QUEUE` | inherits outbox | Override the other `external-ca.*` calls, such as the revocation of a refused certificate. |
| `TRSTCTL_BULKHEAD_OUTBOX_CONNECTORS_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_CONNECTORS_QUEUE` | inherits outbox | Override `connector.*`, including deploy, rollback, test, and right-size calls. |
| `TRSTCTL_BULKHEAD_OUTBOX_SECRETS_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_SECRETS_QUEUE` | inherits outbox | Override dynamic-secret provider calls (`dynsecret.*`). |
| `TRSTCTL_BULKHEAD_OUTBOX_SECRET_SYNC_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_SECRET_SYNC_QUEUE` | inherits outbox | Override outbound secret-sync calls (`secret.sync*`) without sharing dynamic-secret workers. |
| `TRSTCTL_BULKHEAD_OUTBOX_MANAGED_KEYS_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_MANAGED_KEYS_QUEUE` | inherits outbox | Override durable managed-key/HSM commands (`managedkey.*`). |
| `TRSTCTL_BULKHEAD_OUTBOX_TRANSPARENCY_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_TRANSPARENCY_QUEUE` | inherits outbox | Override transparency publication (`transparency.*`). |
| `TRSTCTL_BULKHEAD_OUTBOX_CODE_SIGNING_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_CODE_SIGNING_QUEUE` | inherits outbox | Override code-signing commands (`codesign.*`) without sharing transparency workers. |
| `TRSTCTL_BULKHEAD_OUTBOX_NOTIFICATIONS_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_NOTIFICATIONS_QUEUE` | inherits outbox | Override operator notifications (`notification.*`). |
| `TRSTCTL_BULKHEAD_OUTBOX_AUDIT_FEEDS_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_AUDIT_FEEDS_QUEUE` | inherits outbox | Override scheduled native audit delivery (`audit.feed.*`). A stopped SIEM cannot consume connector, notification, issuance, or API capacity. |
| `TRSTCTL_BULKHEAD_OUTBOX_EVENT_KEY_PREPARATION_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_EVENT_KEY_PREPARATION_QUEUE` | inherits outbox | Independent event-key preparation delivery. Configuring custody enables no tenant. |
| `TRSTCTL_BULKHEAD_OUTBOX_EVENT_KEY_DESTRUCTION_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_EVENT_KEY_DESTRUCTION_QUEUE` | inherits outbox | Independent exact-destination key destruction after SQL offboarding; ordinary tenant admission remains unchanged. |
| `TRSTCTL_BULKHEAD_OUTBOX_FLEET_REISSUANCE_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_FLEET_REISSUANCE_QUEUE` | inherits outbox | Override the bounded H2 incident action lane, including exact predecessor revocation (`incident.fleet_reissuance.*`). |
| `TRSTCTL_BULKHEAD_OUTBOX_TENANT_SEAL_WORKERS` / `TRSTCTL_BULKHEAD_OUTBOX_TENANT_SEAL_QUEUE` | inherits outbox | Override the zero-egress tenant seal commit worker (`tenantseal.seal`). It proves the accepted result is durable before acquiring the cross-replica seal fence. |
| `TRSTCTL_BULKHEAD_SIGNING_WORKERS` / `TRSTCTL_BULKHEAD_SIGNING_QUEUE` | `4` / `64` | Control-plane work waiting on signer RPC. Do not set this above signer capacity. |
| `TRSTCTL_BULKHEAD_QUERY_WORKERS` / `TRSTCTL_BULKHEAD_QUERY_QUEUE` | `4` / `64` | Heavy graph/risk/read queries that scale with inventory size. |
| `TRSTCTL_BULKHEAD_POLICY_WORKERS` / `TRSTCTL_BULKHEAD_POLICY_QUEUE` | `4` / `64` | OPA/Rego policy gate work. Saturation fails closed rather than blocking issuance. |
| `TRSTCTL_BULKHEAD_PROTOCOLS_WORKERS` / `TRSTCTL_BULKHEAD_PROTOCOLS_QUEUE` | `8` / `256` | ACME/EST/SCEP/CMP/SPIFFE/SSH/TSA enrollment protocol work. |
| `TRSTCTL_BULKHEAD_AGENT_WORKERS` / `TRSTCTL_BULKHEAD_AGENT_QUEUE` | `16` / `1024` | Agent heartbeat and renewal fan-in. Raise this first for large agent fleets. |
| `TRSTCTL_BULKHEAD_CBOM_WORKERS` / `TRSTCTL_BULKHEAD_CBOM_QUEUE` | `4` / `64` | CBOM TLS/config scans. Raise only when broad crypto-inventory sweeps are saturating and PostgreSQL/NATS have headroom. |

Fleet-size guidance:

| Shape | Starting point |
| --- | --- |
| Single-node eval or small production | Use defaults; tune only after `trstctl_*_bulkhead_*` rejection metrics show pressure. |
| About 1k agents | Increase agent queue first (for example 2048), then agent workers if PostgreSQL/signing have headroom. |
| Very large fleets | Scale agent, protocols, CBOM, and outbox independently; keep API workers modest so operator traffic stays responsive while waves shed elsewhere. |

`trstctl --check-config` prints the effective `bulkheads.<subsystem>.workers` and
`bulkheads.<subsystem>.queue` values, so CI/CD can diff the resolved runtime limits
before a rollout.

`bulkheads.protocol_http` bounds public ACME, EST, SCEP, CMP, SSH, and timestamp
HTTP request parsing and authentication separately from REST API workers. The
`bulkheads.protocols` lane handles enrollment work after parsing. Both pools
must have positive worker and queue limits; `TRSTCTL_BULKHEAD_PROTOCOL_HTTP_WORKERS`
and `TRSTCTL_BULKHEAD_PROTOCOL_HTTP_QUEUE` override the HTTP lane.
`bulkheads.public_http` isolates sign-in, enrollment, SCIM, OAuth exchange,
and published key routes; `bulkheads.revocation_http` isolates OCSP and CRL.
`bulkheads.agent_downloads` bounds the agent builds sent out at once during an
upgrade rollout (32 by default; `TRSTCTL_BULKHEAD_AGENT_DOWNLOADS_WORKERS` and
`TRSTCTL_BULKHEAD_AGENT_DOWNLOADS_QUEUE`). One download holds its place for as
long as its line takes, so these places are separate from sign-in. Beyond the
bound the answer is 503 with `Retry-After`, and the agent waits and asks again.
A download slower than 32 KiB per second is ended; the agent resumes it where it
stopped.
The main listener allows one minute to receive a complete request and caps
each client's simultaneous body-bearing requests at half that route pool's
workers. A full per-client slot returns 429 with `Retry-After`.

Every outbox family owns a separate queue and worker set even when all limits are
inherited from `bulkheads.outbox`. In plain terms, a connector endpoint that stops
answering can fill only the connector lane; it cannot occupy the workers that issue
through an upstream CA, synchronize a secret, publish code-signing evidence, or page
an operator. JSON config may override a family with `outbox_external_ca`,
`outbox_external_ca_issue`,
`outbox_connectors`, `outbox_secrets`, `outbox_secret_sync`,
`outbox_discovery` (which handles `discovery.run` scan and collection work),
`outbox_managed_keys`, `outbox_transparency`, `outbox_code_signing`, or
`outbox_notifications`, `outbox_audit_feeds`, `outbox_event_key_preparation`,
`outbox_event_key_destruction`, `outbox_tenant_seal`, or
`outbox_fleet_reissuance` inside `bulkheads`.
`TRSTCTL_BULKHEAD_OUTBOX_DISCOVERY_WORKERS` and
`TRSTCTL_BULKHEAD_OUTBOX_DISCOVERY_QUEUE` set that lane's limits.

## Config file

Any of the above can also be set in the settings file named by `TRSTCTL_CONFIG_FILE`,
in YAML or in JSON; environment variables override file values, which override defaults.

```yaml
server:
  addr: ":8443"
postgres:
  mode: external
  dsn: postgres://...
nats:
  mode: external
  url: tls://nats.internal:4222
  nkey_seed_file: /etc/trstctl/nats/nkey.seed
  event_auth_key_file: /etc/trstctl/nats/event-auth.key
telemetry:
  enabled: false
  instance_id_file: data/telemetry/instance-id
```

## Native TLS discovery for cryptographic inventory

To permit served CBOM scans of local TLS configuration, set
`cbom.host_roots` to the exact directories the control plane may inspect, for
example `{"cbom":{"host_roots":["/etc/nginx/conf.d"]}}`. The environment
equivalent is `TRSTCTL_CBOM_HOST_ROOTS` with comma-separated directories.
The default empty list denies every tenant-supplied host file selector. Startup
rejects missing or unsafe roots; preview rejects selectors outside them. File
reads are confined to opened roots and limited to regular files of at most 1 MiB.
In a container deployment, mount each approved directory read-only into the
control-plane container and configure its in-container path.
Place only approved configuration files under these directories, and avoid
approving broad directories that also hold credentials or other private data.

A scan reads a server with a post-quantum (ML-DSA) certificate without OpenSSL.
When the usual Go handshake fails because the server refuses the signature
algorithms Go offers, the scan reconnects to the same address with a small
built-in TLS 1.3 reader. It checks that the server holds the key its certificate
shows and reports the certificate chain, the key exchange group, the cipher suite and the
signature algorithm. It never does this after a STARTTLS-style upgrade, and it
sends no application data. Like every scan read, it does not decide trust.

An operator-installed OpenSSL build is optional and is used only for what the
built-in reader cannot read. Both identify public certificates; neither establishes
application availability, issuer trust, revocation enforcement, or complete migration.

Set `cbom.tls_probe_openssl` in the local JSON configuration, or set
`TRSTCTL_CBOM_TLS_PROBE_OPENSSL` to the absolute path of the actual executable.
The default is empty. The executable and its parent directories must be controlled
by the deployment operator, and its build must support the endpoint's algorithm.
Startup refuses a relative path, missing file, symlink, or non-executable file.
No tenant API or scan request can choose this path. Host-agent verification uses
its separately configured `tls_probe_openssl` setting.

Discovery first tries the usual Go handshake. For a failed direct TLS handshake,
it may try the configured native TLS 1.3 client within the same endpoint deadline.
Scan preview reports at most three connections per normalized endpoint when this
option is enabled; neither client sends application data. Native fallback does
not bypass a database STARTTLS negotiation. A failed handshake or unreadable leaf
remains a partial-scan failure, while successful observations remain available.


## Certificate CI export to ServiceNow

Export a certificate's public metadata to ServiceNow without giving the ownership
reader write access. This is an explicit export, with its own operator-owned
binding and credential reference; it does not turn on continuous synchronization.

The instance must provide the Unique Certificate class (`cmdb_ci_certificate`),
a configured Discovery source choice and identification/reconciliation rules for
certificate fingerprints. Use a credential authorized for the IRE write and the
exact certificate-class readback. The product uses the
[ServiceNow IRE API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_IdentifyReconcileAPI.html),
which applies the instance's reconciliation rules. HTTP 200 can still contain
item errors, so each accepted item is followed by an independent Table API read.

```json
{
  "itsm": {
    "servicenow": {
      "certificate_exports": [
        {
          "id": "certificate-writer",
          "tenant_id": "11111111-1111-1111-1111-111111111111",
          "enabled": true,
          "instance_url": "https://example.service-now.com",
          "token_ref": "secret://cmdb/export-writer",
          "data_source": "trstctl"
        }
      ]
    }
  }
}
```

No bindings are configured by default, and `enabled` defaults to false. An ID is
unique within its tenant. `instance_url` is an HTTPS origin without credentials,
path, query or fragment. `token_ref` uses `secret://` for the tenant's own secret
store or `file:` for an operator-owned credential file; values are opened into
locked bytes for one worker attempt. A binding never inherits an ownership
reader's or ticket writer's credential. Private instances additionally require
`allow_private_endpoint: true` and exact `private_egress_cidrs`; DNS-at-dial, TLS,
redirect and air-gap rules remain enforced. Changes take effect after restart;
a disabled, removed or changed binding blocks retained work until a new export
is requested under the current authority.

List bindings with `trstctl-cli cmdb certificate-export-bindings list`. Write an
export request file with only `binding_id` and the inventory `certificate_id`,
then run `trstctl-cli cmdb certificate-exports create -f export.json`. The returned
operation ID is read with `trstctl-cli cmdb certificate-exports show <operation-id>`.
The console offers the same form under **Connect other tools** → Permissions and
reliable delivery. A queued result is not proof of a CMDB write; wait for
`verified` and inspect the bound CI ID, fingerprint and verification time.

The worker fixes the class to `cmdb_ci_certificate` and names source objects by
tenant UUID plus certificate fingerprint. It sends UTC certificate validity,
subject/issuer distinguished names, key size, signature algorithm and the current
recorded lifecycle state. It never sends a private key or invents issuer/root CI
references from a distinguished name. A certificate with no retained DER/PEM
must first use the verified DER-recovery path. An active certificate maps to
`issued`, a revoked one to `revoked`, and a superseded one to `retired`; none of
these labels claims independent deployment or relying-party revocation enforcement.
If lifecycle state changes during the call, the worker retries under that state.

The export has its own bounded `outbox.cmdb_exports` pool. The optional
`bulkheads.outbox_cmdb_exports` override has `workers` and `queue` limits and
otherwise inherits the ordinary outbox limits. Verified receipts are immutable
`cmdb.certificate_export.verified` audit events; queue retention cannot erase
that evidence. Ownership sync remains a separate relay-only GET workflow.
A real ServiceNow instance is required to qualify its class dictionary, ACLs,
source choice and reconciliation behavior beyond the local TLS stand-in.


## Named ticket-intake schedules

Use several ServiceNow tables or Jira projects without replacing another source's
cursor. Each schedule is keyed by tenant, `system` and `name`. Existing schedules
and clients that omit a name keep `default`. Names use 1-40 lowercase letters,
digits, underscores or hyphens.

```json
{
  "name": "service-requests",
  "system": "servicenow",
  "instance_url": "https://example.service-now.com",
  "token_ref": "secret://tickets/reader",
  "sn_table": "sc_req_item",
  "subject_field": "u_certificate_subject",
  "profile_field": "u_certificate_profile",
  "owner_field": "assigned_to.email",
  "interval_seconds": 3600,
  "enabled": true
}
```

Send this body to `PUT /api/v1/issuance-requests/intake-schedule`, or save it to a
file and run `trstctl-cli issuance-requests intake-schedule set -f intake.json`.
The caller needs `certs:write` and `secrets:read`: the network relay sends the
secret named by `token_ref` to `instance_url`, so naming that secret is a read
capability. The caller must also have access to the secret's environment. Use
an HTTP(S) instance base URL with no userinfo, query, or fragment.
For `ticket.sync`, `ticket.status` and `ticket.note`, each queued job names the saved schedule revision. At
redemption the control plane compares the complete saved destination and token
reference, then rechecks the configuring person's current `secrets:read` and
environment access. Removing that access or changing the destination stops
the job before the token is opened. A schedule saved by an older release has no
recorded configurer and must be saved again by an authorized operator; an old
queued job cannot inherit the new operator's authority. Saving the same source
under a new authorized operator preserves an incomplete page cursor and queues
a job for the new revision; the earlier job cannot redeem the token.
If a one-off `ticket.note` was queued under the earlier revision, inspect the
original ServiceNow ticket for its note marker and reconcile any missing note
with the ITSM administrator. Reauthorization does not recreate a prior decision.
Create another name with its own table, or use `system: jira` and `jira_project`
instead of `sn_table`. List all sources with `intake-schedule list`; read one with
`intake-schedule show --system servicenow --name service-requests`. The Approvals
console lists each named source and offers a source → mapping → review setup.
Saving configures a read; only terminal relay coverage claims that tickets were
read. Updates and removals refuse an incomplete sweep. A removal also waits for
its last pending relay job, then stops future reads while retaining requests and
audit evidence. Use `intake-schedule delete --system servicenow --name <name>`.
Each imported request keeps the exact opening source: provider, schedule name,
and normalized instance URL. Ticket keys are unique within that source, not
across all sources. ServiceNow approval polling and decision work notes use only
the opening source. Changing a schedule's instance URL creates a new source;
old requests remain in the review queue, but automatic status polling and work
notes stop until an operator resolves them through the ordinary request review
path. Requests imported before this source binding was added also need manual
review because their historical source cannot be inferred safely.

Owner mapping is optional and explicit. ServiceNow reference dot-walk fields are
requested through `sysparm_fields`, as documented in its
[Table API guidance](https://developer.servicenow.com/blog.do?p=/post/dot-walking-in-the-rest-table-api-2/).
For Jira, choose a scalar custom email field or a dotted field such as
`assignee.emailAddress`; only its parent object is requested. Jira may omit email
under its [profile privacy rules](https://developer.atlassian.com/cloud/jira/platform/deprecation-notice-user-privacy-api-migration-guide/).
A display name, account ID, requester or reference ID never substitutes for an
email. Exactly one existing owner in this tenant must match the mailbox without
regard to case. No match or multiple matches leaves `owner_id` empty and the
console shows the request as unassigned. No owner is created automatically.

Re-seeing a ticket never changes its existing request's owner or reopens a denied
request. Correct mappings apply to new tickets. An unassigned request needs a new
ticket or request that names a unique owner before it can be prepared for issuance.
The normal approval and ownership-readiness checks still apply. Upgrade relays
before using named schedules; a report that omits the name can settle only the
legacy `default` schedule. The provider credential stays a per-attempt vault
reference, and the control plane never dials either provider.

Privileged account discovery reads use their own bounded
`outbox.pam_discovery` pool (two workers and a queue of 64 by default).
A slow directory read does not borrow connector, secret issuance or notification
workers. A tenant/source admits one queued discovery at a time; HTTP 409 names an
already pending scan. Read failures are retained on the run with a closed class,
and the outbox retains delivery progress independently.
