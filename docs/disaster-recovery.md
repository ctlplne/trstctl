# Backup, restore & disaster recovery

[Supported releases](supported-releases.md) says which versions get fixes.

**Check storage first.** The operator commands `--backup`,
`--full-backup-dir` and `--full-restore-dir` require external PostgreSQL and
external NATS. A standalone evaluation with bundled PostgreSQL or embedded NATS
cannot use these commands. Check `trstctl --check-config` in the running
deployment's environment and see [storage and recovery](install.md#storage-and-recovery).

**Upgrading or rolling back?** Before [moving scheduled jobs into Core](migrations.md#moving-scheduled-jobs-into-core),
stop all old workers and relays and take a coordinated backup. Use the
[recovery procedure](#recover-scheduled-jobs) before starting a restored copy.

## Offline evaluation backup

Use the standalone recovery commands to move a **stopped local evaluation**
to a fresh directory on the same operating system and CPU architecture.
This is a physical copy of one installation, including every tenant, signing
keys, credentials and audit history. Treat the archive and recovery key as
sensitive. Keep the key separately under the control of the recovery operator.

Use this path only when bundled PostgreSQL, embedded NATS and local signer
data live under one evaluation home. Stop the service and its administrative
tools first. Keep the original version, its verified binaries, installer,
environment settings and any external configuration. Backup covers only
that home. External files, hardware keys and remote services require their
own recovery plans.
Never run two copies of the same installation at once.

Run `"$HOME/.local/share/trstctl/bin/trstctl-eval" --help` first. Use the
launcher commands below only if it lists backup, verify, preflight and restore.
v0.7.5 and earlier releases do not have these operations, and updating the
installer alone cannot add them. If you run the binaries straight from a release
archive there is no launcher: use the direct `trstctl standalone` commands below.
For a release without the operations, keep the old installation stopped and
unchanged. Install a
newer verified release in a separate directory without `--start`. Check that
its `bin/trstctl standalone --help` lists all four operations. Use that binary
as `tool` in the direct commands below with `root` pointing to the original
installation. This lets you take a backup before running the new version on
your data.

```sh
set -eu
umask 077
root="$HOME/.local/share/trstctl"
safe="$(mktemp -d "$HOME/trstctl-recovery.XXXXXXXX")"
key="$safe/recovery.key"
archive="$safe/site.trstctl"
openssl rand -out "$key" 32
"$root/bin/trstctl-eval" backup "$archive" "$key"
"$root/bin/trstctl-eval" verify "$archive" "$key"
"$root/bin/trstctl-eval" preflight "$archive" "$key"
```

Save the paths and transfer the recovery key to separate secure storage.
Never regenerate a key over a key used for an earlier archive.
The key is exactly 32 random bytes in a private file; every record of the
archive is encrypted and authenticated with AES-256-GCM under it. Backup refuses a busy
database, a busy event store, links, a key inside the installation or an
existing archive. Verification authenticates every record, including its
position and the end of the snapshot. An interrupted or altered backup fails.

**Upgrade and rollback.** Run preflight with the intended new binary.
It starts only the bundled database from a private restore using the pinned
runtime and checks migrations without applying them to the original.
The installer normally keeps the PostgreSQL archive inside the backup.
If you ran the binary directly, the archive may live in a separate cache.
Run preflight as the same user with the original cache settings. If the
cache expired or you moved machines, supply the [pinned PostgreSQL archive](configuration.md#offline-bundled-postgresql)
for the target build. Set `TRSTCTL_BUNDLED_PG_ARCHIVE_DIR` to its directory
for preflight and the first restored start. Preflight never downloads it.
A wrong checksum stops the check. Use the matching archive and retry.

[Upgrade the one-program installation](runbooks/upgrade-standalone.md) walks through an upgrade with
these commands. Take a fresh backup if it is over 26 hours old. Resolve any blockers before
starting the new service. Keep the original stopped while testing.

For a new installation created with the installer without `--start`, run
`bin/trstctl-eval restore "$archive" "$key"` before its first start.
The launcher restores into that installation's new `evaluation` directory.
For direct use, set `tool` to the verified recovery-capable control plane.
Set `root` to the stopped installation and create the separate private
`safe` directory and `key` file as shown above. Reuse an existing recovery key
when reading an existing backup. Choose a new archive name for each backup.

```sh
: "${tool:?Set tool to the absolute path of the verified trstctl binary}"
archive="$safe/second.trstctl"
"$tool" standalone backup --home "$root/evaluation" --archive "$archive" --key-file "$key"
"$tool" standalone verify --archive "$archive" --key-file "$key"
"$tool" standalone preflight --archive "$archive" --key-file "$key"
"$tool" standalone restore --archive "$archive" --key-file "$key" --home "$safe/restored"
```

Look at a restored copy only as a [rehearsal copy](#rehearse-on-a-copy): started
with the original settings alone, it would act as the original. To recover for real,
start the intended release from the restored directory with the original settings and
`TRSTCTL_BUNDLED_PG_CACHE_ROOT` set to that directory. Keep the matching signer beside
the binary, and do not run two copies. Sign in again, compare certificate fingerprints,
owners and audit events, and check a live endpoint. If an upgrade fails, stop it and
[recover scheduled jobs](#recover-scheduled-jobs) before returning to the previous
version in another unused home. Never use a rollback to reverse an external
revocation.

## Recover scheduled jobs

A restore can bring back a schedule that you stopped or forget a request
that the destination already processed. Keep restored workers isolated from
live agents, import directories and external services until you finish the
checks below. This includes restores of the current version. An older
version may also ignore newer approvals and pauses altogether.

1. **Before restoring, account for work since the backup.** Stop the fleet
   and affected relays as in [Moving scheduled jobs into Core](migrations.md#moving-scheduled-jobs-into-core).
   Preserve the current database, stream and logs separately. Compare the
   backup time with subsequent audit exports, relay receipts, CA records
   and destination histories. Record completed changes to recover, pending
   files and claims, and requests whose outcomes are unknown. Include
   revocations, deletions, removed access and changes to approvals. If a
   destination cannot confirm an outcome, hold that work for investigation.
2. **Restore a compatible set in isolation.** For a rollback across this
   change, select the exact verified **pre-upgrade** backup. Use an empty
   destination with its matching PostgreSQL data, JetStream history,
   signing state, key encryption keys, event authentication key, protected
   settings and credential records. Keep the original installation stopped
   and intact. Never attach older software to either upgraded store.
   - A standalone restore unpacks a stopped installation. Use a verified
     recovery tool and start only the matching previous binaries on that copy.
   - Both `--full-restore-dir` and Compose `restore` apply the restoring
     binary's migrations. Use a restore version proven compatible with the
     previous release in a rehearsal. Restoring with the upgrade and handing
     that database to the previous release crosses the same boundary again.
     If you lack a compatible restore path, keep the system isolated and
     repair the newer deployment.
3. **Before reconnecting, compare both sides again.** Follow the
   [post-restore checks](#after-a-restore). Restore legitimate changes
   through supported operations, respecting current access and deletion
   decisions. Keep revoked credentials blocked. Verify CBOM source, scope
   and file signatures before any resubmission. Account for each forest
   request with its relay before another read. Keep stale responses and
   unreviewed files out of the live queue.
4. **Resolve each uncertain ServiceNow create.** A lost reply can mean
   the record exists. Ask an administrator with full visibility to check
   fingerprints, issuer, serial number, record history and replacement
   links. Verify ownership, the full `correlation_id` and `sys_id`.
   [Recover the original record](features/servicenow-sync.md#a-create-request-lost-its-reply)
   where possible. Authorize another create with a reason only after
   confirming the first never happened. If uncertain, keep writes blocked
   at the destination. Check for a [missing write credential](features/servicenow-sync.md#recover-after-a-restore)
   in older full backups before reconnecting.
5. **Resume deliberately.** Verify that only the intended version can run.
   Review each schedule, preview and approval against today's authorization.
   Permit access only for the reviewed targets and verify the first result
   independently. If the restored version cannot enforce those decisions,
   leave the affected jobs isolated until you can use a version that can.

## Rehearse on a copy

A restored copy has the original's data and settings. Started as it is, it would take
jobs from your live agents, send real mail and order real certificates. Set
`TRSTCTL_REHEARSAL_COPY=true` on a copy that you only want to look at:

- it serves the console on this computer alone, on a free port that it prints;
- it has no agent channel and no ACME, EST, SCEP, CMP, KMIP or SPIFFE endpoint;
- it starts no schedules and delivers nothing, also when you stop it: the mail,
  webhooks, installations and orders to a certificate authority that waited in the
  backup stay where they are;
- it asks no outside system. A page that would ask one says that it cannot reach it.
  Signing in through your identity provider or directory still works. SAML sign-in
  by artifact binding does not;
- every page says that it is a rehearsal copy, and it refuses every change. It
  changes no password, also not in your directory.

The first start of a copy still upgrades its database, which is what you rehearse.
Never set this on the original, and never point a copy at the original's database,
event store or folders. Independently block connections to live systems and
keep import files out of the copy. An older version may ignore this setting.

### One-program installation

Restore the backup into a new folder and start the new release there. The original may
run meanwhile. Keep your other settings, but none that names a folder of the original by
its full path.

```bash
"$root/bin/trstctl" standalone restore --archive "$archive" --key-file "$safe/recovery.key" --home "$root/rehearsal"
cd "$root/rehearsal"
TRSTCTL_REHEARSAL_COPY=true TRSTCTL_BUNDLED_PG_CACHE_ROOT="$root/rehearsal" "$root/bin/trstctl"
```

The copy gets PostgreSQL into its own folder first, as the first start of an installation does. Without internet, name
the folder that holds the archive, as [offline bundled PostgreSQL](configuration.md#offline-bundled-postgresql) says.

Open the `https://localhost:<port>` address that the log names, and sign in with your
passphrase or an access key. The port is a free one; to choose it, set
`TRSTCTL_REHEARSAL_COPY_ADDR=127.0.0.1:8445`. Compare what you know: certificates, owners, people,
settings. Press Ctrl-C to stop, and remove the `rehearsal` folder when you are done: it
holds your keys.

### Replicas on your own hosts

With external PostgreSQL and NATS, the copy is a restore beside the original: empty
PostgreSQL and NATS of its own, and folders of its own for the signer's key store, the
keys and the CA certificate. Copy `replica.env` to `rehearsal.env`, point every address
and folder in it at the new places, and add `export TRSTCTL_REHEARSAL_COPY=true` and
`export TRSTCTL_REHEARSAL_COPY_ADDR=127.0.0.1:8445`. Then follow
[Restore everything onto new hosts](#restore-everything-onto-new-hosts) with that file,
with a second signer on its own socket, and start one replica. Open the address, compare,
and remove the copy and its folders.

### Compose stack

The copy is a second Compose project, with volumes of its own. From the stack's folder,
after a [backup](runbooks/compose-backup-restore.md#back-up):

```bash
mkdir -p ../rehearsal
cp compose.yaml .env ../rehearsal/
cp compose.new.yaml ../rehearsal/compose.yaml   # only when you rehearse an upgrade
cp compose.override.yaml ../rehearsal/          # and every other file that you start the stack with
backups="$PWD/backups"
cd ../rehearsal
sed -i.bak "s/^COMPOSE_PROJECT_NAME=.*/&-rehearsal/" .env
grep -v '^TRSTCTL_BACKUP_DIR=' .env > .env.new && mv .env.new .env
echo "TRSTCTL_BACKUP_DIR=$backups" >> .env
cat > rehearsal.yaml <<'YAML'
services:
  trstctl:
    environment:
      TRSTCTL_REHEARSAL_COPY: "true"
      TRSTCTL_REHEARSAL_COPY_ADDR: ":8443"
    ports: !override
      - "127.0.0.1:18443:8443"
YAML
docker compose run --rm -T restore < /safe/place/backup.key
docker compose -f compose.yaml -f compose.override.yaml -f rehearsal.yaml up --detach --wait --wait-timeout 300
```

Without the settings in your other files, the copy looks as if secrets or enrollment protocols were never switched
on. Name each of them before `rehearsal.yaml`; leave out `compose.override.yaml` if your stack has none.

Open https://localhost:18443 and sign in. When you are done, remove the copy and its
data, from the `rehearsal` folder only:

```bash
docker compose -f compose.yaml -f rehearsal.yaml down --volumes
```

## Linux packages

The `trstctl` package with its bundled database has one command for each step.
`backup` stops the service, copies its whole state with the settings file into one
encrypted file, checks the copy and restarts the service only if it was
running. For a [package upgrade](runbooks/upgrade-packages.md), stop the
service first so it stays stopped.

```bash
sudo trstctl-service backup
```

It prints the backup's path in `/var/backups/trstctl` and the recovery key,
`/root/trstctl-recovery.key`, which it makes the first time. Copy both off the
host and keep them apart. Name another key file with `--key-file`.

For same-version recovery on a new machine, restore before the first
start. The state folder that the package made must be empty. Isolate
the target first and check the external files and offline runtime below
before the start command. For a downgrade, use the [package restore
sequence](runbooks/upgrade-packages.md#restore-the-installation).

```bash
sudo apt install ./trstctl_<version>_amd64.deb
sudo trstctl-service restore /path/to/<backup>.trstctl --key-file /path/to/recovery.key
sudo systemctl start trstctl
```

The backup holds your state and one settings file, `/etc/trstctl/trstctl.env`. Keep every other
file that it names yourself, beside the backup: a configuration file such as `/etc/trstctl/trstctl.json`,
key and passphrase files, your license. Put them back under the same paths, with the same owner and
mode, before the start; without them the service stops with `no such file or directory`.

The restore also puts the backed-up settings file in place and keeps the one that
was there as `trstctl.env.before-restore`. Agents reconnect by themselves
when the server keeps its name. Complete the [post-restore checks](#after-a-restore)
before allowing them to reconnect.

The backup holds your data and not the PostgreSQL programs. On a new machine the
first start downloads PostgreSQL again, over verified HTTPS. Without internet
access, copy the [pinned PostgreSQL archive](configuration.md#offline-bundled-postgresql)
to a folder that the `trstctl` account can read and add
`TRSTCTL_BUNDLED_PG_ARCHIVE_DIR=/that/folder` to `/etc/trstctl/trstctl.env` after
the restore and before the start.

With an external PostgreSQL or event store, use the procedure below instead.

## Recovery with external storage

trstctl is **event-sourced**. The event log is the source of truth for the
relational read model. Full recovery also needs independent PostgreSQL state,
including key history and delivery receipts, plus separately held recovery keys.
The legacy `--restore` command refuses an event log alone. Use a full backup
and prove it on a fresh host before relying on it for recovery.

Recovery must use the deployment's ownership-attestation cadence, just as normal
startup does. Otherwise replay can reject a deployment event that the running
server accepted. Both core and edition recovery use that configured cadence;
invalid configuration still fails rather than skipping the ownership check.
Ownership evidence must name the same identity as the lifecycle transition.
Replaying an event cannot borrow another identity's owner attestation or exception,
even when both identities belong to the same tenant.

Read-model snapshot format 37 also restores the missing capture of AD CS service
and template posture, Kubernetes controller posture, migration runs, notification
routing policies and ownership exceptions. Startup discards older snapshot blobs
and installs a database floor that rejects inserts of earlier formats. This is not
a rolling-version fence: an older binary can currently lower that floor during
its own startup. Keep older replicas stopped during this upgrade. A fresh recovery
rebuilds from retained events.
This does not repair rows already lost by an earlier snapshot restore: a warm
restart can retain that restore's checkpoint and skip the missing history. Such a
deployment still needs an explicit full rebuild from complete retained events;
automatic repair of that upgrade path remains unresolved. This cache repair does
not replace the full backup set or establish that an operator's backup is complete.
Retain the event history needed for recovery.

Snapshot format 44 preserves each live tenant registration, including its original
registration event sequence. A cold restore brings that row back with the tenant's
inventory; events after the snapshot can still offboard that tenant. Restore
rejects a snapshot whose registration is absent, duplicated or belongs to another
tenant. Earlier formats are discarded because their covered checkpoint can skip
the registration event. An installation already affected by a previous restore
still needs the explicit retained-event rebuild described below.

Tenant creation times come from the original `tenant.registered` event. Replaying
that event preserves the time, and a legacy rename keeps the first registration's
creation time. Older versions stamped the database clock instead: a full rebuild
corrects those historical rows to the retained event time. A warm restart or a
snapshot restore preserves the existing row and does not perform that correction.

## Certificate replay after an interrupted write

A certificate event can reach JetStream before its PostgreSQL transaction fails.
Recovery must preserve the order of ownership, verification, revocation and
certificate recording. Applying an old event to newer rows can change its meaning,
including when its original SQL predicate now matches no rows.

Certificate metadata commands acquire the tenant's ordering lock before
appending their event. This prevents concurrent issuance and revocation from
committing their projections in the opposite order. It does not repair an
already interrupted event: preserve the retained history and follow the rebuild
procedure below when the ordering guard refuses incremental recovery.

Offboarding ends that customer's registration, even if a later customer receives
the same tenant UUID. Certificate recording recovery uses only the current
registration's history and rejects retries of the erased customer's commands.
Legacy registration events that renamed a live customer still permit recovery
within that customer's lifetime. A missing or mismatched registration anchor
requires the retained-event rebuild below; recovery does not guess which
customer owns the certificate history.

Agent endpoint-verification reports use the same admission path. A successful
report can supersede a discovered certificate, so ingestion records and projects
the observation under the metadata lock before returning. This prevents a
concurrent renewal from advancing certificate state ahead of an unprojected
listener observation. A failed observation write does not create a verified
delivery receipt. Existing ordering gaps still require the retained-event
rebuild described below.

Migration 0208 adds exact completion receipts for certificate-dependent events.
Each receipt commits with the whole event transaction and binds its immutable
envelope. A repeated completed event is inert, including a duplicate retained
after JetStream's deduplication window expires. A sequence watermark or old
recording cursor alone cannot establish that completion. Snapshot format 40 added
these receipts; earlier snapshots and legacy rows cannot supply them. Format
41 added the nullable certificate validity anchor introduced by migration 0209.
This is the actual local signing constructor's timestamp, bound to the signed leaf
and preserved through observations, event replay and snapshot recovery. Historical
and external rows are not backfilled with guessed issuance times. The current
reader rejects older snapshot formats and rebuilds from retained events rather than
advancing a checkpoint from an incomplete snapshot.

Migration 0436 bounds that recovery's work. Before 0436 each recording re-read the
tenant's whole certificate history, so recording an inventory took time that grew
with its square. The tenant's ordering watermark row now carries a recovery
checkpoint: the highest sequence up to which an earlier recovery, under the same
ordering lock, found an exact receipt for every event. A recording verifies or
recovers every event after it, re-verifies 16 events of the history below it
(rotating, so the whole history is checked again continuously), and advances the
checkpoint in the same transaction. A trigger marks any change to a receipt's
sequence, identity or digest, and the next recording re-verifies from the changed
receipt, so a corrupted receipt anywhere still refuses the next append. A
rolled-back recording leaves the checkpoint where it was; a rebuild, snapshot
restore or offboarding resets it with the row, and the next recording verifies the
history from the registration once. Snapshot format 112 carries this state; older
snapshots are rebuilt from retained events.

When recovery reports that a certificate recording requires a full retained
read-model rebuild, stop mutating control-plane replicas and use the existing
deployment configuration with `trstctl --rebuild`. This reconstructs state and
receipts from complete retained events. Do not clear a checkpoint, manufacture
a receipt, or change lifecycle rows to get past the refusal. A warm restart does
not automatically perform this full rebuild. A full rebuild queues no alert, notice,
ticket note, revocation, CRL publication, legal-hold change, report removal, observer
event, renewal-information fetch or decoy scan again for an event the deployment had
already projected, nor re-runs a rotation step, discovery scan, cloud machine change,
dynamic-secret, managed-key, code-signing or notification-test command: a command row
the sweep reclaimed after delivery is re-recorded as delivered, so its job keeps an id and
nothing is dispatched again. An event recorded but not yet projected when the rebuild
starts still queues its effect once. A secret sync whose row is re-created pending writes
no target again, since its receiver takes only an unfinished job, and a connector
right-sizing operation takes the original command id its events name (A237L4-L1 to
A237L4-L4).

If a recorded issuance event remains but its certificate read row is missing,
issuance refuses to sign again. HTTP callers receive `503` with
`recovery_required: "read_model_rebuild"` and `retryable: false`; this requires
operator recovery, rather than immediate automatic retries. After the ordered
rebuild completes, retry the unchanged request with the same `Idempotency-Key`
to recover its original certificate. A lost SQL transaction that left no completed
projection receipt can still recover incrementally from the retained issuance
without another signature.

The served privacy-erasure path rebinds existing receipts inside its verified
generation preparation transaction. Generic tenant-key-domain rewrapping
(migration and key rotation) has a different limit: it refuses a changed
certificate-dependent envelope until a recovery-safe bridge for the actual
old/new pair exists. This includes an encoded CSL container in a certificate
ownership reason. Hot PostgreSQL stages may already have run before that history
refusal, so the operation remains failed and retryable, not a completed migration
or rotation; a rotation in that state keeps both key generations readable. The
refusal preserves the original history; it does not establish full support for
rewrapping that input.

## The backup set

Back up **all** of the following. The convention is that **any new persistent
store joins this set** — if a feature adds a datastore, its backup is part of this
list. This is **enforced, not assumed**: a manifest test classifies every
table the migrations create as recovered by replaying the event log, recovered from
the PostgreSQL dump, or ephemeral, and fails the build if a new table is left
unclassified — so a store cannot silently fall out of the recovery plan.

| What | Why | How |
| --- | --- | --- |
| **Event log** (NATS JetStream) | The **source of truth**. Restoring it reconstructs all event-sourced state (owners, issuers, identities, certificates, profile versions, OCSP/CRL responder rows, lifecycle, the attributed audit trail, and audit-feed configuration/cursor/receipt/failure projections). | `trstctl --full-backup-dir=/backups/trstctl-YYYY-MM-DD` writes `events.jsonl`; `trstctl --backup=events.jsonl` remains the event-log-only command. |
| **PostgreSQL independent state and restore receivers** | The read model is rebuildable from the log, but **independently retained operational state** lives here: API tokens, bootstrap tokens, spent single-use MDM SCEP challenge nonce hashes, CT config/checkpoints, CA lifecycle records, approvals, sealed credentials, stored secret rows, outstanding one-time secret-share rows, policy bindings, federation peer import cursors, queued outbox work, durable scheduled-rotation tick/cursor authority and due-edge commands, and durable privacy-erasure idempotency evidence. The paired artifact also carries logical audit checkpoints so restore can prove every hidden tenant prefix still exists in the event artifact before mutation; `audit.archived` v2 can reconstruct those checkpoint rows during an event-only projection rebuild. | `trstctl --full-backup-dir=/backups/trstctl-YYYY-MM-DD` writes `postgres-state.jsonl` with one manifest-covered row stream for every table in `RecoveredFromPostgresBackup`. |
| **Audit export signing key** | So pre-restore signed evidence bundles still verify (R2.1). | The key is a purpose-constrained `audit-export` handle inside the signer's sealed key store, captured with that store below. `TRSTCTL_AUDIT_SIGNING_KEY_FILE` names only the one-time legacy PEM migration path; new backups do not copy a separate plaintext key artifact. |
| **KEK** (key-encryption key) | The root of trust for everything sealed at rest: stored credentials (R3.1) **and** the signer's CA key (R3.2). Without it, sealed material cannot be opened. | Copy `TRSTCTL_SECRETS_KEK_FILE` to secure storage, separately from the sealed data it protects. |
| **Deployment KEK generations** | After a deployment KEK rotation, every stored credential of a tenant without its own key domain is wrapped under a key held by an operator wrapper (a wrapper file or an HSM key). The wrapped key is in PostgreSQL (`deployment_kek_domain`) and in the operator tenant's `deployment.kek.*` history. | Restore the wrapper of the current generation (the wrapper file, or the HSM key and the signer's tenant KEK file) before starting the control plane. Keep the key file and every retired wrapper as long as backups taken before a rotation. |
| **Tenant-domain HSM wrapper keys** | The AES-256 keys on the HSM that wrap the domain KEKs of tenants migrated to a `pkcs11` wrapper. The database backup holds only the HSM-wrapped domain KEK. | Back up each key with the HSM's own backup or cloning, keep the signer's tenant KEK file (wrapper ID to key label) with the deployment configuration, and restore both before restoring such a tenant; a missing key fails only that tenant closed. A tenant rotated off a key still needs that key to restore a backup taken before the rotation, so keep it as long as such backups. |
| **Tenant-domain wrapper files** | Independently custodied roots that can unseal opted-in tenant domains without granting authority over neighboring domains. They are intentionally not captured inside the application backup they protect. | Back up every file named by `secrets.tenant_seal_local_wrappers` under separate operator custody. Restore the exact wrapper ID-to-file mapping before starting a tenant-domain restore; missing or wrong material fails only that tenant closed and never falls back to the deployment KEK. A backup taken before a tenant key rotation opens with the wrapper the tenant was under then, so keep a retired wrapper file as long as such backups. |
| **Signer authorization secret** | The signer-side content-authorization root for dual-control CA handles. Without it, restored privileged handles fail closed because the signer cannot verify approval tokens. | The full backup captures `TRSTCTL_SIGNER_AUTH_SECRET_FILE` as an encrypted artifact; keep the backup encryption key outside the backup directory. |
| **Signer key store** | The issuing CA and audit-evidence private keys, **sealed at rest** (R3.2/AUD-63), plus the atomic PCAS spent-token claim directories. Restoring the whole tree preserves both key identities and single-use refusals. | The full backup encrypts the signer's key-store directory (`--keystore`) file-by-file and hashes the encrypted tree in `manifest.json`; the KEK is still restored separately. Do not restore only the `.key` files. |
| **Control plane keys** | The sealed key with which the replicas sign their verdicts about agents (`agid-control-plane` in the replicas' key directory). The signer trusts its public half and never accepts another, so a restored replica that lacks it refuses to start. With one key directory for the signer and the replicas, the signer key store above holds it. When the signer has a directory of its own, the replicas' directory is another one, and this is another artifact. | The full backup copies the directory as it is, sealed under the deployment KEK, never opened, and lists it as `control-plane-keys` in `manifest.json`. Its verification reports a backup that lacks it as incomplete. |
| **Issuing CA certificate** | So the control plane reuses the same CA cert across a restore (stable identity). | The full backup captures `TRSTCTL_CA_CERT_FILE`. |
| **Built-in HTTPS identity** | The certificate and private key with which the control plane serves HTTPS when it uses its own (`server.tls.mode: internal`). Whatever pins that certificate (the Kubernetes controller, the node agents, the command line, a browser) keeps working after a restore. | The full backup captures `data/tls/internal-server.pem` (`TRSTCTL_SERVER_TLS_INTERNAL_STATE_FILE`) as an encrypted artifact, `server-tls-identity`, when the file exists, and a restore puts it back. A server with an operator's certificate (`server.tls.mode: file`) has none: keep that certificate and its key yourself. A backup made before this release lacks it, and the restored server makes a new certificate; see [After a restore](#after-a-restore). |
| **Compliance reports** | The signed report each completed scheduled-report run recorded lives outside the event log, under `audit.archive_dir` or in the archive object store, so neither the log nor the database can bring it back. | The full backup reads every completed run's report through the archive, checks it against the run's SHA-256, and writes them with an index as one encrypted `report-archive` tree. A run whose report was already gone is listed in the index, not fatal. A run the report retention removed is left out. |
| **Privileged session recordings** | The database and event log recover the session index and its legal hold. Playback also needs the signed manifest and encrypted chunks in the tenant's archive object store. The full backup's `report-archive` covers compliance reports only. | Preserve the archive objects and their tenant paths with the storage provider's backup or replication tools. Keep the object versions required at the database recovery point, their retention and hold settings, the signer's verification keys and the applicable wrapping keys. Configure the restored instance's `audit.archive_object_store` and object store to read the recovery copy. |

For a recording recovery drill, seal a disposable session with identifiable output, place it on legal hold, and record its session ID before taking the backup. On the restored instance, read `GET /api/v1/access/sessions/{id}/recording` and confirm the hold. Call `GET /api/v1/access/sessions/{id}/recording/verify` with `access:read` and require `verified: true` with the expected chunk count. An HTTP 200 can also carry a failed verification. With an authorized `recordings:read` credential, page through `/recording/frames` on the same session until you see the original output. Check that a requester lacking playback permission still gets HTTP 403. Keep credentials and session contents out of the drill report.

The signer's CA key is now **persisted, sealed at rest** (R3.2) — it survives a
restart and is part of the backup set above. Restore it (the sealed key store) and
the KEK into a fresh signer to recover the CA identity; see Scenario B below. Keep
the **KEK separate** from the sealed data it protects.

## Full backup

Use the full DR command for production drills and release gates. The process that
runs it must read the signer's own key store. With a signer that this control plane
starts (child mode), that is `TRSTCTL_SIGNER_KEY_STORE_DIR`. With an external signer,
set `TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` to the directory that the signer runs with as
`--keystore`, and give the process read access to it. Without it, the backup stops and says
`signer custody ... is missing issuing-ca.key`. Where the replicas' key directory is
another one, the backup also captures that directory's sealed `agid-control-plane`:
[the full list of what each host holds](#what-each-file-on-a-replica-host-is-for).

```bash
# Requires external Postgres and external NATS.
TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE=/secure/trstctl-full-backup.key \
  scripts/dr/full-backup.sh /backups/trstctl-$(date +%F)
# equivalent:
trstctl \
  --backup-encryption-key-file=/secure/trstctl-full-backup.key \
  --full-backup-dir=/backups/trstctl-$(date +%F)
# -> "wrote full backup with <N> artifacts to ..."
```

The artifact directory contains:

- `events.jsonl.enc`: the event log, with the same integrity trailer as
  `trstctl --backup`.
- `postgres-state.jsonl.enc`: all tables classified as
  `RecoveredFromPostgresBackup`, written as JSONL with its own integrity trailer.
  Both files are encrypted with the backup key in blocks (AES-256-GCM) while they are
  written, so neither is ever on the disk in clear. They hold the names, addresses and
  histories of every tenant. A set of version 0.7.5 or earlier holds them as readable
  `events.jsonl` and `postgres-state.jsonl`: this version restores it, but keep such a set
  on an encrypted disk, or replace it by a new one. So does a set that you take without a
  key (`TRSTCTL_BACKUP_ALLOW_UNENCRYPTED=true`, for a lab only).
- `files/`: the CA certificate in plaintext, plus `.enc` AES-256-GCM envelopes
  for the signer authorization secret, sealed signer key-store files and, when the
  signer's key store is not the replicas' key directory, the replicas' sealed
  `control-plane-keys`. The
  audit-evidence key is one sealed handle inside that store. When any report run
  has completed, `files/report-archive.enc/` holds the encrypted compliance
  reports and their index; a full restore puts each report back where its run's
  reference says (`audit.archive_dir` or the object store, which must be
  configured on the target) and reads it back against its digest, and the restore
  drill restores them into its isolated target and attests how many matched.
- `manifest.json`: artifact hashes, byte counts, sensitivity flags, source paths,
  encryption metadata, plaintext hashes for encrypted artifacts, and recovery
  classes for every persistent table.

### Keep a copy in the object store

With an [object store](configuration.md#object-store) configured, a finished set
uploads as `backups/<directory name>/` beneath the deployment prefix. Upload and
download require the original deployment KEK to authenticate the manifest, and
re-hash every required artifact before reporting success:

```bash
trstctl --full-backup-upload=/backups/trstctl-$(date +%F)
# -> "uploaded <N> objects (<B> bytes; 0 already stored by an earlier attempt) to s3://..."
trstctl --full-backup-download=trstctl-2026-10-25 \
  --full-backup-download-dir=/restore/trstctl-2026-10-25
# -> "downloaded ... ; <N> artifacts re-hashed against its manifest"
trstctl --full-restore-dir=/restore/trstctl-2026-10-25
```

Every object is created once with its SHA-256, which the store verifies, and the
manifest is uploaded last, so a set whose manifest is in the store is complete. A
complete set is never replaced under the same name. An upload interrupted before
its manifest resumes on the next run: objects already stored with the same bytes
are kept, and one holding different bytes stops the upload. A download refuses a
set without its manifest, writes only into a new or empty directory, checks each
object against its stored checksum as it arrives, and exits non-zero unless every
required artifact re-hashes against the authenticated manifest. A set holds every tenant's data,
with sensitive artifacts already encrypted, so it lives under `backups/` rather
than a tenant prefix. One artifact can be at most 5 GiB (no multipart upload). The
served DR posture and the scheduled restore drill still read
`TRSTCTL_BACKUP_DIRECTORY`; to drill a set kept only in the object store, fetch it
into that directory first. Bucket replication, versioning and object lock remain
yours to configure.

Full backup uses one explicit consistency cut across both stores. Tenant mutation
transactions hold the shared side of a PostgreSQL backup write fence before they
append to the event log. The backup path takes the exclusive side only long enough
to record the event-log head and pin a read-only repeatable-read PostgreSQL
snapshot, then releases it before streaming rows. It exports only events through
that head and writes the PostgreSQL state from the pinned snapshot with the same
event-cut sequence in its header and trailer. Mutations after that cut are
intentionally absent from both artifacts and are captured by a later backup.

In the Docker Compose evaluation topology, the serving control plane deliberately
does not mount signer custody. The stack has two one-shot services for this, `backup` and
`restore`, which mount the custody read-only (backup) or write it (restore) and take
the backup key on standard input. They also save and restore the keys that a full backup leaves
out: the deployment KEK, the signer's own KEK and the event authentication key. The
[Compose backup and restore runbook](runbooks/compose-backup-restore.md) has the commands. The
command checks for the issuing-CA and audit-export sealed handles before exporting the event and
PostgreSQL state; a directory that merely exists at the expected path is insufficient. A
successful manifest still needs an isolated restore drill to qualify all captured keys and
independent state. Keep the encryption key outside the artifact directory.

A subject erasure can briefly have sanitized replacement history ready while its
final PostgreSQL projection is still recoverable from a durable preparation row.
Every PostgreSQL-state export checks for that row inside the pinned snapshot and
refuses before writing artifact bytes. Standalone PostgreSQL-state exports hold the
shared cutover fence for their complete transaction. A full backup begins and pins
the snapshot while its session owns the exclusive consistency fence, then atomically
downgrades that same session to a transaction-scoped shared fence before streaming;
the preparation check reads that pinned view before any artifact byte. Retry after
startup has autonomously completed the preparation. The preparation table is still
classified as independent PostgreSQL recovery authority, so restore tooling never
silently drops a crash marker from an older or externally produced artifact.

**Full-backup encryption.** Full backups contain operational secrets,
so the production path requires `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE` (or the
equivalent `--backup-encryption-key-file`). The file is raw operator-held key
material and is **not copied into the artifact**. Each sensitive artifact is
encrypted with AES-256-GCM via the single crypto boundary, bound to its
manifest role as associated data, and recorded with ciphertext + plaintext hashes.
If a lab export truly must be plaintext, set
`TRSTCTL_BACKUP_ALLOW_UNENCRYPTED=true` or pass
`--allow-unencrypted-full-backup`; the manifest records that explicit override.

The deployment KEK is also **not copied into the artifact**. The manifest records
its configured path as a sensitive reference, and operators restore that file from
separate key custody before running full restore. This keeps ciphertext and the
key that opens it out of the same folder.

New full backups authenticate `manifest.json` with the deployment KEK-derived
backup integrity key. Full restore, object-store upload and download, the served
DR posture, upgrade preflight, and the scheduled restore-drill precheck verify
that proof before trusting artifact roles, encryption settings, or file hashes.
Older full backup sets without this proof are refused by these production paths;
take a new full backup before relying on an older set as a recovery point. A
successful authenticated file check still needs an isolated restore drill to
prove the recovered services and state work together.

The DR posture and served upgrade preflight share one verification result. A
first read, or a read after five minutes, starts one background pass and reports
the backup as unverified while it runs. Concurrent reads do not start more disk
passes. The pass has a ten-minute deadline; `last_verified_at` is the time the
completed pass actually checked the files. Retry the read after it finishes.
Artifact paths must stay inside the set, and verification reads only regular
files through the backup directory handle with byte bounds from the manifest.

## Backup and restore on Kubernetes

On Kubernetes you cannot run `trstctl --full-backup-dir` in the control plane's pod. The control-plane container
has no shell, does not mount the signer's key store (by design: a compromised control plane must not reach the CA
key), and the signer listens on a socket inside the pod. The chart therefore runs the backup in a pod of its own, for
as long as it takes: the control plane's pod with the settings and Secrets of the control plane, the key store mounted
read-only, and its own signer beside it. The running control plane never mounts the key store. Backup and restore are
off until you turn them on. They need Kubernetes 1.29 or later (a signer that ends with the job is a native sidecar).

### What to keep outside the cluster

A backup does not hold the keys that open it, and a restore from nothing starts with an empty cluster. Keep these
somewhere that survives the cluster, apart from the backups themselves:

| What | Where it is | Why |
| --- | --- | --- |
| The backup encryption key | The Secret that `backup.encryptionKey.existingSecret` names (below) | A backup cannot be opened without it. |
| The deployment KEK | `trstctl-kek` (or your `kek.existingSecret`) | Nothing sealed opens without it, and the restore stops without it. |
| The signer's KEK | `trstctl-signer-kek` (or your `signer.kek.existingSecret`) | It opens the signer's key store, which holds the issuing CA key. |
| The signer's authorization secret | `trstctl-signer-auth` (or your `signer.auth.existingSecret`) | The restore compares it with the backup and stops when it differs. |
| The event authentication key and the datastore settings | The Secrets that `nats.existingSecret` and `postgres.existingSecret` name | They are not in the backup. |
| The backups | The claim `trstctl-backups`, or the object store | Copy each set off the cluster (below). |

The Secrets that the chart makes (`trstctl-kek`, `trstctl-signer-kek`, `trstctl-signer-auth`, `trstctl-session`) carry
`helm.sh/resource-policy: keep`: `helm uninstall` leaves them, and so it leaves the claim for the backups. It deletes the data claim and the
signer's key store claim, with the CA key. Export the keys, without printing them, to files that you move to your
secret store, then delete the local copies:

```bash
umask 077
mkdir trstctl-custody
kubectl -n trstctl get secret trstctl-kek -o jsonpath='{.data.kek\.bin}' | base64 -d > trstctl-custody/kek.bin
kubectl -n trstctl get secret trstctl-signer-kek -o jsonpath='{.data.kek\.bin}' | base64 -d > trstctl-custody/signer-kek.bin
kubectl -n trstctl get secret trstctl-signer-auth -o jsonpath='{.data.sign-auth\.bin}' | base64 -d > trstctl-custody/sign-auth.bin
kubectl -n trstctl get secret trstctl-backup-key -o jsonpath='{.data.backup\.key}' | base64 -d > trstctl-custody/backup.key
```

### Turn the backup on

Make the key that encrypts the backups, put it in the cluster, and keep a copy outside it:

```bash
umask 077
openssl rand 32 > backup.key
kubectl -n trstctl create secret generic trstctl-backup-key --from-file=backup.key
helm upgrade trstctl deploy/helm/trstctl --namespace trstctl --reuse-values \
  --set backup.enabled=true --set backup.encryptionKey.existingSecret=trstctl-backup-key
```

This makes a CronJob, `trstctl-backup`, that runs at 02:17 every day (`backup.schedule`), and a claim, `trstctl-backups`
(`backup.storage.size`, 2 Gi), for the sets. With volumes that one node can use (`ReadWriteOnce`), the job runs on the node of
the control plane. Use `backup.storage.existingClaim` for a claim of your own.

With `networkPolicy.enabled` (the default) the chart also makes a NetworkPolicy, `trstctl-maintenance`, for the pods of the
backup and restore jobs, because they mount the key store and the backup key. It admits no connection into them. They may
reach DNS, PostgreSQL and NATS (on `networkPolicy.postgres.port` and `networkPolicy.nats.port`, and only at
`networkPolicy.egress.allowedCIDRs` when you set it), the object store when `backup.upload` or `restore.download` is on
(TCP 443 at any address), the isolated signer when `signer.mode=isolated`, and whatever `networkPolicy.egress.extra` adds. The
signer's policy admits these pods too. If your object store is not on port 443, set `networkPolicy.objectStore.port`, and set
`networkPolicy.objectStore.allowedCIDRs` to its addresses to close the port to everything else. If your database is somewhere
unusual (another port, or an address that the generic rule does not reach), set `networkPolicy.postgres.port` and
`networkPolicy.egress.allowedCIDRs`, or add a rule to `networkPolicy.egress.extra`.

### Take a backup

Run the same job when you want one now. It does not stop the control plane:

```bash
kubectl -n trstctl create job --from=cronjob/trstctl-backup trstctl-backup-now
kubectl -n trstctl wait --for=condition=complete job/trstctl-backup-now --timeout=10m
kubectl -n trstctl logs job/trstctl-backup-now -c backup
```

The log ends with what it wrote: `wrote full backup with 9 artifacts to /backups/trstctl-20261224-021705Z`. The name is the
time of the backup (UTC). A job that fails leaves a folder without `manifest.json`, which no restore takes. Delete a job
with `kubectl -n trstctl delete job <name>`. The chart keeps the last three
(`backup.historyLimit`). The sets stay on the claim until you remove them, so prune the claim to the number you want.

With `backup.upload=true`, the job then copies the set to the object store that you configure with `extraEnv`
([Keep a copy in the object store](#keep-a-copy-in-the-object-store)), and its log says
`uploaded N objects`.

### Copy a set off the cluster

A set on the claim is lost with the cluster. Use `backup.upload=true` and an object store, or copy the folders out with a pod
that mounts the claim and has `tar` (any image that does; this one is `alpine:3`):

```bash
umask 077
kubectl -n trstctl run backup-copy --image=alpine:3 --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"backup-copy","image":"alpine:3","command":["sleep","3600"],"volumeMounts":[{"name":"b","mountPath":"/backups"}]}],"volumes":[{"name":"b","persistentVolumeClaim":{"claimName":"trstctl-backups"}}]}}'
kubectl -n trstctl wait --for=condition=ready pod/backup-copy --timeout=2m
kubectl -n trstctl cp backup-copy:/backups ./trstctl-backups
kubectl -n trstctl delete pod backup-copy
```

The folders hold the whole installation, encrypted with the backup key, so protect them like the key.

### Rehearse a restore

Rehearse in another namespace, with datastores of its own, so that nothing of the real installation is touched.
Take the steps of [Restore from nothing](#restore-from-nothing) with `trstctl-rehearsal` for the namespace, the Secrets from
your custody copy, and the set copied in. Finish with the checks under [What to check afterwards](#what-to-check-afterwards).
The rehearsal proves the backup key, the KEKs and the set together. Repeat it after every change of
a key, the chart version or the signer's custody. The rehearsal's control plane has the HTTPS key of the real one, and
because its Service has other names, it adds them to the certificate: the fingerprint differs from the real one and the key
is the same. A restore into the same namespace keeps the certificate as it was. Delete the rehearsal namespace when you are done.

### Restore from nothing

You have a cluster without the installation, the Secrets of your custody copy, the backup key and a set. The datastores
come first (PostgreSQL and NATS, empty). Then:

1. Make the namespace, and make the Secrets again from your custody files, under the names that your values give them. The
   evaluation overlay makes its own KEK Secrets, which would not hold your keys, so name yours in the values, as a production
   installation does already:

   ```bash
   kubectl create namespace trstctl
   kubectl -n trstctl create secret generic trstctl-kek --from-file=kek.bin=trstctl-custody/kek.bin
   kubectl -n trstctl create secret generic trstctl-signer-kek --from-file=kek.bin=trstctl-custody/signer-kek.bin
   kubectl -n trstctl create secret generic trstctl-signer-auth --from-file=sign-auth.bin=trstctl-custody/sign-auth.bin
   kubectl -n trstctl create secret generic trstctl-backup-key --from-file=backup.key=trstctl-custody/backup.key
   ```

   Make the Secrets of the datastores (the evaluation overlay's `trstctl-eval-postgres`, or your own) and start empty PostgreSQL and NATS.
2. Install the chart without a control plane, so that its claims and Secrets exist and nothing serves:

   ```bash
   helm install trstctl deploy/helm/trstctl --namespace trstctl -f <your values> \
     --set replicaCount=0 --set kek.existingSecret=trstctl-kek --set signer.kek.existingSecret=trstctl-signer-kek \
     --set signer.auth.existingSecret=trstctl-signer-auth \
     --set backup.enabled=true --set backup.encryptionKey.existingSecret=trstctl-backup-key
   ```

3. Put the set on the claim `trstctl-backups`. The restore job runs as user 65532, so give that user the files:

   ```bash
   kubectl -n trstctl run backup-copy --image=alpine:3 --restart=Never \
     --overrides='{"spec":{"containers":[{"name":"backup-copy","image":"alpine:3","command":["sleep","3600"],"volumeMounts":[{"name":"b","mountPath":"/backups"}]}],"volumes":[{"name":"b","persistentVolumeClaim":{"claimName":"trstctl-backups"}}]}}'
   kubectl -n trstctl wait --for=condition=ready pod/backup-copy --timeout=2m
   kubectl -n trstctl cp ./trstctl-backups/trstctl-20261224-164230Z backup-copy:/backups/trstctl-20261224-164230Z
   kubectl -n trstctl exec backup-copy -- chown -R 65532:65532 /backups
   kubectl -n trstctl delete pod backup-copy
   ```

   Or leave the set in the object store and name it in the next step.
4. Run the restore. It takes the newest set on the claim, or the one that `restore.set` names:

   ```bash
   helm upgrade trstctl deploy/helm/trstctl --namespace trstctl --reuse-values --set restore.enabled=true
   kubectl -n trstctl wait --for=condition=complete job/trstctl-restore --timeout=30m
   kubectl -n trstctl logs job/trstctl-restore -c restore
   ```

   With the set in the object store, add `--set restore.download=true --set restore.set=<name>`. The restore job puts the key
   store, the CA certificate and the HTTPS identity back, starts a signer on the restored key store, restores the event log and the database, and ends
   with the moment to which everything went back. Deliveries with an unknown outcome come back held, as
   [Restoring](#restoring) explains. A release that was installed before this was the default keeps its old value under
   `--reuse-values`, and the job then stops and says so: add `--set restore.carryUncertain=true`.
5. Start the control plane, and take the restore job away:

   ```bash
   helm upgrade trstctl deploy/helm/trstctl --namespace trstctl --reuse-values \
     --set restore.enabled=false --set replicaCount=1
   kubectl -n trstctl rollout status deploy/trstctl --timeout=10m
   ```

   Start one replica first, and the others (`replicaCount`) when it is ready. Make a new session secret only if you lost the old one:
   people sign in again.

### What to check afterwards

1. [After a restore](#after-a-restore): revocations first. The restore undid everything since the backup.
2. The CA is the one you had: `trstctl-cli ca authorities list` shows the same ID and fingerprint, and a certificate issued before the backup
   verifies and answers OCSP `good`.
3. Issue a certificate, and verify it.
4. The HTTPS certificate: `kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl server-certificate` prints the same
   certificate as before the loss, so the Kubernetes controller, the node agents and the command line trust it still. A backup made
   before the HTTPS identity was part of it makes the restore end with a note and the commands that give the new certificate to the agents.
5. The agents read `online` about a minute after the control plane is ready: `trstctl-cli agents list --all`.
6. Browser sessions end. The key that signs them is not in the custody export, so everyone who was signed in in the console signs in again.
   The access keys (API tokens) made before the backup still work; the ones made after it are gone.

### With an isolated signer, and what is not covered

With `signer.mode=isolated` the signer is a Deployment of its own. The backup job does not start another: it reaches the
running signer over the mutual TLS channel that the control plane uses, and mounts the signer's key store read-only. The job must run on the node
that has the key store when that claim is `ReadWriteOnce`. The restore has two stages because the signer must not run while its key store is
written: scale the signer to zero (`kubectl -n trstctl scale deploy/trstctl-signer --replicas=0`), run the restore with `restore.stage=files`,
scale the signer to one, run it again with `restore.stage=finish`, then start the control plane.

Not covered: PostgreSQL and NATS themselves (the backup reads them, and a restore fills new ones), the object store's own data, the
privileged session recordings ([the table above](#the-backup-set) says how to keep those), and the evaluation overlay's datastores, which hold
the data of a test installation.

## Event-log-only backup

```bash
# Requires the external event store and the deployment's external PostgreSQL DSN.
trstctl --backup=/backups/trstctl-events-$(date +%F).jsonl
# -> "backed up <N> events to ..."
```

The PostgreSQL connection is not backup payload. It supplies the deployment-wide
shared history-generation barrier for the complete export, so a privacy rewrite
cannot switch the authoritative JetStream generation between the first and last
record. Event-only backup therefore fails closed unless both
`TRSTCTL_POSTGRES_MODE=external` / `TRSTCTL_POSTGRES_DSN` and
`TRSTCTL_NATS_MODE=external` / `TRSTCTL_NATS_URL` identify the live deployment.
The exporter preflights the entire pinned cut before writing even the JSONL
header. A malformed or unsanitized schema-v1 scheduled-rotation event therefore
fails with a fixed sanitation-required error and leaves a zero-byte destination;
filtering, a retention checkpoint, or a small result limit cannot hide it.

The backup is **newline-delimited JSON** — a self-describing, versioned header
followed by one record per event (id, type, tenant, time, data, and the recorded
actor), and a final **integrity trailer**. It is portable and inspectable, and it
captures the complete envelope so the recovered audit trail is intact.

**Integrity.** The trailer carries a **SHA-256** over the entire stream
(header + every record), so a bit-flip, a truncation, or a removed record is
detected — the event-log phase of `--full-restore-dir` recomputes the hash and
**refuses a tampered or corrupt backup, fail-closed**, before appending a single
event. When the deployment KEK exists (`TRSTCTL_SECRETS_KEK_FILE`), the trailer
also carries an
**HMAC-SHA256** domain-derived from that key, binding the backup to this
deployment so an attacker who can rewrite the file cannot forge a matching
trailer. All hashing/MAC routes through the single crypto boundary; the
signer is not involved and no signing private key enters the control-plane
process. Restore the same KEK before verifying a keyed backup.

Restore now requires that deployment KEK. After the artifact HMAC verifies, the
recovery composition derives a second domain-separated authorization bound to the
exact event cut, artifact SHA-256, and a canonical digest of every sequence, gap,
subject, message ID, and stored envelope the restore will consume. The event log
accepts only an opaque Go capability whose MAC verifies under a key held in locked
memory; an ordinary caller cannot manufacture that capability from a digest or a
byte slice. It first validates the supplied history into a private disk spool,
recomputes the bound digest, and then restores only from that spool. This prevents
a callback from swapping a different history between authorization and mutation.
A nonempty digest, direct `Append`/`Import`, or a transplanted capability is not
restore authority.

Full-restore event verification is streaming: it rolls the SHA-256/HMAC over each
line, writes validated event records to a temporary spool file, verifies the
trailer, and only then replays the spool into the empty target log. Memory usage
is bounded by the largest event line rather than by the full backup size, while a
corrupt trailer still rejects before the target event store is mutated.

## Restoring

With independently configured tenant-event custody, full capture writes
PostgreSQL-state v2. Opted-in rows are tenant ciphertext; never-enabled rows keep
their legacy data. Protected event streams use event-backup v3, preserving the
exact stored envelopes. Current readers accept the older formats too. Configure
`TRSTCTL_BACKUP_MANIFEST_SIGNING_KEY_FILE` at capture and independently pin its
public key with `TRSTCTL_BACKUP_TRUSTED_MANIFEST_KEY_FILES` for protected SQL full
restore. The key carried in an artifact is not a trust anchor.

Keep the ORIGINAL current event custodian outside the backup and restore roots.
Do not restore an older tenant key. Complete SQL-artifact authentication, frame
validation and ownership preflight finish before its current-custody factory or
SQL import. A verified removed lifetime is omitted; an active lifetime opens
under its exact source-selected key. Source counts and authenticated `records`/
`tables` stay intact. The restore summary reports `applied_records`,
`applied_tables`, `omitted_records` and `redacted_records` separately. A scrubbed
signer-handle denial row still counts as applied; erasure cannot make its old
handle reclaimable. Legacy plaintext remains readable in the original artifact,
even when its retired registration is suppressed on import.

Full capture of retained activated history requires its configured current
custodian. A native full-backup test removes that configuration only for a new
capture: source-authority verification refuses, no complete manifest is written,
and the original protected SQL artifact is unchanged. Keyless copying and
structural verification of protected event bytes remain separate operations.

The local protected restore tests use explicit opt-in/manifest fixtures and the
shipped CA/audit signer child in Mac evaluation mode. Public opt-in controls,
managed archives and a complete operator/image replay remain
under development; see the [offboarding boundary](limitations.md#tenant-offboarding-boundary).

Read-model snapshot formats 67 and later use 8 MiB ciphertext chunks for opted-in tenants,
with the exact source cut and complete generation bound into every chunk. Snapshot
capture catches up first; retained activation without custody and unknown/future
registrations refuse. Restore validates every payload and owner before SQL
replacement. A currently erased cache requires full source reconstruction; after
that succeeds, only that unusable cache generation is discarded. Startup's format
floor rejects older caches, including v66, and rebuilds from source. The original
external plaintext or ciphertext artifact is unchanged. Local active/erased cache
tests are additional recovery evidence, not a public activation or final-image
operator proof.

The existing licensed audit-retention worker has additional real MinIO Object
Lock evidence. After independent signed key removal and signerless custody
reopening, original archive bytes, version, public verification and retention
deadline remain intact; the protected fields cannot open and a separately keyed
neighbor still opens. A later archive continues the original chain. This is a
component composition with local admission/destruction/signing fixtures, not a
complete production offboard or operator/image restore proof.

Restore a full artifact into a **fresh, empty** event store and a migrated empty
PostgreSQL instance:

```bash
# Restore TRSTCTL_SECRETS_KEK_FILE from separate key custody first.
TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE=/secure/trstctl-full-backup.key \
  scripts/dr/full-restore.sh /backups/trstctl-2026-05-31
# equivalent:
trstctl \
  --backup-encryption-key-file=/secure/trstctl-full-backup.key \
  --full-restore-dir=/backups/trstctl-2026-05-31
# -> "restored full backup from ... (<N> independent PostgreSQL rows)"
```

A backup taken while certificates were issued, or during a crash or failover, holds
deliveries whose outcome was unknown at that moment. A full restore brings them back. Each
keeps its uncertainty marker, which is listed under `GET /api/v1/uncertain-deliveries`
for a tenant administrator to check and release, and which blocks offboarding until then.
Deliveries to other systems keep their normal retries with the same idempotency key, so a
receiver that already acted can recognize the repeat (a notification channel without such
a check may show it twice). Certificate requests that were open are not retried: see
[After a restore](#after-a-restore). To refuse such a backup instead, add
`--full-restore-carry-uncertain=false` (or `TRSTCTL_BACKUP_RESTORE_CARRY_UNCERTAIN=false`):
the restore then says what the backup holds and stops before it writes anything.

A restore that stops part way leaves its target marked. No server starts on it. Correct
what the message says and run the same restore of the same backup again: it goes on in the
same database, event store and folders, also with another answer to the question above. To
restore a different backup, or to another place, start with an empty database and event
store.

A license file may stay configured during a
restore; the restore uses the installation ID the backup carries. Restoring event
history publishes to NATS one event at a time, so give the target NATS the same
resources as production: a starved NATS (half a CPU) restored about five events a
second.

`--full-restore-dir` requires the original deployment KEK. It checks the HMAC on
the manifest and verifies every captured artifact through the bounded,
root-confined reader before recording a restore marker or changing signer files.
It decrypts the event log and the PostgreSQL state and checks the HMAC on both before
restoring either artifact. Event history, PostgreSQL state, signer authorization,
CA certificate, signer key-store, and captured compliance report archive bytes
are copied through checked file handles into an owned private staging directory
and hashed again. The event log and the PostgreSQL state are decrypted only there; give the
temporary directory (`TMPDIR`) room for both, on a disk that may hold them, and the restore
removes them when it ends.
Restore reads those staged bytes after admission, so later changes to the
backup directory do not change the event, PostgreSQL, signer, CA, or report
material being installed. Restore checks the PostgreSQL HMAC again when
reopening the file for import. A
recomputed SHA-256 or edited manifest cannot authorize added database rows.
The command also verifies the manifest hashes for captured keys/certs and the
signer key-store tree, decrypts encrypted sensitive artifacts with the backup
encryption key, restores the event log, rebuilds the read model from that log,
verifies the PostgreSQL state, imports the admitted independent PostgreSQL rows, and then
performs one final projection rebuild. The ordering matters: the first rebuild lets
independent rows that reference rebuilt state resolve normally. The final rebuild
runs only after the PostgreSQL artifact has finished replacing independent state, so
an event that survived an append-ACK/projection-failure crash can recreate its
durable receiver instead of having that healed row erased by the later import.

After a restore onto a fresh database, local administrators sign in again.
The credential event restores the passphrase verifier and recreates the receipt
that marks session cleanup for that credential revision. Browser sessions and
login failure counters belong to the running installation. An ordinary projection
rebuild preserves them and their receipts, so replaying an earlier reset leaves
sessions established after that reset valid.

Secret-sync receiver start counts and frozen failure evidence are independent
PostgreSQL authority, so current artifacts restore them exactly before the final
replay. For a pre-0153 artifact, unrelated outbox rows receive only the neutral
receiver tuple. A legacy `secret.sync.*` row must match an exact job already rebuilt
from the paired event cut; that job supplies causal order and terminal evidence,
while old claim attempts are conservatively retained as possible receiver starts.
A missing, partial, or mismatched pair aborts the restore instead of guessing from a
SQL allocation id. The restore exception is owner-only and transaction-local, so a
normal or application-role insert cannot forge receiver authority afterward.
Scheduled audit feeds use the same conservative rule. Replay rebuilds the tenant
configuration, cursor, lag, safe error, and collector-receipt projections. If a
queued event survived but its same-transaction outbox row did not, boot
reconciliation re-reads the exact audit sequence range with privacy overlays,
checks every recorded event ID plus the seed and head, and recreates only a
byte-identical destination/payload/idempotency tuple. A shortened or changed range
is an error, not permission to enqueue current records. The paired PostgreSQL
artifact retains already-claimed outbox attempts so a full restore does not pretend
the collector boundary was never crossed.
Scheduled-rotation command receivers deliberately have no foreign key to their
rebuildable schedule projection and restore before the final replay. The
version-2 terminal event carries the exact due-edge tuple, so replay advances
from `due_at` even when producer clocks move backward, without recreating or
re-executing an old edge. A schedule-CAS miss rolls back terminalization.
Retention removes an older terminal
receiver only when that exact event is still retained, the schedule is already
beyond the edge, and a newer command exists; the newest command remains as the
finite lineage fence, while claimed or ambiguous commands are never eligible.
The scheduler's outer idempotency row, tenant scan cursor, aggregate tick, and
child command are restored in that dependency order. The tick keeps the immutable
database cutoff, start/current cursor, wrap marker, row-started snapshot, ordered
partial receipt, and remaining 50/500 budgets. Its composite foreign key prevents
the bound outer idempotency row from being collected while recovery authority is
still live. Restore preserves byte-exact terminal `200`/`503` bodies; it does not
turn an interrupted tick into success or advance its cursor. An expired different
key can later freeze that tick as indeterminate, while the original key can replay
the retained receipt exactly.
Before writing any restored file or touching either datastore, a read-only preflight
fully verifies both state streams and requires their `event_cut_sequence` values to
match. Two individually valid artifacts from different backup cuts are not one
coherent recovery point and are rejected without mutation.
`privacy_subject_erasure_operations` is intentionally restored from this
PostgreSQL artifact and is never truncated by projection rebuild or snapshot
restore: it preserves the canonical response for a pending/retried
`Idempotency-Key` even after audit retention moves the corresponding live event
into the signed archive.

Full restore is resumable after the event-log phase. If a first run
restores the event log and then fails later, retrying the same full artifact makes
trstctl verify that the already-present event log is byte-for-byte equivalent to
the same integrity-checked backup stream. Only then does it rebuild projections
and continue to the PostgreSQL state. A different backup stream still fails
closed instead of being treated as a resume.

The same rule covers a process stop in the middle of exact event ingestion. The
target keeps a durable binding to the authenticated artifact digest and declared
cut. A retry with that same HMAC-verified artifact resumes and verifies the raw
prefix before scheduled-rotation sanitation runs; a different artifact is
rejected without advancing the prefix. Serving, backup, ordinary rebuild, and
sanitation refuse a target carrying this incomplete-restore binding. After the
exact cut is complete, restore clears the binding, sanitizes legacy scheduler
history, and only then rebuilds or exposes the recovered generation.

One bounded exception handles an authenticated pre-upgrade artifact whose first
restore completed and whose live generation was then sanitized before the retry.
Generic resume remains byte-exact. The exception requires the original artifact's
HMAC, exactly the deterministic scheduler error-token changes, one cryptographically
verified profiled receipt per affected tenant, recomputed envelope/mapping/target
content roots for every intermediate generation, a continuous operation/generation
chain, and a final target identity equal to the pinned active stream. A receipt
copied from another run with the same tenant, changed count, and cut is rejected.

The live rewrite never mutates the event log of an older backup set or signed/WORM audit
archives. Those copies may still contain the source bytes and remain subject to
their original access, retention, legal-hold, and destruction controls.

An event-log-only backup remains useful for inspection and as one part of a full
backup set. `--restore=events.jsonl` now refuses before restoring files, NATS or
imported PostgreSQL state: the event log alone cannot restore independent
tenant key epochs or prove whether an already-claimed secret-sync effect
reached its receiver. Use
`--full-restore-dir` with the paired PostgreSQL artifact and separately restored
key custody. A full read-model `--rebuild` is for an existing intact deployment
whose independent PostgreSQL state and original event history are still present;
it does not turn an event-only artifact into a full recovery point.

An in-place full restore, like a suspension or erasure, refuses a tenant that has
a control-plane delivery whose outcome is uncertain: an attempt that was sent
and whose result was lost keeps its receiver-pending marker, and the refusal
names the outbox row, destination and age. Nothing is running, so waiting does
not clear it. A marker clears only on evidence (a completed delivery, a failure
proven to occur before any request byte was written, a step that runs wholly
inside the control plane, or a notification receiver's reply); no timer or later
success releases it. For what remains, a tenant administrator lists the blocking
rows with `trstctl-cli uncertain-deliveries list` and releases each one with
`trstctl-cli uncertain-deliveries release <ref>`. The release is an approved,
audited command that clears exactly the markers it names and records who asked,
who approved and why; do not edit the outbox to force a restore. The CLI refusal
of `--full-restore-dir` names the same list and release.

For a tenant still sealed after a key-domain rewrap, recovery refuses an event
and PostgreSQL sealed-copy pair that differs. Unseal that tenant before an
ordinary rebuild, or make a new full backup after unsealing. Do not clear the
restore marker or receiver fence by SQL to force service; the missing proof must
be resolved before the target can serve requests or send queued effects.

Full restore associates each retained `secret.sync.*` outbox row with its rebuilt
job by tenant, receiver idempotency key, destination, exact sealed payload, and
causal target order. It never treats the auto-increment outbox id as command
identity. This matters when concurrent source projections allocated SQL ids in the
opposite order from event history: the recovery database may allocate them in
event order during its first replay, then safely remap them to the artifact ids
without swapping jobs or receiver authority.

A backup → restore → rebuild drill is exercised in CI
(`TestBackupRestoreDRDrillReproducesState`): it asserts the recovered inventory
**matches the source** — the same rebuild-from-log equivalence the architecture
guarantees. The full-state drill
(`TestFullBackupRestoreIncludesPostgresState`) additionally seeds and restores at
least one row in every `RecoveredFromPostgresBackup` table, so auth, CA lifecycle
state, approvals, stored secrets, outstanding secret shares, policy bindings, and outbox work are proven
alongside the log-rebuilt read model. OCSP/CRL responder rows are not imported
from this PostgreSQL artifact; they are replayed from `certificate.*` /
`ca.certificate.*` / `ca.crl.published` / `ca.ocsp_responder.rotated` events.

The scheduled runtime drill uses the same `RunFullRestore` implementation, not
the narrower event-only command. It redirects all mutable destinations into an
isolated PostgreSQL database, private file-backed JetStream, and temporary signer
tree; restores the complete manifest; re-exports and compares every independent
table; starts the recovered signer and control-plane assembly; and requires the
real readiness probes to pass. Its attestation exposes those artifact, table, and
health receipts. A missing required artifact, an event-only replay, or any failed
recovered-runtime probe produces `failed`, never `restored`.

Licensed provider projections participate in normal startup catch-up,
`--full-restore-dir`/the scheduled isolated drill, and `--rebuild`.
The event-only `--restore` command refuses before projection. The tagged
composition root supplies a feature-neutral projection factory after the
recovery PostgreSQL and JetStream stores exist;
core still imports no `ee/` package. Before rebuilding, it captures uncovered
pre-event provider rows exactly once for rolling upgrades. The final rebuild
then treats the authority events as canonical for customer lifecycle,
delegation, quota, branding, and break-glass views. Those provider tables are
still carried in the PostgreSQL artifact for compatibility with backups made by
pre-event releases, but a licensed final rebuild overwrites their restored
snapshots from the event history; they are not a second source of truth.

## Recovery objectives (RPO / RTO)

These are **defaults to validate against your own infrastructure**, not promises —
they depend on how often you back up and how fast your datastores restore.

- **RPO (data loss window):** the age of your most recent backup. With a healthy
  external JetStream cluster honoring `TRSTCTL_NATS_REPLICAS` (default `3`), the
  event-log RPO approaches **zero** for acked events. `/readyz` stays ready while a
  quorum of NATS nodes serves the streams, so one node down out of three does not
  show there; watch `trstctl_event_log_replicas_actual` (below desired means a
  stream lost a replica) and treat the guarantee as broken until replication is
  restored. With periodic
  `trstctl --backup`, RPO equals the **backup interval** (e.g. 24 h). Back up at
  the cadence your RPO target requires. With cross-cluster federation enabled on a
  passive region, the passive-region RPO is bounded by the peer import interval
  (`TRSTCTL_FEDERATION_INTERVAL`) plus source JetStream health; use
  `TRSTCTL_FEDERATION_RPO` as the runbook target and do not promote until the peer
  cursor and projection lag are inside that target. A peer whose import cannot
  move logs `federation peer import is stalled` at error level, naming the
  source position and cause; alert on that line, and treat the passive
  region's state for that peer as stale from that position.
- **RTO (time to recover):** restore the datastores, run `trstctl --full-restore-dir`, and
  start serving. The rebuild is a single pass over the log (tens of milliseconds
  for thousands of events; minutes for very large logs). Plan an RTO that covers
  provisioning + full artifact restore + rebuild + independent PostgreSQL import
  + a smoke test. In a federated passive-region drill, RTO starts when you stop
  primary writes and move traffic; it ends when the passive region serves the
  replicated tenant and trust read state. The default operator target is
  `TRSTCTL_FEDERATION_RTO=30s`, but validate it against your ingress, DNS, and client
  retry behavior.

CAP-SCALE-02 exposes a regional issuance reference architecture at
`GET /api/v1/scale/ha-issuance` and `trstctl-cli scale ha-issuance`. The response
sets `evidence_scope: reference_architecture`; `served: true` confirms route
availability, not that multiple regions are deployed or recovery was measured.
Its 5s RPO and 30s RTO targets require a multi-host drill before they can be claimed
for a deployment. They assume regional ingress only routes to healthy regions whose shared or
promoted PostgreSQL writer endpoint, replicated JetStream event log, idempotency table,
outbox leadership, and signer/HSM path are green. If any write fence is stale, the
runbook pauses issuance instead of allowing independent writers for the same tenant.

## High availability (multi-replica by default)

For the [scheduled job changes](migrations.md#moving-scheduled-jobs-into-core),
stop the entire old fleet first. The availability guarantees below apply
to compatible replicas.

The default Helm chart runs the control plane **multi-replica** (`replicaCount: 2`)
with a no-downtime `RollingUpdate` (`maxUnavailable: 0`), a PodDisruptionBudget
(`minAvailable: 1`), and pod anti-affinity. A node failure
or a config rollout no longer takes issuance/validation offline. The operator-facing
HA contract is simple: leader election plus shared storage make running more than one
control-plane replica **safe**:

- **Leader election for the continuous workers.** A single leader — exactly one
  replica — runs the workers that mutate shared state on a continuous cadence:
  the outbox dispatcher, the audit-retention worker, the idempotency/outbox GC sweeps,
  the projection tailer, the CRL freshness scheduler, and the read-model snapshot
  worker. Leadership is a PostgreSQL **session-scoped advisory lock**: the leader
  holds it for as long as its connection lives, and PostgreSQL **releases it
  automatically** if the leader crashes or partitions, so a follower acquires it on
  its next campaign (failover) with no lease timer to tune. Every replica serves reads
  regardless. Toggle with `ha.leaderElection` (on by default; harmless on a single
  replica, which always wins the lock). The **boot projection catch-up** is
  independently safe on every replica: it takes a projection advisory lock (like
  migrations) so concurrent boots serialize and each resumes from the shared
  projection checkpoint.
- **A shared signer key store so every replica is the same CA.** The default control
  plane topology co-locates the signing service as a locked-down sidecar reachable only
  over a shared in-memory Unix domain socket. For HA the signer key store and
  the control-plane data dir default to **ReadWriteMany**
  (`persistence.signerKeysAccessMode` /
  `persistence.controlPlaneAccessMode`), so every pod's sidecar signer loads the SAME
  sealed issuing-CA key and every replica serves the same CA cert and verifies the
  same audit chain. First-boot CA provisioning is serialized by an advisory lock
  so exactly one replica generates the key; a follower
  signer that started first reloads it from the shared store on demand (reload-on-miss)
  rather than reporting it missing. Run an RWX-capable StorageClass (NFS/EFS/Filestore/
  Azure Files); set both back to `ReadWriteOnce` for a single-replica eval.
- **Constant-time boot via snapshots.** The leader periodically writes one
  **complete all-tenant snapshot generation** at the current projection checkpoint
  (`ha.snapshotInterval`, default ~5m). Every format-22 tenant row repeats the same
  random generation ID, covered event sequence, tenant count, and SHA-256 digest of
  the sorted tenant-ID set. On cold boot, restore recomputes the count and digest
  from the rows physically present and accepts the cache only when every row names
  that exact generation and checkpoint. A missing tenant, a partial write, mixed
  generation IDs, different covered sequences, a bad count/digest, or any legacy
  format makes the whole cache unusable and boot replays from event sequence zero.
  A corrupt or missing snapshot falls back to a full replay automatically.
  A valid generation rehydrates the read model and replays only the **tail**, so the
  fast path is `O(events-since-snapshot)` while the event log remains the AN-2
  source of truth.

  Privacy preparation deletes the erased tenant's snapshot row in the same
  PostgreSQL transaction that records its durable crash marker and sanitized
  evidence. That deletion makes every surviving neighbor fail the format-22
  count/digest proof, so recovery falls back to already-sanitized event history
  instead of skipping past it. After cutover completes, the worker may publish a
  new complete sanitized generation. Upgrade migration 0160 truncates disposable
  pre-v22 blobs and installs a database `format_version >= 22` floor, so a rolling
  old leader cannot repopulate the cache. Every later startup locks the snapshot
  table and, if any legacy row exists, `TRUNCATE`s the whole mixed relation before
  repairing a missing, unvalidated, or mismatched floor. It preserves v22 rows
  only when every row in the relation is already v22; PostgreSQL-state restore
  also truncates the ephemeral snapshot table.
  Legacy raw-erasure bytes are therefore removed rather than merely ignored by
  the decoder.

  If startup finds one idempotency key bound to two different receiver commands,
  it preserves the historical command, records a tenant-scoped quarantine, and
  continues unrelated recovery. Follow the
  [quarantined outbox reconciliation conflict runbook](runbooks/outbox-reconciliation-conflicts.md);
  never repair this condition with a direct outbox or checkpoint edit.

Durability still lives in the **datastores** (external PostgreSQL + replicated NATS):
the event log is the source of truth and a rebuilt pod re-derives state from it, so a
control-plane failure is an availability event, not a data-loss one.

**Optional isolated signer.** `signer.mode: isolated` renders the signer as
its own pod and has the control plane dial it over mutually pinned mTLS gRPC. It is not
required for the HA above — the shared-keystore sidecar model already gives a single,
consistent CA across replicas — but it lets operators move the signer into a separate
pod/network-policy boundary once they supply the `signer.mtls.*` trust material. The
chart fails fast if isolated mode is selected without that material, rather than
shipping a signer pod the control plane cannot authenticate. For a single-replica eval
set `replicaCount: 1` and the access modes to `ReadWriteOnce`; the PDB is then
irrelevant (disable it, since a `minAvailable: 1` PDB would block a single-replica node
drain).

## What each file on a replica host is for

Replicas and the signer keep these files outside the databases. After a disaster, each is in
the backup, kept by you, or made again. Read this list before the day you need it.

| File | Setting | After a disaster |
| --- | --- | --- |
| Deployment KEK | `TRSTCTL_SECRETS_KEK_FILE` | **You keep it**, apart from the backup. Nothing sealed opens without it, and the restore refuses to start without it. |
| Backup encryption key | `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE` | **You keep it**, apart from the backup. |
| Signer KEK or KMS key | `--kek` or `--kms-key-ref` of `trstctl-signer` | **You keep it.** The backup holds the key store that it opens, never the key itself. |
| Event authentication key | `TRSTCTL_NATS_EVENT_AUTH_KEY_FILE` | **You keep it**, and every replica uses the same one. It is not in the backup. Put the same file back. |
| Signer key store | `--keystore` of `trstctl-signer`, `TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` | **In the backup**, sealed as it is. It holds the issuing CA key, the audit evidence key and the signer's record of what it signed. |
| Control plane keys | `agid-control-plane` in `TRSTCTL_SIGNER_KEY_STORE_DIR` | **In the backup** as `control-plane-keys` when the signer has a directory of its own. |
| Signer authorization secret | `TRSTCTL_SIGNER_AUTH_SECRET_FILE` | **In the backup**, encrypted. |
| Issuing CA certificate | `TRSTCTL_CA_CERT_FILE` | **In the backup.** |
| Browser session secret | `TRSTCTL_AUTH_SESSION_SECRET_FILE` | **Made again.** A new file ends every browser session: people sign in again. Give every replica the same new file. |
| Each replica's built-in HTTPS certificate | `data/tls/internal-server.pem` under the replica's folder | **In the backup**, encrypted, for the replica whose settings the backup ran with. A restore puts it back, so what pins it keeps working. Another replica's certificate, and any certificate that a backup made before this release lacks, are made again at the first start, and clients that pin them need the new one. |
| The setup link | `data/setup/` under the replica's folder | **Made again** at the first start, while the installation is not set up. |
| License | `TRSTCTL_LICENSE_FILE` | **You keep it.** A restore may run with it in place. |

The signer's KEK is the one that people lose: it lives on the signer host, not on a replica.

## One signer beside several replicas on plain hosts

This is the layout of the [failover rehearsal](runbooks/failover-rehearsal.md): replicas and
the signer run as host processes, the signer listens on a Unix socket, and PostgreSQL and
NATS run elsewhere. The commands below use that rehearsal's folder, `$HOME/trstctl-ha`, and its
`replica.env`. Replace the folders with your own. They were run as printed, on one computer.

A Unix socket path may have at most 103 bytes on macOS and 107 on Linux. A longer
`TRSTCTL_SIGNER_SOCKET` stops the replica and the signer at the start and says so.

### Set up the backup once

The backup reads the signer's key store and the replicas' key directory. They are two directories.
Add three settings to `replica.env`, and give the process that takes backups read access to the signer's key store:

```bash
cd "$HOME/trstctl-ha"
openssl rand -out shared/backup.key 32
cat >> replica.env <<'SETTINGS'
export TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE="$PWD/shared/backup.key"
export TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR="$PWD/signer/keys"
export TRSTCTL_SERVER_TLS_INTERNAL_STATE_FILE="$PWD/a/data/tls/internal-server.pem"
SETTINGS
. ./replica.env
```

`TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` is the directory that the signer runs with as `--keystore`.
`TRSTCTL_SIGNER_KEY_STORE_DIR` stays the replicas' own directory. `TRSTCTL_SERVER_TLS_INTERNAL_STATE_FILE`
names the built-in HTTPS certificate and key of the replica in the folder `a`: the backup keeps it encrypted, and the
restore puts it back there, so that whatever pins that certificate keeps working. The other replicas make theirs again. Keep `backup.key` and `kek.bin`
somewhere other than the backup, and keep the signer's `kek.bin` on a third place.

### Take a backup

```bash
"$BIN/trstctl" --full-backup-dir="$PWD/backups/$(date +%F-%H%M)"
```

It ends with `wrote full backup with 8 artifacts`. The list contains `control-plane-keys`. Copy the
directory off the host. [How often to do this](#keep-the-window-small) decides what a restore loses.

### Restore everything onto new hosts

You lost the replicas, the signer, PostgreSQL and NATS. You keep the KEK, the backup encryption key, the
event authentication key and the signer's KEK. Put them back in the same places, with
`replica.env` and the `backups` folder. If the replicas use a settings file, put it back too and keep
`export TRSTCTL_CONFIG_FILE=...` in `replica.env`: backup and restore read the same settings as the service
([behind a load balancer](runbooks/failover-rehearsal.md#behind-a-load-balancer)).

1. Start empty PostgreSQL and NATS, as in the rehearsal, and put their addresses in `replica.env`.
2. Load the settings, and make the folders. Do not start the signer:

   ```bash
   cd "$HOME/trstctl-ha" && umask 077 && . ./replica.env
   mkdir -p a b shared signer sock
   ```

3. For recovery on the same version, select the newest verified complete
   backup. A backup that failed leaves a folder without a `manifest.json`.
   For a rollback, **skip the automatic selection** in the first line
   below. Set `backup` to the approved pre-upgrade directory and `BIN` to
   the compatible restore build from [Recover scheduled jobs](#recover-scheduled-jobs).
   With the signer stopped the restore writes the key store, the signer's
   authorization secret, the CA certificate and the control plane keys, checks what it can, and stops
   with the next steps:

   ```bash
   backup="$(dirname "$(ls -d "$PWD"/backups/*/manifest.json | tail -n 1)")"
   "$BIN/trstctl" --full-restore-dir="$backup"
   ```

   It does not ask the signer for anything before this point. It writes only what differs from the
   backup, so you can run it again at any time, and it refuses to change the key store of a signer that runs.

4. Start the signer on the restored key store, with its own KEK, as in the rehearsal:

   ```bash
   signer_options=(--keystore="$PWD/signer/keys")
   [ "$(uname -s)" = Linux ] || signer_options+=(--allow-insecure-dev-nonlinux)
   "$BIN/trstctl-signer" "${signer_options[@]}" --socket="$PWD/sock/signer.sock" \
     --auth-secret="$PWD/shared/sign-auth.bin" --kek="$PWD/signer/kek.bin" >> signer.log 2>&1 &
   ```

5. Run the same restore again. It restores the event log and the database, and ends with the time
   to which everything went back. A backup taken under load needs no extra option. If this step
   stops, correct what it says and run it again; the stores need not be emptied:

   ```bash
   "$BIN/trstctl" --full-restore-dir="$backup"
   ```

6. Make a new session secret, then start **one** replica and wait until it is ready, then the others:

   ```bash
   umask 077                       # a replica refuses a secret that others can read
   openssl rand -out shared/session.secret 32
   (cd a && TRSTCTL_SERVER_ADDR=127.0.0.1:8443 exec "$BIN/trstctl" >> ../a.log 2>&1) &
   until (cd a && TRSTCTL_SERVER_ADDR=127.0.0.1:8443 "$BIN/trstctl" --ready-check) > /dev/null 2>&1; do sleep 1; done
   (cd b && TRSTCTL_SERVER_ADDR=127.0.0.1:8444 exec "$BIN/trstctl" >> ../b.log 2>&1) &
   ```

7. Work through [After a restore](#after-a-restore). The first start logged one warning, and the console shows a notice to administrators until one of them confirms it.

If the restore stops with `step 1 of 2 is done`, nothing is wrong: that is step 3. If it stops with a
refusal that the signer is running, stop the signer, and begin again at step 3.

A replica that stops with `the signer trusts the verdict key of another control plane` was restored from a
backup that does not hold the control plane keys (one made before this release). The message names
the three steps that make the signer trust the replica's new key: with the signer stopped, delete
`agid-reach-verdict-keys/agentid-reach-verdict.der` in the signer's key store; run `trstctl-signer
--keystore ... --agid-provision-verdict-pem=<the .pub file it names> --agid-verdict-key-id=agentid-reach-verdict`;
start the signer and the replica. Do this on purpose: the signer never replaces that trust by itself.

If the signer runs on another host, run the restore on the signer's host, with
`TRSTCTL_SIGNER_KEY_STORE_DIR` pointing to an empty scratch folder, then copy that folder's
`agid-control-plane` directory into each replica's key directory, as in
[What replicas share](operations.md#what-replicas-share).

### Lose only the signer

Restore the signer's key store from the newest backup, and start the signer with its KEK, as in step 4. Nothing
else changes, and the CA stays the same. To restore only the key store without a restore of the databases, the
signer's operator decrypts the `signer-keystore` artifact. [Scenario B](#scenario-b-loss-of-the-signer-host-recover-the-ca-no-rotation) has the details.

## After a restore

A restore puts local state back to the moment of the backup. Changes after
that moment can disappear locally while remaining in effect elsewhere.
Keep restored work isolated and [reconcile it](#recover-scheduled-jobs)
before letting jobs run. The restore prints that moment, the first start writes it to the log once, and the console
shows a notice to administrators until one of them confirms it.

Check in this order. The order is the urgency.

1. **Revocations.** A certificate that was revoked after the backup is active again, and left the CRL.
   Take the last CRL that something outside trstctl still holds: a distribution point, a cache, a copy that you
   took off the host, or an evidence archive. Compare it:

   ```bash
   trstctl-cli revocation compare --crl /path/to/last.crl
   trstctl-cli revocation compare --crl /path/to/last.crl --apply
   ```

   The first command checks the CRL's signature against the CA that issued it, and lists each serial number that the CRL
   revokes and trstctl does not, with the certificate and the reason. It looks only at certificates of that CA, so run it once
   for each CA. `--apply` revokes them again through the normal
   revocation command, with your permissions and the original reason, once each: run twice, it changes nothing the second time.
   A CRL of a CA that trstctl holds no certificate of, or with a bad signature, is refused and named. An expired CRL is reported as expired and still counts: it shows what was revoked up to its date.
   A serial number that trstctl has no certificate for was issued after the backup: see 3, and run the comparison
   again after you take those certificates back. A serial number of one of your certificate authorities is named as
   such: its revocation was lost too. `--apply` opens the key ceremony for it; have it approved, then revoke the
   authority with the command that the comparison prints.
2. **People and tokens.** A person whom you offboarded, and a token that you revoked, work again.
   Compare with what still knows the truth: the identity provider's user list, the audit export or the SIEM feed that you stream, and
   the lists of people and tokens (`trstctl-cli access members list`, `trstctl-cli access tokens list`). Offboard again (`trstctl-cli access members offboard`) whoever should be gone, and revoke the tokens again (`trstctl-cli access tokens revoke`).
3. **Certificates issued after the backup.** trstctl no longer knows them, and they stay valid until they end:
   OCSP answers `unauthorized`, no CRL names them, and you cannot revoke them until they are back. Take them
   back first, then revoke the ones that must stop working. [Take back lost certificates](#take-back-lost-certificates)
   says how. A certificate request that was open at the cut ends as failed (see below) and waits for you.
4. **Settings.** A policy, profile, approval rule, notification channel or connector setting changed after the backup is back to the older value. Read the audit export for changes after the cut, and make them again.

Then confirm the notice in the console (**I checked this**), or with `trstctl-cli platform restore-notice acknowledge`.

A certificate request that was open when the backup was taken is not signed by itself after the restore. It may
have been signed after the cut, and the certificate handed out, and nothing in the backup can say that it was not.
The identity reads `issuance_failed` with `issuance_failure_code` `open_at_restore`, and a renewal that was open is
marked failed and started again at its usual time. A request whose certificate the backup already holds finishes
with that certificate. For each failed one:

1. Look for the certificate where it was to go: the requester, the server, the audit export or SIEM feed.
2. If you find it, [take it back](#take-back-lost-certificates).
3. If there is none, request it again: create the identity again and make the transition with a new CSR and new
   idempotency keys (`identities create`, then `identities transition --csr`).

A request that the signer's journal in the backup had already signed ends the same way, with `signed_before_restore`.

The revocation lists that the backup held are not served again: the restore ends their validity, and the control
plane publishes new ones. CRL numbers continue above every list that was published before, also before an earlier
restore: each number is taken from the clock. Certificates that were revoked after the backup are missing from
the new lists until you revoke them again (step 1).

### Take back lost certificates

Give trstctl what you still have of each lost certificate:

- **A signed audit export from before the restore.** It holds every certificate that the organization was issued
  up to the moment of the export, and it is checked with this installation's audit keys.
- **The certificates themselves** as PEM, from the servers that use them, the clients, or a scan.

```bash
trstctl-cli certificates take-back --audit-export audit-before.json --cert lost.pem
```

In the console, open **Certificates**, or follow **Take back lost certificates** in the restore notice. Each
certificate that the built-in CA or one of the organization's CAs signed gets its inventory row and its serial
number in that CA's records again. A certificate whose revocation the signed export records comes back revoked,
with its date and reason. For every other one the answer says that it is not known whether it was revoked: OCSP
answers `good` until you revoke it, so run `trstctl-cli revocation compare` with the last CRL again now. Revoke a
certificate as any other, and OCSP answers `revoked` and the CRL names it. The command says what happened to each
certificate, and a second run changes nothing.

**Who answers for it now.** A certificate gets its owner back where something still says who that was: an identity
of one of its names that the backup held, or the owner that the audit export recorded on the certificate. The answer
names it in `owner_id` and `identity_id`. Identities that were created after the backup are not restored, so renewal
does not come back with the certificate. A certificate without an owner is on the list of what needs work
(**Certificates**, or `trstctl-cli certificates list --needs-action true`) as one that came back from the CA and that
nobody renews. To answer for one or many, select them in the console and choose **Assign owner and manage**: they get
the owner and an identity each. On the command line, assign the owner, then create the identity:

```bash
trstctl-cli owners assign -f assign.json        # {"owner_id":"…","inventory_ids":["certificate/…"],"reason":"…"}
trstctl-cli identities create -f identity.json # {"kind":"x509_certificate","name":"pay.example.com","owner_id":"…"}
```

An identity renews nothing by itself. Issue its next certificate, with a new request from the server that uses it, or
move the server to a managed destination; from then on it is renewed like any other.

Organizations that share the built-in CA can take back only their own certificates. A signed audit export of
the organization proves it. A certificate file alone proves it when all its names are DNS names that
`ca.tenant_dns_namespaces` assigns to the organization, or when the installation has one organization.

If you have only a serial number, for example from the SIEM feed, first look for the certificate where it is used:
the agents' and endpoints' inventory, or a network scan. If none is left, what you can do depends on the CA:

- **One of your organization's own CAs.** An authority, a cross-certificate and an OCSP responder are not revoked
  this way. For a certificate that the CA issued to someone, revoke the number itself, in the console under **Certificates** or with
  `trstctl-cli ca authorities revoke-serial <ca id> -f serial.json --force`, where the file holds
  `{"serial":"0a1b...","confirm_serial":"0a1b...","reason":"keyCompromise"}`. The CA's CRL and OCSP then say revoked. It
  cannot be undone. Where revocations need a second person, this is refused: take the certificate back instead.
- **The built-in CA**, which organizations can share. trstctl does not revoke a number without its certificate. Wait
  for the certificate to end, or replace what trusts it.

Two habits make this possible:

- Keep a signed audit export outside these hosts, taken after each backup:
  `trstctl-cli audit export --out audit-$(date +%F-%H%M).json`. It is the only copy of the certificates outside
  the databases.
- When you must go back to a backup on purpose, for example to undo an upgrade, stop issuing from the moment of
  the last backup until you decide. What is issued in between is lost by the restore.

### Audit records after a restore

The restore removes the audit records that were written after the backup, and new records get their sequence
numbers again. At the first start, each organization's audit log records `platform.restore_completed` with
`cut_at`, the moment to which the deployment went back. A system that keeps the stream, such as a SIEM, may hold
two records with one sequence number: the one from before the restore and the new one. Tell them apart by the
record's `id`, which is never used twice, and by their time: records after `platform.restore_completed` belong to
the restored deployment.

### Keep the window small

What a restore loses is everything since the last backup. Three things make the window small:

- **Back up often.** Every hour for a deployment where a revocation must survive, every day at the longest. A full backup of a small deployment takes seconds; time yours. While a backup takes its consistent cut,
  new changes wait for a moment, and under heavy load requests can take a few seconds longer. Give clients a
  timeout of 30 seconds or more, and let them repeat a request with the same `Idempotency-Key`.
- **Stream the audit log** to a system that is not on these hosts (the SIEM feed or the audit export), so that "who was removed, what was revoked" survives.
- **Copy the CRL off the host** after each backup and keep the last one, for example:

  ```bash
  curl -fsS --cacert shared/replicas.crt "https://127.0.0.1:8443/crl/<tenant id>" -o "crl/$(date +%F-%H%M).crl"
  ```

  `trstctl-cli revocation crls` lists the address of each CRL.

## DR runbook

### Scenario A — loss of the datastore (PostgreSQL and/or NATS)

For the Docker Compose evaluation, the [Compose backup and restore
runbook](runbooks/compose-backup-restore.md) replaces these steps: one command puts the keys, the
signer's key store, the event log and the database back into an empty project.

With an external signer on plain hosts, follow
[One signer beside several replicas](#one-signer-beside-several-replicas-on-plain-hosts): the
restore writes the signer's key store, so the signer is stopped for the first run and started for the second.

1. Provision fresh PostgreSQL and NATS (empty).
2. Point trstctl at them (`TRSTCTL_POSTGRES_*`, `TRSTCTL_NATS_*`).
3. Restore the KEK file from separate key custody to `TRSTCTL_SECRETS_KEK_FILE`.
4. Restore the full-backup encryption key outside the artifact directory and set
   `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE`.
5. Run `trstctl --full-restore-dir=<latest full artifact>` — this decrypts and
   restores captured key/cert files, restores or resumes the log, rebuilds the read
   model, and imports independent PostgreSQL state. With an external signer that is
   not running, it stops after the files and says what to do; run it again once the
   signer runs.
6. Start one replica, then the others; confirm `/readyz` is green and spot-check inventory,
   token auth, rebuilt CA revocation/CRL responder state, approvals, secrets, and
   pending outbox work. Then go through [After a restore](#after-a-restore): the restore
   undid what changed after the backup.

### Scenario B — loss of the signer host (recover the CA, no rotation)

The issuing CA key lives in the out-of-process signer, isolated from the API
process, persisted and sealed at rest (R3.2). A signer-host loss does not mean
a new CA — restore the sealed key store and its custody input and the same CA
is back. (The drilled step-by-step procedure is the
[signer-recovery runbook](runbooks/signer-recovery.md); the essentials:)

1. Provision a fresh signer host/container.
2. **Restore the signer's sealed key store** (`--keystore` directory, the
   `TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` of the restore) and the signer
   authorization secret (`TRSTCTL_SIGNER_AUTH_SECRET_FILE`) from backup. The key
   store and authorization secret are decrypted from the full backup with
   `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE`.
3. Restore the custody input for that key store. Local-KEK deployments restore the
   signer KEK Secret/file and start `trstctl-signer --keystore <dir> --kek <kek>
   --auth-secret <sign-auth>`. External-KMS deployments restore access to the same
   HSM/KMS key reference and wrapper adapter, then start `trstctl-signer
   --keystore <dir> --kms-provider <provider> --kms-key-ref <keyRef>
   --auth-secret <sign-auth>` (no `--kms-wrap-command`: the signer runs its own
   `kms-wrap` mode; add it only for an operator's own adapter)
   with `TRSTCTL_KMS_WRAP_CONFIG` naming the adapter's restored configuration.
   KMS/HSM custody of the key store is Enterprise (the `byok` license feature):
   also pass `--license` and `--license-install-id`. A license past its expiry
   still opens a key store that is already KMS-wrapped, so a lapsed license does
   not block recovery; without any license, restore the store, move it onto a
   local KEK with `trstctl-signer --rewrap-keystore --kms-provider ...
   --kms-key-ref ... --rewrap-to-kek <kek>` (no license needed) and start with
   `--kek`.
   A key-store backup taken before a `trstctl-signer --rewrap-keystore` run
   (A200-L2) is still sealed by the local KEK: restore it with that KEK, then
   re-wrap it again if the deployment now runs external custody. The signer's
   KEK is its own file (C0032): the `signerkek` volume in Compose, the
   `signer.kek.existingSecret` Secret in Helm. It is not in the full backup
   and not the control plane's `secrets.kek_file`; back it up separately. A
   key-store backup taken before the signer moved to its own KEK opens with
   the deployment KEK of that time.
4. Restore `TRSTCTL_CA_CERT_FILE` so the control plane reuses the same CA
   certificate. The signer reloads the sealed CA key, enforces content
   authorization, and the CA identity is unchanged; already-issued certificates keep
   verifying and no re-issuance is needed.

If the CA key **and** its backup are both lost (true catastrophe), fall back to a
planned CA rotation: already-issued certificates remain valid until expiry, stand
up a new CA, re-issue, and distribute the new bundle — see the
[incident-response runbook](runbooks/incident-response.md) and the m-of-n
[key-ceremony runbook](runbooks/key-ceremony.md). Helm `externalKMS` is wired for
signer key-store envelope custody: the chart renders `--kms-*` signer arguments and
omits the local KEK mount when `externalKMS.enabled=true`; that custody is
Enterprise (BYOK), so the chart also needs `license.existingSecret` and
`license.installID` and refuses to render without them. A separately provisioned
online break-glass authority can issue and rotate during primary-CA recovery when its
tenant, persisted dual-control signer handle, authenticated operator roster, and
threshold are configured. Open an exact ceremony, collect approvals from distinct
operator tokens, then execute it; requests cannot supply approver names. Rotation
returns both cross-chain directions for a controlled overlap/rollback window.
Recovery reconciliation remains served at `POST /api/v1/breakglass/reconcile` after
operators bring signed emergency bundles back to the control plane.

See [Configuration → Datastores](configuration.md#datastores) and
[Configuration → Signer](configuration.md#signer-topology-and-ca-custody) for the
settings these procedures use.

### Approved SSH fleet state (A226)

Snapshot format 66 includes `ssh_trust_fleet_rollouts` and
`ssh_trust_fleet_hosts`, restoring the parent before its host receipts. Older
snapshots are invalidated so their covered offsets cannot skip new SSH events.
Full log restore rebuilds approvals, the exact skipped roster and observations;
outbox reconciliation recreates each approved host intent once. This restores
control-plane evidence, not host file bytes. Expired work refuses before a new
mutation. Pending encrypted host reports remain on the agent's retained volume;
keep that volume during upgrade and use the fleet runbook for local recovery.
