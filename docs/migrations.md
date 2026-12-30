# Database migrations & upgrades

[Supported releases](supported-releases.md) says which versions get fixes.

trstctl owns its PostgreSQL schema and applies migrations itself. This page is the
operator runbook for upgrades. It covers schema locking, the forward-only
policy, backups and rollback. If you are crossing the change to consolidated
CBOM, multi-forest AD CS or continuous ServiceNow reconciliation, read
[Moving scheduled jobs into Core](#moving-scheduled-jobs-into-core) before starting
a new process.

## How migrations work

The schema is a sequence of numbered SQL migrations (`0001_init.sql`,
`0002_…`, …) embedded in the binary. An applied-versions ledger,
`schema_migrations`, records which have run. On `Migrate`, trstctl applies every
migration not yet in the ledger, **in order**. By default each migration runs
**in its own transaction together with its ledger row** — so if a run is
interrupted, the schema and the ledger stay consistent and the next run resumes
from exactly where it stopped. A migration may opt into
`-- migrate: no-transaction` only for PostgreSQL online DDL that is forbidden
inside a transaction, such as `CREATE INDEX CONCURRENTLY`; those files must be
idempotent before the ledger row is written. Migrations are idempotent where they
create cluster-global objects (for example the RLS role), so a partial run is
safe to retry.

## Applied migrations are content-checksummed (OPS-MIG-CKSUM-001)

The ledger records **what** ran, not merely that something ran. Alongside
`version` and `applied_at`, `schema_migrations` carries:

| column | meaning |
| --- | --- |
| `name` | the migration filename applied under this version |
| `checksum` | `sha256:<hex>` of that file's content |
| `checksum_adopted_at` | non-NULL if the digest was *adopted* rather than *observed at apply time* |
| `execution_plan` | non-NULL when a checksum-bound compatibility plan ran instead of the original transactional SQL |
| `execution_checksum` | digest of that plan’s ordered DDL, including conditional recovery steps |

On every run, before applying anything, the runner re-hashes each embedded file
whose version is already in the ledger and compares:

- **Digest matches** — nothing to do; the migration is not re-run.
- **Digest differs** — the run **fails closed** and the node does not start. A
  shipped migration was edited in place, so this node's schema and the file the
  binary is reading are no longer the same artifact, and the binary cannot know
  which half of the edit ran here.
- **A different filename claims an applied version** — the run fails closed with
  a version-collision error. This used to be a silent skip: the colliding
  migration never ran and nothing said so. Extension migrations must use the
  reserved `>= 900000` band.

The digest is taken over the file with line endings normalized to `\n` and
trailing newlines trimmed, so the same file checked out under a different
`core.autocrlf` does not read as an edit. The `-- SPDX-License-Identifier:`
comment line, when present, is outside the digest as well: the relicensing of
2026-09-20 rewrote that one line in every shipped migration, and a license notice
is metadata about the file, not part of the migration. A ledger row recorded by
an earlier binary that hashed the whole file is recognized when its digest
matches the file under the identifier it shipped with (`MPL-2.0`, or
`LicenseRef-trstctl-EE` for the families that moved into the core) and is
re-stamped with the current digest and `checksum_adopted_at`, exactly like a
pre-checksum row.

### Upgrading an existing install (no backfill step, no brick)

Deployments installed before checksums existed have ledger rows with
`checksum IS NULL`. The first run of a checksum-aware binary **adopts** the
on-disk digest for those rows and stamps `checksum_adopted_at` — it does not
fail. Checksum adoption alone requires no backfill or downtime. Other
pending changes can require a [full shutdown](#moving-scheduled-jobs-into-core).

Adoption is honest about its limit: it makes today's files the baseline and
closes the window from here on; it **cannot** detect an edit made *before* the
upgrade. The stamp is how you find the rows that carry that caveat:

```sql
SELECT version, name, checksum_adopted_at
  FROM schema_migrations
 WHERE checksum_adopted_at IS NOT NULL
 ORDER BY version;
```

Rolling *back* to a pre-checksum binary is also safe: the three columns are
nullable, the older binary ignores them, and the newer binary adopts
whatever the older one recorded on the next boot.

### If a node refuses to start (break-glass)

A mismatch stops the rollout with the previous nodes still serving — that is the
intent, not a failure of the upgrade. Do not reach for the override first:

1. **Diff the migration file** against the shipped release. If it was edited,
   revert the file and redeploy. Do not "fix" the ledger.
2. Only if you have **confirmed this node's schema is the one you want** — for
   example you knowingly hand-patched it — clear the recorded identity so the
   next boot re-adopts the current file. The re-adopted row is stamped and shows
   up in the query above:

    ```sql
    UPDATE schema_migrations SET name = NULL, checksum = NULL WHERE version = <N>;
    ```

There is deliberately no environment variable or flag for this: re-adoption is a
per-version, audited write to the ledger, not a switch that can be left on.

## Online execution of historical index and key migrations

Pending migrations `0211_connector_rollback_projection_order.sql`,
`0219_notification_delivery_routing.sql`, and `0253_pam_early_revocation.sql`
build their indexes concurrently so a populated control plane can continue
database writes during index construction. Their shipped SQL files and original
checksums remain unchanged. A database that already applied one keeps its
ledger row; startup does not re-run it.

For a pending version, the runner first matches the immutable file digest. It
commits the additive column expansion in a short transaction, then builds the
index outside a transaction with `CREATE INDEX CONCURRENTLY`. Migration 0211
adds its nonnegative-sequence check as `NOT VALID` and validates existing rows
after the index is ready. Migration 0253 adds nullable/constant-default PAM
revocation evidence columns and builds the partial `revoking` lookup index by
the same online path. Existing tenant evidence and conservative defaults are
preserved. The five-second lock-wait limit still applies: column expansion
can briefly require an exclusive table lock, and long-running writers can make
a concurrent build wait. This is not a promise of a lock-free upgrade.

Migration 0504 retains its shipped checksum while an unapplied installation
adds `ticket_source` and builds `issuance_requests_ticket_source_idx`
concurrently. A database that already applied 0504 keeps its ledger row; it
does not rebuild the index. Historical rows start with an empty source rather
than an invented ticket origin.

For pending migration 0635, the runner adds the recovery fields and starts
enforcing the version check for new writes. It builds the partial index
`notification_recovery_watch` concurrently before validating existing rows.
This lets operators record decisions during index construction. A restart
checks the exact column, constraint and index definitions before continuing.
The SQL file and original checksum stay unchanged on upgraded installations.

For pending migration 0530, the runner builds the notification routing policy
`(tenant_id, id)` unique index concurrently and attaches it as the primary key
in a short transaction with a five-second lock-wait limit. Existing policy rows
stay intact. A database that already applied 0530 keeps its original ledger row
and is not rewritten. If startup stops after the index build or after the key
attachment but before the ledger insert, the next run verifies the catalog state
and completes the same migration. The original SQL file and checksum remain
unchanged.

An interruption before the ledger insert is safe to retry. The runner checks
column types, defaults and constraints before using a completed expansion, and
checks the index’s table, columns, predicate, method and validity. It reuses an
exact valid index or drops and rebuilds an exact invalid index concurrently.
A same-name object with a different definition, partial column expansion, or
changed migration file causes startup to refuse the upgrade. Do not clear the
ledger or replace a conflicting object blindly; inspect the reported schema
and restore the expected definition before retrying the normal migration step.

Only after the columns, ready index and validated constraint are verified does
the runner record the original filename/checksum with
`execution_plan='historical-online-v1'` and the separate plan digest. That digest
identifies the DDL strategy, including conditional retry steps; it does not claim
that every statement was executed on every retry. Older transactional installs
retain NULL execution provenance rather than receiving invented history.

## SCIM subject bindings (0220–0221)

Migration 0220 adds nullable SCIM identity metadata without rewriting existing
membership rows. Legacy members remain unbound until explicitly provisioned.
Its object-shape check is added without scanning existing rows under the column
expansion's exclusive lock.

Migration 0221 builds the case-insensitive username index concurrently, scoped to
each tenant, then validates the object-shape check. Membership writes can continue
during the index build. An interrupted build is retried by dropping and rebuilding
the index concurrently; the migration ledger is written only after the index is
valid. Conflicting usernames prevent startup rather than silently weakening the
uniqueness rule. Inspect and reconcile the conflicting provisioning identities
before retrying. The usual pre-upgrade backup and bounded lock waits still apply.

## Concurrent instances are safe (advisory lock)

The lock serializes migration sessions only. A running leader can still
dispatch work while another process migrates the database. Follow any
stopped-fleet instructions before starting the migration.

In a multi-replica deployment, several instances of the same version may boot
at once and all try to migrate. trstctl serializes the **entire** migration run on a PostgreSQL
**session-level advisory lock** (`pg_try_advisory_lock` over the same advisory-lock
family as `pg_advisory_lock`, with a fixed key shared by all instances of the
deployment). The first instance to acquire it migrates; any other instance waits by
polling with short try-lock probes until the first finishes, then sees the
migrations already applied and does nothing. This closes the replica-boot race
where two instances could otherwise apply the same migration concurrently and
collide, without leaving blocked waiters in open statement transactions while an
online index build runs.

You can see the lock while a migration is in flight:

```sql
SELECT * FROM pg_locks WHERE locktype = 'advisory';
```

The behavior is verified in CI: a test holds the lock from one session and asserts
`Migrate` waits for it rather than racing ahead, and a second test runs several
instances against one fresh database simultaneously and asserts the schema is
applied **exactly once** with no duplicate ledger rows.

## Forward-only policy and its safeguard

trstctl migrations are **forward-only**: there are no down-migrations. This is a
deliberate choice, not a gap.

- The relational store is a **projection of the event log**. The event log
  is the source of truth; the read model can be **rebuilt** from it at any time
  (see [Backup & disaster recovery](disaster-recovery.md)). Generic, automated
  rollback of arbitrary DDL is fragile theater by comparison.
- Prefer **additive and non-destructive** changes such as new tables and columns.
  Even an additive change can alter who may authorize a worker to run.

The safeguard for forward-only is a **pre-migration backup gate**. Production
deployments can disable silent auto-migration and require migrations to be an
explicit, backed-up step:

```bash
# Disable automatic migration on boot (production).
export TRSTCTL_MIGRATE_AUTO=false
```

With `TRSTCTL_MIGRATE_AUTO=false`, a control plane that boots and finds pending
migrations **fails fast with guidance** instead of migrating — it will not change
the schema through those pending migrations until an operator applies
them deliberately. With the default `TRSTCTL_MIGRATE_AUTO=true` (convenient for
single-node eval and first boot), pending migrations are applied automatically on
startup, still under the advisory lock, and the start logs how many, which are
destructive or run outside a transaction, and the rollback method.

Preflight checks the backup. Automatic startup can apply migrations
without running that check. Run preflight and verify the rollback set
before starting the new release or invoking `--migrate`.

The gate counts every migration the binary carries: the core set and each
extension family's (succession, agent delegation, remediation,
decommissioning). Until A246 it counted the core set only, so a family's new
migration was applied at boot even with automatic migration off.

### Migration 0153 requires a stopped control-plane fleet

Migration `0153_secret_sync_target_order.sql` is deliberately not a rolling
upgrade. It replaces database-allocation order with the immutable event sequence
for each tenant+secret-sync target. An old API process can still create a legacy
compatibility-queue row, and an old worker can select a newer same-target row
without the event-order predicate. The database trigger is a fail-closed safety
net for an old claim statement; it is not a liveness-compatible mixed-version
mode.

Before applying 0153:

1. Quiesce old-release producers first: put the control-plane ingress into
   maintenance/read-only mode and block every API or automation path that can
   enqueue a new `secret.sync.*` command. Keep the old worker processes running
   so already-recorded commands can drain. Do not start a new-release replica and
   do not use a rolling Deployment update.
2. While those old workers are still running, drain and reconcile through the
   supported old-release workflow until there are zero
   `secret_sync_jobs.status = 'pending'` commands. Never manufacture a terminal
   state with SQL: only a retained delivered/failed event may remove a FIFO
   barrier. A terminal job whose outbox row is still `pending` is the one
   recognized crash shape and may remain; the new worker acknowledges that cleanup
   row with zero receiver I/O. The migration refuses an active compatibility row
   without a projected job, malformed command binding, missing terminal pair, or
   any other job/outbox disagreement. PostgreSQL ids are not event or commit order,
   so do not infer safety from them.
3. Stop or scale to zero the final old control-plane process. Leave PostgreSQL,
   JetStream, and the signer running. After it has stopped, confirm no secret-sync
   claim remains in flight:

    ```sql
    SELECT tenant_id, id, destination, worker_id, lease_until
      FROM outbox
     WHERE status = 'processing'
       AND left(destination, 12) = 'secret.sync.';
    ```

   The result must contain zero rows. If it does not, keep producers quiesced,
   restart only the old release, let the lease expire or the old worker finish,
   reconcile it, then stop that last old process and repeat this check. Never run
   0153 while an old process is alive.
4. Reconfirm both the zero-pending-job condition from step 2 and the zero-processing
   condition from step 3. Then take the normal full pre-migration backup, run
   `trstctl --migrate` as a
   standalone maintenance step, and verify migration 0153 is recorded.
5. Start one new-release control plane and require its full retained-history
   validation to pass. Startup compares every terminal SQL fact with the canonical
   JetStream event and upgrades migration receipts only after exact evidence
   agreement. A mismatch fails closed before secret-sync workers start. Once that
   node is healthy, scale the rest of the new fleet normally.

The migration also installs command-global receiver authority on each secret-sync
outbox row. Receiver-start count only increases; `effect_possible` can become
failed authority only for the first and still-only typed no-network start. The
closed failure and its attempt count are frozen together. This state is included in
the independent PostgreSQL artifact. Restoring an older artifact never derives
secret-sync order from the outbox id: it must join the exact event-rebuilt job or
the restore fails closed.

An inherited failed command, or an inherited delivered command with more than one
old claim attempt, has no pre-0153 receiver-start receipt. Migration preserves that
uncertainty as `effect_possible`. The new worker may retire a leftover pending
outbox row with zero receiver I/O, but the terminal job remains a target-wide FIFO
barrier: a fresh command is recorded but cannot overtake it. Keep the target
blocked and escalate for provider-specific authenticated readback/reconciliation;
generic trstctl code cannot invent that proof, and tenant offboarding also refuses
while the possible receiver generation is unresolved. Do not edit the historical
row into `failure_authorized`. A single-attempt inherited delivery is the only
legacy terminal shape that releases a successor without additional reconciliation.

If 0153 fails its preflight, its transaction commits neither schema nor backfill.
Keep the fleet stopped, reconcile the exact reported secret-sync state using the
old release, and retry the migration from the beginning.

### Secret-sync recovery-authority migration 0162

Migration `0162_secret_sync_recovery_authority.sql` adds one deployment-local
singleton row. It is not tenant data and it is not copied from a source backup.
Think of it as a red/green power light for external secret-sync writes: normal
upgrades create it green, while an event-log restore turns it red before mutating
the recovered stream. Events contain the sealed command and terminal outcome, but
not the exact PostgreSQL receiver-start count, so an event-only target must not
perform receiver I/O.

The application role has no privileges on this table. The offline full-restore
coordinator is the only production path that may rebuild while red; that exception
does not bypass the receiver-start check. It imports and stably reconciles the
paired outbox authority, completes a final event replay, validates retained
history, and then turns the row green before readiness. If restore stops anywhere
earlier, leave the row red and resume the same full artifact. Do not manually
`UPDATE secret_sync_recovery_authority`: doing so converts missing external-effect
evidence into permission to write.

### Scheduled-rotation authority migrations 0155 and 0157

Migration `0155_secret_rotation_schedule_commands.sql` is transactional and adds
only new receiver tables, RLS policies, grants, and constraints. It creates the
per-due-edge child command, the one-row-per-tenant fair cursor, and the per-outer-key
tick that retains its database cutoff, row-start snapshot, ordered receipt, logical
budgets, and terminal response bytes. The tick has a composite foreign key to the
exact tenant/idempotency key with `ON DELETE CASCADE`; it has no foreign key to the
event-rebuilt schedule projection. Existing schedule rows and idempotency rows are
not rewritten.

Migration
`0157_secret_rotation_schedule_scan_index_no_transaction.sql` adds the UUID-ring
scan index to the already-populated `secret_rotation_schedules` table. It is a
no-transaction migration: the runner keeps the deployment-wide advisory lock but
runs `DROP INDEX CONCURRENTLY IF EXISTS` followed by `CREATE INDEX CONCURRENTLY`.
That means normal schedule writes can continue during the build, and retry after an
interrupted build first removes PostgreSQL's possible invalid same-name index. The
ledger row is written only after the valid build succeeds. No special fleet stop is
required for 0155 or 0157 beyond the normal pre-migration full backup gate.

### Scheduled-rotation history sanitation (application cutover)

The schema-v1 `secret.rotation_schedule.ran` error closure is an event-history
generation change, not a PostgreSQL migration and not migration 0163. Before the
new release starts, stop every older control-plane, worker, federation importer,
and export process that can touch this history. Set
`TRSTCTL_SECRET_ROTATION_HISTORY_FLEET_READY=true` only after that fleet-wide
quiescence is real, then start one new binary.

That binary takes the deployment-wide history operation/cutover walls, scans the
complete retained generation, and writes one deterministic signed rewrite per
affected tenant in sorted order. It replaces only an unsafe JSON `error` token;
sequence, envelope identity, subject, message ID, and every unrelated byte stay
fixed. Startup scans again before projection catch-up and installs a normal
append/import floor that rejects future v1 scheduler-run events. A crash resumes
through the existing generation-recovery proofs. If the assertion is absent,
history is malformed, signing/audit/backup fencing is unavailable, or any unsafe
record remains, the node stays unready and returns no legacy detail.

Live sanitation cannot alter an event export, backup, or signed/WORM audit archive
already copied elsewhere. Retain or destroy those artifacts under their existing
custody and retention policy; do not claim that this cutover erased them.

## Moving scheduled jobs into Core

**Plan a maintenance window and a verified pre-upgrade backup.** This applies
when crossing the change that brings consolidated CBOM, multi-forest Active
Directory Certificate Services (AD CS) migration and continuous ServiceNow
CMDB reconciliation into Core. It applies to an existing installation even
if a license has lapsed or every integration looks idle. Never mix workers
from opposite sides of this change.

Older workers can fetch a site's CBOM, process an old file or request a new
directory read without the new schedule decision. A previously enabled
ServiceNow writer may ignore the new approval and repeat a create whose
reply was lost. A completed read model, an empty migration queue and a
change of leader cannot rule these out.

1. **Record the starting point.** Save the target build's preflight and the
   exact versions, configuration references and backup identifiers in the
   change record. Keep settings and credentials in secure custody.
   With this change pending on an existing installation, preflight says
   `restore_backup` and requires a verified backup from the last 26 hours.
   After partial or complete application, keep that original decision.
   Neither a later `none` nor a `schema_newer_than_binary` warning authorizes
   a downgrade across the change.
2. **Stop new work.** Block incoming changes, automatic restarts and
   failover to old processes. Complete the required lease and rollout
   procedures for your installation. Record the last confirmed collection,
   pending files, forest read IDs, leases, CMDB commands and any requests
   still awaiting replies. Revoke old workers' access or block it at the
   targets, close existing sessions and prevent new relay claims. Drain or
   revoke outstanding claims and confirm each relay has stopped. Isolate
   disconnected hosts before they can reconnect. Preserve unresolved
   results for review.
3. **Stop the old fleet.** Stop every replica, including the leader, API,
   dispatchers, import workers and affected relays. Verify that no old
   session, scheduled task or recovery process can reach PostgreSQL,
   JetStream, live credentials or the import directory. Quarantine queued
   exports with their original signatures. An offline import needs no
   network access. PostgreSQL row-level security checks on upgraded tenant
   sessions cannot stop privileged connections, work already claimed or a
   worker using a restored pre-upgrade database.
4. **Back up while writes are stopped.** Preserve one consistent set of
   database, event history, independent records, keys, credentials and
   signing state. Keep the old binaries and settings with the recovery
   procedure. Use your deployment's [backup method](disaster-recovery.md).
   Verify the set and rehearse the intended rollback in isolation before
   applying migrations. Keep external actions blocked through the first
   start.
5. **Start only the new version.** Confirm the expected leader and versions.
   Review each [CBOM agreement and file](features/several-installations.md),
   [forest source and relay](features/adcs-forest-migration.md) and
   [ServiceNow destination](features/servicenow-sync.md#check-existing-schedules-after-an-upgrade).
   One collection or one directory read leaves the schedule unchanged.
   Decide each recurring schedule separately. A held file requires a new
   submission. For continuous writes, allow the reviewed instance to
   preview the target. Have a different person approve the exact settings.
   The original requester then enables writes. Check the first result and
   any replacement links in ServiceNow.

If a step fails, keep the older workers isolated and prefer a repair on the
new version. To return across this change, [recover scheduled jobs](disaster-recovery.md#recover-scheduled-jobs)
from a compatible pre-upgrade set in isolation. Never start the previous
binary against the upgraded database or event stream.

### Retrying commands from before this upgrade

For consolidated CBOM, multi-forest AD CS and ServiceNow changes that take
JSON, keep the original request body and `Idempotency-Key` together. Keep
credentials in your secret store. A retry with a different body can return
HTTP 409. An empty body on a command that requires JSON returns HTTP 400.

Some older versions recorded a successful action after reading its JSON,
so the receipt has no binding to those bytes. Repeating that action with
its original key and JSON can also return HTTP 409. Check the current
resource, open approvals, audit history and external system before deciding
whether anything still needs to change. Keep the existing receipt. Use a
new key only for a reviewed change that is still needed. An automatic
retry with a new key could repeat an effect that already happened.

## Upgrade runbook

First check **Upgrade readiness** under System → Dependency health. The
console compares the database to the running build. A green result there
does not qualify a different binary. The live API also returns
`recovery_mode` without exposing storage paths or credentials.

- For `standalone`, copy the offline commands before stopping the service.
  Use the verified target binary in a separate directory and follow
  [offline evaluation backup](disaster-recovery.md#offline-evaluation-backup).
  Keep the recovery key separate and restore into a fresh directory.
- For `custom` or an unknown mode, confirm the recovery plan covers every
  storage location and the signer before upgrading.
- For `external` PostgreSQL and NATS, follow the steps below.

1. **Read the release notes** for the new version and note any migration callouts.
2. **Run the preflight** with the new binary, against the database, before
   anything changes:

    ```bash
    trstctl --upgrade-preflight
    # upgrade preflight: ready
    # schema version 375, this binary 377, 2 migration(s) to apply
    #   0376_example.sql
    #   0377_example_index.sql (outside a transaction)
    # backup: verified, taken 2026-11-03T02:00:00Z
    # rollback: redeploy_previous_binary — every pending migration is additive: ...
    # warning outside_transaction: 0377_example_index.sql run outside a transaction: ...
    ```

   When that backup verifies, the preflight also restores it into a throwaway
   database, event store and folder, the same way a real restore does, and drops them
   again. `backup:` then says that the database takes every row, or why a restore fails
   (a `backup_unusable` blocker), or that only signatures and digests were checked and
   why: for example no backup key in `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE`, a database
   user that may not create a database, or an external signer with a key of its own. The restore drill makes the same test on a schedule. A
   rehearsal takes about as long as a restore; the running service is not touched.

   The `rollback:` word says how to go back:

    | `rollback:` | Meaning and way back |
    | --- | --- |
    | `none` | No migrations remain for this build. Check the original upgrade plan before changing versions. |
    | `redeploy_previous_binary` | The pending SQL is additive. Confirm worker and event compatibility before reusing the data. |
    | `restore_backup` | A data or worker compatibility change requires a coordinated pre-upgrade restore before going back. |
    | `rerun` | a new database: run the start again |

   Going back to 0.7.5 also loses the plain-HTTP listener for CRL and OCSP
   (`ca.publication_http_addr`): 0.7.5 ignores the setting and opens nothing, so the
   addresses that certificates carry answer only while the newer release runs. Put a
   forwarder on that port, or keep the newer release, if relying parties need them.

   It reads the migration ledger, this binary's migrations (core and every
   extension family), the database's indexes, the migration lock and the newest
   backup in `TRSTCTL_BACKUP_DIRECTORY` (re-hashed against its manifest), and
   changes nothing. The report carries names, versions and times only — never
   SQL, a connection string or a row — so it can go into a ticket. It exits 1
   when the upgrade is blocked:

    | Blocker | Meaning |
    | --- | --- |
    | `checksum_mismatch` | an applied migration's file changed since it ran; the runner will not start (see "If a node refuses to start") |
    | `migration_running` | another run holds the migration lock; wait, then run the preflight again |
    | `backup_required` | The upgrade requires a restore point and no verified backup from the last 26 hours is visible. |
    | `backup_unusable` | `TRSTCTL_BACKUP_DIRECTORY` names a folder that holds no complete backup whose files match its manifest; name one backup's own folder, take a new backup, or unset the variable if you keep backups elsewhere |

   The `worker_protocol_change` warning means the scheduled job controls
   are pending or already present. It can appear with no migrations left.
   Keep older workers stopped and follow the [schedule procedure](#moving-scheduled-jobs-into-core).
   Other warnings include `no_fresh_backup` (no recent verified backup),
   `outside_transaction`, `invalid_index` (a failed concurrent build's
   leftover) and `schema_newer_than_binary` (this binary is older than the
   database). `trstctl --migrate-status` still lists the pending names alone.

   A pipeline reads the same verdict as JSON (A246-L1):
   `trstctl --upgrade-preflight --upgrade-preflight-format json` writes one
   document, format `trstctl.upgrade-preflight.v1`, with the same exit code: `ready`,
   `schema_version` and `binary_version`, every `pending` migration (`name`,
   `destructive`, `transactional`), `blockers` and `warnings` (`code`, `detail`), the
   `backup` state and the `rollback` method, every list present even when empty. A
   pipeline gates on `ready` and reads `blockers` without parsing the text; a field
   it reads will not change meaning under that format name. The running control plane
   serves the same verdict for its own database at `GET
   /api/v1/platform/upgrade-preflight` (`access:read`; `trstctl-cli platform
   upgrade-preflight`) and in **Upgrade readiness** under System → Dependency health.
   The API checks the running build. Use the target binary for the upgrade decision.

3. **Back up** before applying anything. Complete the required
   [worker shutdown](#moving-scheduled-jobs-into-core) before the final
   backup. Use the full DR artifact so
   the event log, independent PostgreSQL state, signer key store (including the
   sealed audit-evidence key),
   signer authorization secret, CA certificate, and manifest hashes move together:

    ```bash
    scripts/dr/full-backup.sh /backups/trstctl-pre-migration-$(date +%F)
    # equivalent:
    trstctl --full-backup-dir=/backups/trstctl-pre-migration-$(date +%F)
    ```

   Run preflight again against this exact backup. Continue only when the
   backup is verified, recovery rehearsed and all blockers resolved.

4. **Apply the migrations** from one instance.

    ```bash
    trstctl --migrate
    # -> "applied N migration(s)"
    ```

5. **Start the new version.** With auto-migration on, the new binary applies
   pending migrations on first boot. Use a rolling upgrade only where the
   old and new workers are compatible.
6. **Verify** `/readyz` is green and spot-check the inventory.

## Rolling back

Migrations are forward-only, so there is no down-migration. The preflight names
the rollback method before the upgrade starts:

- **`redeploy_previous_binary`** allows a binary-only rollback when both
  versions support the same worker permissions and event history. An older
  binary may skip unfamiliar migrations and report `schema_newer_than_binary`.
  Never use this path across [the move into Core](#moving-scheduled-jobs-into-core).
- **`restore_backup`** applies when a previous worker could resume unauthorized
  work or when the previous binary would lose data it needs. A migration is
  destructive when one of its statements drops, renames or retypes an object,
  makes a column `NOT NULL`, or removes rows (A246-L2: read statement by
  statement, with comments and quoted text left out). Removing rows only from
  tables the event log rebuilds — the read models and their snapshots, not the
  independently preserved attestations, and never with `CASCADE` — loses nothing
  a rebuild does not bring back, so it is not destructive: 0160, which empties
  the disposable read-model snapshots, needs no backup. Roll back from the
  pre-upgrade backup:

  1. Stop the fleet. Preserve the upgraded state and account for changes
     since the backup, including uncertain external writes.
  2. Follow [recovery in isolation](disaster-recovery.md#recover-scheduled-jobs).
     For external PostgreSQL and NATS, restore the KEK from separate custody
     and use a compatible restore binary with
     `trstctl --full-restore-dir=<pre-migration artifact>` from step 3.
  3. Start the **previous** version only on the verified restored set.
  4. Confirm `/readyz`, inventory and signing identity. Resolve outstanding
     effects and permission changes before reconnecting any destination.

## A failed upgrade

A migration that fails stops the run, and the server does not start. The error
names the migration. Check what actually ran before deciding how to recover.

- Every migration before the failed one is applied and recorded. A partial
  upgrade can already have changed worker permissions or data.
- A migration in a transaction (the default) is rolled back whole: nothing of
  it remains, and the ledger does not record it.
- A migration outside a transaction (`-- migrate: no-transaction`, for online
  index builds) keeps what it did so far; it is written to be safe to retry,
  and the next run completes it. An index a failed concurrent build leaves
  invalid is dropped as soon as the build fails, and again before any later
  run, so the next run can rebuild it.
- The migration lock is released.

Then either fix the cause (for example the duplicate rows a unique index
refused) and start the new binary again, or follow [Rolling back](#rolling-back)
using the original preflight. Compare the result of `trstctl --upgrade-preflight`
with that original plan. Keep the old processes stopped if compatibility is
uncertain.

## Online-safe migrations on populated tables (expand–contract)

Indexes created with their own new empty table take no meaningful data lock. An
index added to an **already-populated** table is different: a normal build blocks
writes while it scans the table. Migration 0157's schedule UUID-ring index is the
concrete shipped example of the safe form below. The same rule applies to adding a
column or changing a live column's type when that operation can rewrite or scan a
large table. Use the patterns below, and the migration-safety guard (a CI test over
the embedded SQL) will keep you honest: a lock-heavy statement against an existing
table must either use the online-safe form or carry a one-line
`-- online-safe: <reason>` justification on the statement.

**Add an index → `CREATE INDEX CONCURRENTLY`.** It builds without blocking writes.
It cannot run inside a transaction, so the migration that uses it must be a
**no-transaction migration** (it manages its own statement boundaries) and must be
written to be re-runnable, because a failed `CONCURRENTLY` build leaves an
`INVALID` index that the next run must `DROP ... IF EXISTS` and rebuild:

```sql
-- migrate: no-transaction
-- online-safe: CONCURRENTLY builds without an ACCESS EXCLUSIVE lock; no-tx migration.
DROP INDEX CONCURRENTLY IF EXISTS certificates_expiry_idx;
CREATE INDEX CONCURRENTLY certificates_expiry_idx ON certificates (not_after);
```

**Add a NOT NULL column → add nullable, backfill, then constrain with `NOT VALID`
+ `VALIDATE`.** Adding `NOT NULL` directly (without a constant default) rewrites
the table under a long lock. Instead add the column nullable, backfill in batches,
add a `CHECK (col IS NOT NULL) NOT VALID` (a cheap metadata-only lock), then
`VALIDATE CONSTRAINT` (which scans under a weak `SHARE UPDATE EXCLUSIVE` lock that
does not block writes):

```sql
-- 0040: add nullable + backfill (batched in app code or a follow-up).
ALTER TABLE owners ADD COLUMN IF NOT EXISTS region text;
-- 0041:
-- online-safe: NOT VALID adds the constraint without scanning; VALIDATE scans under
-- a weak lock that does not block writes.
ALTER TABLE owners ADD CONSTRAINT owners_region_not_null CHECK (region IS NOT NULL) NOT VALID;
ALTER TABLE owners VALIDATE CONSTRAINT owners_region_not_null;
```

**Rename or retype a live column → expand–contract, never in place.** A rename or
`ALTER COLUMN ... TYPE` breaks in-flight queries and rewrites the table. Instead:
**expand** (add the new column/shape and have the app dual-write), **migrate**
(backfill), then **contract** (drop the old column) in a *later* release once no
running version reads it. Each step is its own additive, forward-only migration.

Because trstctl is forward-only, there is no down-migration to undo a bad online
change — the [pre-migration backup](#forward-only-policy-and-its-safeguard) is the
only rollback, so rehearse the pattern against a populated copy first.

## Adding a migration (for contributors)

Add a new numbered file to the store's migrations directory (next integer prefix);
never edit or renumber an already-shipped migration, since deployments track
applied versions by number. This is no longer only a convention: the runner
records a content digest per applied version and refuses to start on a mismatch
(see [Applied migrations are content-checksummed](#applied-migrations-are-content-checksummed-ops-mig-cksum-001)). Keep migrations additive and non-destructive so the
forward-only policy stays low-risk; for a change to a populated table, follow the
[online-safe patterns above](#online-safe-migrations-on-populated-tables-expandcontract)
so it does not take a long `ACCESS EXCLUSIVE` lock. Any new tenant data table is
tenant-scoped with row-level security. A rare deployment-wide system singleton,
such as the 0162 restore light, must document its AN-1 exemption and expose no
tenant payload. Every new table joins the backup classification
([Backup & disaster recovery](disaster-recovery.md)).

See [Configuration → Datastores](configuration.md#datastores) for the Postgres
connection settings these commands use.

Migration 0168 adds the tenant-RLS `ownership_readiness_exceptions` event
projection and nullable owner verification-binding columns. Migration 0169 builds
the populated-owner cadence index concurrently in a no-transaction migration, so
upgrading does not stop owner writes while PostgreSQL scans existing rows.

Migration 0196 adds `ownership_assignments`, the tenant-RLS current projection for
asset-specific accountability decisions. The table stores only canonical inventory
ID, effective owner, event ID, event sequence, and assignment time. The attributed
reason and authenticated actor remain in the immutable `ownership.assigned` event.
Its bounded IDs and non-negative sequence constraints reject malformed projection
rows, and deleting an otherwise-unreferenced owner removes only this current
override; immutable history remains in the event log.

Migration 0668 adds `ownership_role_answers`, the tenant-RLS current projection of the
answers of the people an owner record names. Each row holds the owner record, the role (owner
or backup), a person reference, the state (asked, accepted or declined), when it was asked
and answered, and the reason of a decline. The immutable `ownership.role_asked` and
`ownership.role_answered` events keep every request and answer. Rows are not created for
owner records that exist at the upgrade: nobody is asked until an administrator chooses
**Ask everybody who has not answered**.

Migration 0670 lets a CA's ledger (`ca_issued_certs`) name `ca.intermediate_csr.issued` as the event
that wrote a serial, and migration 0671 adds two partial indexes for the CA certificates a CA signed
for keys held outside trstctl, built concurrently. They create no table. Certificates signed before the
upgrade stay as they were: their event never kept the certificate, so they get no ledger row and no
inventory row.

Migration 0672 adds the column `defined_by_ref` to `secret_rotation_schedules`: a reference to the
person who saved the schedule, so that this person is not accepted as the second person for its
rotations. The control plane fills it from the event history when it starts after the upgrade; a
schedule whose event names nobody keeps it empty.

Migration 0673 adds `limit_authority_id` and `limit_profile_name` to `api_tokens`: the one certificate
authority and the one rule that a token may issue under, projected from the `api_token.created` event. Both are
empty for every token that exists at the upgrade, and such a token keeps what it had.

Migration 0674 adds the nullable column `last_error_facts` to `outbox`: which channels failed at the last
attempt, with the host and port in use and the receiver's short code. It holds nothing for the rows that
exist at the upgrade. Migration 0675 adds a partial index for them, built concurrently.

Migration 0676 adds a partial index over the names of the identities in service, built
concurrently. It changes no row. With it, a page of the certificate inventory reads the
identities of its own certificates instead of every identity of the organization.

Migration 0677 adds four columns to `certificates`: where and when a scan read another
certificate in place of one, which certificate that was, and the owner proposed for a
certificate that took such a place. All are empty for the certificates that exist at the
upgrade; the next scan of an address fills them.

Migration 0678 adds `revision` and `updated_at` to `pam_targets`: how often the settings of a
privileged target were saved, and when they last changed. A target that exists at the upgrade
starts at revision 1 and counts as never changed.

Migration 0679 creates the table `issuer_moves`: the moves of every certificate that one
authority issued, each with its reviewed sites. It is a read model of the events
`issuer.move.started` and `issuer.move.site_recorded`, and it is empty after the upgrade.

Migration 0680 creates the table `itsm_tickets`: the tickets that trstctl has in ServiceNow
and Jira, with the ID that the system gave each of them. It is a read model of the event
`itsm.ticket.recorded`, and it is empty after the upgrade: a ticket from before is still
found by the event that asked for it.

Migration 0681 adds `retire_attempt` to `secret_static_rotation_commands`: how often the
retirement of the previous account was tried again. It is 0 for every rotation that exists
at the upgrade.

Migration 0682 creates the tables `external_ca_order_notes` and `external_ca_checks`: what
an external CA answered to an order that it refused, made wait or filled with a certificate
that breaks the rule, and the last connection check of each CA. Both are read models of the
`external_ca.*` events, and both are empty after the upgrade.

Migration 0683 creates the table `broker_agents`: which workload each agent ID belongs to,
with the limits of a registration. It is a read model of the `broker.agent.*` events. It is
empty after the upgrade: an ID that has certificates already gets its row at its next
request, or when a person registers it.

Migration 0684 adds `allowed_service_accounts` to `workload_attester_trust_sources`. It is
empty for the trust sources that exist at the upgrade, which then accept every service
account as before.

Migration 0685 adds an index on the deliveries whose check failed. It is built without
blocking other work, and changes no row.

Migration 0686 creates the table `projection_held_erasures`: the erasure of a customer that
the database refused, which waits there and is tried again. It is empty after the upgrade.

Migration 0687 adds `admin_since` to `sso_people` and `set_by_tenant` to
`tenant_provider_permissions`. A person whose present roles include `admin` gets the time of
the first sign-in. A row of permissions that exists at the upgrade has no value there and
counts as set by the customer.

Migration 0688 moves notices that were not sent on purpose (the approval was answered
first, the site was closed, or a later reminder took over) from `failed` to `cancelled`,
the end state that withdrawn commands have already. It changes only such rows and no
delivery.

Migrations 0689 to 0691 add the digest of the issuance key and the fingerprint of the
evidence to the receipts of certificate events, with three indexes that are built without
blocking other work. Receipts that exist at the upgrade are filled in the background from
the event log. Until those of an organization are filled, a lookup reads its history as
before.

Migration 0692 adds an index on the destination of delivery receipts, built without
blocking other work.

Migration 0693 lets the notes on an order at an external CA record that the CA refused a
revocation.

Migration 0694 adds the record of Workload API identities: what each host was given, which
identities are held, and which set of entries a host has taken. It starts empty and fills
with the next certificates. Migration 0695 lets the record of use hold jobs that exchange a
token.

Migration 0696 lets a key ceremony keep up to 16,384 characters of the settings that its
custodians read. It changes a constraint of `ca_key_ceremonies` and no row.

Migration 0697 adds `work_roles`, `max_host_token_hours` and `work` to
`tenant_provider_permissions`. No role is allowed until the tenant names one.

Migration 0698 adds `provider_work_id` to `agent_bootstrap_tokens`, so an enrollment token made
in a provider's work session ends with that session.

Migration 0699 adds `facts` to `operation_approval_requests`: the plain words that a person
reads beside a request whose evidence holds only digests. They are no part of what is
approved.

Migration 0700 marks the certificates that a person imported. A CA certificate that a host or
a scan reported never vouches for another certificate. Rows from before the upgrade are marked
where the record shows an import.

Migration 0701 adds the trust source to `broker_agents`: two clusters can call themselves by the
same issuer name. A binding from before takes the source of the workload's next proof.

Migration 0702 lets the notes on an order at an external CA record that trstctl gave a
revocation up.

Migration 0703 lets a row of `idempotency_keys` say who runs its command now, and until when.
It also lets a CA's record of a serial number name the event by which a certificate was taken
back after a restore.

Migration 0704 adds the certificate request to `operation_approval_requests`, so that a person
can read what an approval is about.

Migration 0705 lets a full restore put back rows that name something the restore rebuilds later.
A secret with an owner, and the waiting retry of an account rotation, refused the whole backup.
The owner check of secrets now passes inside the restore transaction, and the retry no longer
refers to its session. No row changes.

Migration 0706 adds `secret_project_removed_writers`: who took whom out of the writers of a
restricted secrets environment. For 30 days that person goes on counting as a second one.

Migration 0707 adds `tenant_personal_keys`: whether the people of an organization may make access
keys for themselves, and how long such a key may last. Without a row they may, for 30 days.

Migrations 0708 and 0709 let a host job carry the role `host_led`, for the steps of a run that a
person leads, and index such jobs. An older control plane gives that role to no agent, so it
cannot take a step of a run whose record it does not read.

Migration 0710 adds `tenant_provider_work_changes`: every change that was made in a work session
of the provider, one row each, for the customer to read. It fills from the event history.

Migration 0711 adds `acme_upstream_ari.explanation_url`: the page where a CA says why it asks for a
renewal at a certain time.

Migration 0712 adds `host_file_changes`: installed files that a host agent found changed, with what
was done about them. It fills from the event history.

Migration 0713 adds `code_signing_keys`: the code-signing keys that were made through the API, and
the ones that were exchanged. It fills from the event history.

Migration 0714 adds `owner_id` to `api_tokens`: the owner record that answers for a key for an
assistant. Every earlier token names none.

Migration 0715 adds `refusals` and `refusal_reason` to `outbox`: what a receiver answered when it
refused a command, and how often. It adds `hold_outside_change` to `secret_scoped_syncs`: whether a
value that somebody changed at the target waits for a person. An earlier sync goes on writing.

Migration 0716 adds `deleted_at` to `discovery_sources`, so that what a deleted source found can
stay beside it.

Migration 0717 adds `compromise_incidents` and `compromise_incident_covers`: the incidents of
compromise, and each credential that one covers. `tenants.incidents_since` keeps from which event on
a revocation opens one, so that revocations from before the upgrade open none, now or when the read
model is rebuilt. Migration 0718 adds `breakglass_offline_receipts`: emergency certificates of a
disconnected signer that were reconciled. All of it fills from the event history.

Migration 0719 gives `agent_upgrade_campaigns` the pace of a rollout (`batch_size`, `windows`), the
round that counts since a resume (`generation`) and the release to go back to
(`previous_version`). Migration 0720 adds `upgrade_report` to `agents`: whether a machine allows
upgrades, and what its upgrade guard last did. Release 0.7.5 does not know that report and leaves
it out.

Migration 940001 adds `provider_dns_names`, a table of the Provider plane: the DNS names that a
provider recorded for a customer, the names it asked for, and the names taken away. It fills from
the event history. Release 0.7.5 does not know the three events and leaves the names out: after
going back, the built-in issuing CA signs only the names of the settings file.

## Bounded lock waits (OPS-MIG-LOCK-001)

The migration runner pins its session to `lock_timeout = 5s`,
`statement_timeout = 0`, and `idle_in_transaction_session_timeout = 60s`.
A lock-heavy DDL that cannot acquire its table lock fails fast with SQLSTATE
`55P03` instead of queueing behind live traffic (where every later statement
would queue behind the waiting ACCESS EXCLUSIVE). Statement runtime stays
unbounded on purpose: legitimate migrations (`CREATE INDEX CONCURRENTLY` on a
large table) run long — the bound is on lock WAITS, not on work. On a `55P03`
failure, retry the migration in a quieter window; the advisory migration lock
and the per-file idempotency rules above make the retry safe.
