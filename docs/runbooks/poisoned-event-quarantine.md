# Runbook: a historical event cannot be projected

An organization whose record cannot be applied is **stopped**: every request for it answers
`503` with the code `organization_stopped`, sign-in shows why, renewals and alerts for it
wait, and other organizations are served as before. Versions up to 0.7.5 answer
`403 tenant service is suspended or offboarded` instead.

If this began when you went back to an older version, **start the newer version again**. It
reads the record, applies what was skipped, and removes the quarantine while it starts. Its
log says `an organization serves again`.

New event appends reject NUL, invalid UTF-8, unpaired Unicode surrogate
escapes, and JSON numbers outside PostgreSQL `jsonb`'s range before publishing
to JetStream. The production ingress also checks known event schema versions
against the projector before publication. Workload identity source creation and
retargeting refuse an occupied provider/target before publishing. An older release may already have
stored either kind of event. The event is still the source of truth; the control
plane does not edit or discard it.

Served core ingress validates and stages its SQL read-model change in the
producer's tenant transaction before publishing. A receipt binds the committed
row to the exact event during ordered replay. Protected core events use a
purpose-bound keyed receipt so the receipt does not disclose a digest of sealed
content. Direct producers pass through this admission path once the served
projector is attached and caught up. An attached extension must implement the
rollback-safe transactional projection interface; the source refuses new
appends if it cannot preview every attached extension. Tenant lifecycle,
certificate recording, key-state changes, and startup recovery before
attachment retain their own admission rules.
Before the served projector attaches, ordinary extension events wait for the
read model to catch up. The startup signer-verified legacy root-anchor recovery
can append only its exact typed source events during that interval; other
extension writes remain closed until the projector is ready.

On catch-up, live tail, full replay, or atomic rebuild, the projector records the first
affected sequence in `projection_tenant_quarantines`. It advances the global
checkpoint so later events from other tenants continue. Ordinary events for
the affected tenant are skipped, and tenant service admission refuses that
tenant. Ordinary requests for it are refused, so nothing new is recorded for it. Key
custody events, including offboarding and erasure, still replay;
an unsafe key custody event stops replay instead of being silently skipped.

Use a PostgreSQL owner or an approved diagnostic role to identify the tenant
and the exact retained event. Do not copy secret event payloads into a ticket.

```sql
SELECT tenant_id, first_failed_seq, reason_code, recorded_at
  FROM projection_tenant_quarantines
 ORDER BY recorded_at, tenant_id;
```

`reason_code` identifies the validation family. `projection_rejected` means a
decoded event failed a PostgreSQL data or integrity constraint, a JSON decoder,
or a tenant-scoped idempotency identity check.
`unknown_core_schema` means an ordinary or protected core event, or an agent
delegation or succession event, has a schema version this binary cannot project.
The agent delegation and succession decoders refuse such an event with a typed
error instead of skipping it, because an older replica that read past a
revocation directive or a re-wrap would fail open. Tenant lifecycle and key-custody schema
errors still stop replay so those controls cannot be silently skipped.
Transport, datastore availability, restore admission, and key custody failures are not
classified as tenant data errors and stop the worker. The sequence is an event-log
coordinate, not proof that the event was applied.

## How to see it

- The log has one line at error level at each start: `organizations are stopped and refuse
  every request`, with each organization, record number and reason.
- The metric `trstctl_projection_quarantined_tenants` counts them, and the shipped alert
  `TrstctlOrganizationStopped` fires.
- `/readyz` stays `200`, so that one stopped organization does not take the others off the
  load balancer. Its answer carries `stopped_organizations`.
- `trstctl --ready-check` (the health check of the Compose evaluation) prints why, and fails
  when no organization can be served.
- The operations status page shows the `organizations` check as degraded.

## When a version can read the record

A quarantine with `reason_code` `unknown_core_schema` ends by itself. A version that knows
the record applies, when it starts, everything of that organization from the record on, in
order, and removes the quarantine in the same transaction. Key and custody records were
applied during the quarantine and are not applied again. Other organizations are not read.

If the organization stays stopped after that start, the log line `an organization stays
stopped` names the cause. Stop every control-plane replica and run `trstctl --rebuild`. A
rebuild judges every quarantine again at its own record, whatever its reason: the quarantine
goes when the record can be applied, and stays when it still cannot.

Preserve both PostgreSQL and JetStream backups. Investigate the exact producer and event
schema first. Deleting the quarantine row by hand is not recovery: the skipped records stay
unapplied, and serving incomplete read state would be unsafe.

## Resolve a quarantine by accepting the loss of the one event

When the retained event can never be projected (for example a genuine
workload-identity target conflict or a malformed historical payload) and the
tenant owner accepts that this one change is absent from the read model, use
the audited recovery command. It runs on external PostgreSQL and external
NATS, with every control-plane replica stopped, like `--rebuild`:

```sh
trstctl --resolve-projection-quarantine TENANT_UUID --quarantine-reference CHANGE-1234
```

The command:

1. reads the tenant's marker (`first_failed_seq`, `reason_code`);
2. appends a `projection.tenant_quarantine.resolved` event for that tenant
   naming the exact failed sequence and reason, with disposition `skip_event`,
   your change-record reference, and the fixed actor
   `trstctl:local-quarantine-resolve`;
3. rebuilds the read model atomically. The rebuild skips only the named event,
   projects the tenant's other history, and deletes the marker in the same
   transaction.

The reference is required and limited to 64 letters, digits, `.`, `_` and `-`,
because a host command has no authenticated principal; record who ran it in
that change record. Append admission accepts a resolution only from this
command and only when it matches the tenant's current marker, so a resolution
cannot name an event replay never rejected. The API has no route for it.

The resolution is permanent history: every later replay skips the named event.
A resolution alone does not restore service; only the rebuild from the start of
history clears the marker, and a snapshot-accelerated restore leaves it in
place. If the rebuild fails after the event is appended, run `trstctl --rebuild`
to finish. A later unprojectable event quarantines the tenant again at its own
sequence and needs its own resolution. Key-custody and tenant-lifecycle events
are never skipped; a failure there still stops replay.

After recovery, verify the tenant's inventory and key custody against the
event history before returning it to users, and re-create the dropped change
through the API if it is still wanted.
