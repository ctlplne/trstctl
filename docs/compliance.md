# Audit trail & compliance

trstctl's audit trail is a projection of the event log: every
state-changing operation is recorded as an immutable event, and audit
query/export endpoints derive their views from it. This page describes
what the audit subsystem gives you — and what it does not: trstctl
provides controls and evidence; **certification is yours to obtain with
your auditor**. Nothing here claims that deploying trstctl makes you
compliant.

Plain signed history export and offline verification are available in every
edition. Enterprise audit compliance adds timestamp anchoring, audit retention,
and framework evidence packaging; Provider inherits these capabilities. Removing
a license stops new retention runs and timestamp anchoring, while existing signed
archives, checkpoint recovery, and export of your own history remain available.
Non-audit privacy retention is independent and stays in the core.

## What the audit subsystem provides

- Completeness. Every served mutation is an event, reconstructing the full
  history of owners, issuers, identities, issuance, and revocation; the
  read model projects the same events.
- Attribution. Each event carries the authenticated actor (subject and
  role) from the verified principal (token or OIDC session, R1.2), plus
  event time and tenant — who did what, when, under what authorization.
- Tamper-evidence. Records are hash-linked: altering, dropping, inserting,
  or reordering any one changes its hash and every hash after it;
  chain-verification detects it and names the first broken record.
- Signed, offline-verifiable evidence export. `GET /api/v1/audit/export`
  returns a compact JWS bundle (records + chain head) signed with a
  persistent key, verifiable even after a restart.
- Signed framework evidence packs. `GET
  /api/v1/compliance/evidence-packs/{framework}` turns the audit log and
  tenant graph into a signed report across 15 frameworks (full list in
  [Framework evidence packs](#framework-evidence-packs) below). Each report
  evaluates one explicit 90-day window; it does not treat “some audit data
  exists” as proof of an unrelated control.
- Compliance inventory reporting and signed scheduled reports. `GET
  /api/v1/compliance/inventory-report`, effect-free `POST
  /api/v1/compliance/report-schedules/preview`, and the create/list/pause/resume
  schedule routes expose supported frameworks, report types, evidence references,
  exact-draft review, and idempotent event-sourced recovery. Run receipts and
  exact signed artifacts are available under `/api/v1/compliance/report-runs`.
- Tenant isolation. Every audit query is tenant-scoped.

## A list of the certificates in use

Auditors often ask first for a table: every certificate that is in use, who answers for it,
when it ends and when it was last renewed. Only what is in use is listed, one row for each
certificate, with its places in one cell. A certificate that no scan finds any more, a root that a
host trusts and a site that is closed are left out, and a place counts when a check from the last
two days saw the certificate there. This writes the table as a file for a spreadsheet, with a token
that has `certs:read` and `owners:read`:

```bash
trstctl-cli certificates report --format csv > certificates.csv
```

The columns are `name`, `owner`, `state`, `issuer`, `serial`, `ends`, `last renewal` and
`places`. A revoked certificate that a recent check still sees served is listed with the state
`revoked, still served`: it is the line an auditor reads first. Without `--format csv` the
command prints the rows as JSON. A list of more than 100,000 certificates is refused rather than
cut.

`last renewal` is when trstctl recorded a certificate as the renewal of another. It is empty for one
that was never renewed, or that trstctl only found. What happened to a certificate in
between is in the audit history of its identity
(`trstctl-cli audit events --about shop.example.test`), and the
[signed export](#the-tamper-evidence-trust-model-read-this) proves that history.

### An export for one site

An auditor who asks for "everything that happened to `shop.example.test`" gets it with
`--about`:

```bash
trstctl-cli audit export --format jws --about shop.example.test > shop.jws.json
```

A site with a long history can exceed the 512 KiB one signature covers. The command then
writes numbered signed parts (`audit-export.part-001.json` and so on) and prints the
`audit verify` command that checks them together
([split exports](cli.md#verify-audit-exports-offline)).

`--about` takes a name, an identity ID, a certificate ID, a serial or a fingerprint. The
server looks it up in your tenant and selects every record that mentions the name or any
identifier it found: the identity IDs of that name, their certificates (ID, fingerprint
and serial) and the deployment targets bound to them. A certificate's ID or serial leads
to its identity, and an identity's ID to its certificates and targets. The revocation of
a certificate, which names only the certificate ID, and the start of a renewal, which
names only the identity ID, are in the file.

The people who were responsible are named in records about the owner record, not about the
site. The export therefore also takes the records about each owner record that the site's
identities had, now or before: created, changed, asked to be confirmed, and who was asked to
accept responsibility and what they answered. It takes nothing else of those owners, and the
bundle lists the owner records it followed (`owner_records`).

The signed bundle states the selection: what was asked, what it turned out to be, the
rule, and the identifiers (up to 100; a larger set is stated by its count and a SHA-256
digest). `trstctl-cli audit verify` prints it from the verified bundle, so a reader can
check the rule against the records. Bundles made before this field existed still verify.

Limits to know:

- A name resolves to at most the newest 100 certificates, 20 identities and 20 targets.
  When more exist, the statement and the page say that the oldest were left out. Records
  that name the identity or the name itself are still selected.
- Records are matched as text, ignoring case. A name that is part of a longer name
  (`app.test` inside `myapp.test`) also matches. A serial shorter than eight characters
  is not used as text; the certificate's ID and fingerprint select its records.
- Serial numbers are written in whole bytes in lower case, as `openssl x509 -serial` prints
  them (with its leading `0` when the first byte needs one). Every serial that you give,
  with or without the leading zero and in either case, finds the same certificate.
- Nothing known by that text selects nothing: the answer is empty and says so. Another
  tenant's ID is unknown to you.
- Credentials that hold secrets (identities of kind `secret` or `api_key`) are not
  resolved, so `--about` cannot tell you that one exists. Fields the audit view hides stay
  hidden.
- Only the signed bundle (`--format jws`) carries the statement. A record stream
  (`ndjson`, `csv`) holds the selected records and the chain trailer.

`--q` is different: it keeps the records whose own text contains what you typed. It finds
a record that spells the name and misses one that names the same thing by ID, such as the
revocation of the site's certificate. Use it for a phrase, such as an actor or a reason;
use `--about` for a thing.

### Secrets in an export

A signed export carries the events of the secrets store as they were recorded. The
events of a secret version (`secret.created`, `secret.rotated`, `secret.batch_imported`,
`secret.batch_versioned`) hold that version's value in its sealed, encrypted form. It
opens only with the key of the installation that wrote it, but it is still the secret in
a form that can be attacked later. Handle an export as confidential: store it where you
store backups, and do not hand it to a reader who does not need the secrets store.

`--type` is a list of the event types to include; it has no way to exclude one. To leave
the secret events out, name every type that you do want, for example:

```bash
trstctl-cli audit export --format jws \
  --type certificate.recorded,identity.issued,identity.deployed,identity.revoked > export.jws.json
```

Each type is spelled as in the `type` of a record that `trstctl-cli audit events` prints.
An export chosen by type is a chain of its own: it verifies, but it cannot carry the
anchor series that an export of a whole period does (see
[Verify audit exports offline](cli.md#verify-audit-exports-offline)). An export of a whole
period always contains the secret events.

## The tamper-evidence trust model (read this)

The event log lives in NATS JetStream with append-only file storage.
trstctl also maintains an application-level hash chain over the audit
records and publishes the chain head inside each signed export — the
*anchor*: an export at time T attests to the exact records and head at T,
and any later alteration of the log produces a different head that no
longer matches the signed bundle.

This **does** detect alteration, truncation, insertion, or reordering
relative to a previously signed bundle, and any in-place edit of one (the
signature fails). With Enterprise audit compliance licensed and `protocols.tsa` enabled, the saved JWS envelope and every
record-stream trailer also carry the complete RFC 3161 token over that exact
head. Offline verification takes the separately pinned audit JWK set and TSA root,
recomputes the record chain, checks the timestamp token, and applies the chosen
maximum delay from newest record to authority time.

**Continuous anchoring.** On the same license with the TSA served, the leader
also timestamps each tenant's full audit chain at a known cadence
(`audit.anchor_interval`, hourly by default; `0s` turns it off) whenever the
tenant's log has grown, and appends the timestamp to that tenant's own log as an
`audit.anchored` record, which the next anchor then covers. An export of an
unbroken run of records (no content filter) carries those anchors, and offline
verification with `--tsa-root` re-checks each one: its timestamp against the
pinned root, its chain head against the export's own chain, and the order of
records around it — a record that entered the chain after an anchor it predates
was withheld or back-dated. With `--anchor-cadence 1h` it also requires every
record to be covered by an anchor within an hour of its time. What this cannot
catch is a record withheld for less than one cadence plus the clock tolerance
(`--anchor-skew`, five minutes by default); and an anchor taken before a subject
erasure that changed the records it covers is reported as superseded by that
erasure rather than verified. `GET /api/v1/audit/anchors` (`trstctl-cli audit
anchors`, Audit console) shows the cadence, the state and the tenant's recent
anchors.

**TSA revocation.** The TSA's certificates are entries of the issuing CA's ledger,
so its CRL and OCSP responder answer for them, and an operator rotates the TSA
onto a fresh key (`trstctl-cli protocols tsa certificates rotate`), revoking the
outgoing certificate when it can no longer be trusted. Every export carries the
CA's OCSP answer for each TSA certificate its timestamps rely on, and offline
verification checks it against the pinned root: a certificate revoked for key or
CA compromise refuses every timestamp it signed; one revoked for another reason
refuses only the timestamps at or after its revocation. Bring a current CRL with
`--tsa-crl` to see revocations recorded after the export, and use
`--require-tsa-revocation` to refuse any certificate whose status cannot be
established.

**Anchor log.** The anchors are also kept, per tenant and in order, in an
RFC 6962 Merkle log. Every export carries a head of that log signed with the
audit export key and an inclusion proof for each anchor record it holds; with
`--audit-jwks` the verifier checks them, so an anchor cut from between two that
an export holds is caught. Keep the receipt's `anchor_log.signed_head`: a later
export taken with `anchor_log_from=<its tree_size>` and verified with
`--previous-anchor-log` proves the log only grew in between, so anchors you
already saw cannot have been rewritten. The head is the deployment's own
statement; comparing heads across time (or across auditors) is what detects a
split view. Hardware-notary checkpoints remain a separate roadmap control. The signed head names the last record of the export it was made
for, so a head copied from another export is refused.

An auditor does not need an access key of their own: signed in to the console with a role
that reads the audit log (the built-in auditor role does), they open **Change history**,
download the signed bundle and choose **Download the verification key (audit.jwks.json)**
beside it.

On the command line the workflow is `trstctl-cli audit verification-keys` while connected,
followed by `trstctl-cli audit verify --artifact <saved-file> --audit-jwks
<pinned.jwks.json> --tsa-root <pinned-root.pem> --max-anchor-delay <duration>` in
the offline environment. The JWK flag is required for JWS and unnecessary for the
four record-stream shapes; the independently pinned TSA issuer root is required
for every anchored shape. See
[CLI: Verify audit exports offline](cli.md#verify-audit-exports-offline).

## Framework evidence packs

An auditor or operator with `audit:read` can export a framework pack
through the API or CLI:

```sh
trstctl-cli compliance evidence-pack soc2
curl -fsS -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  "$TRSTCTL_SERVER/api/v1/compliance/evidence-packs/soc2"
```

Use `pci-dss`, `hipaa`, `soc2`, `nist-800-53`, `nist-csf-2.0`, `fedramp`,
`cmmc-2.0`, `cnsa-2.0`, `fips-140`, `common-criteria`, `cabf-br`, `webtrust`,
`etsi`, `eidas`, or `nis2` as the framework path value. The JSON response
has seven stable fields:

| Field | Meaning |
| --- | --- |
| `format` | Wire marker: `trstctl.compliance.evidence-pack.v5`; v5 adds canonical crypto-readiness workflow/export evidence while retaining v4 AD CS posture/drift and v3 certificate custody. |
| `framework` | The normalized framework id used to build the report. |
| `signed_export` | A signed envelope whose manifest binds `tenant_id`, `generated_at`, the inclusive `evidence_window`, per-control verdicts/windows, exact evidence references, missing prerequisites, CBOM crypto posture, and operator-attestation gaps. |
| `public_key_der` | PKIX DER public key bytes for offline verification. |
| `custody` | Convenience copy of the tenant certificate-custody summary. The authoritative copy is `signed_export.manifest.custody`; offline verification must verify that manifest before trusting any count or row. |
| `adcs` | Convenience copy of the latest complete per-domain AD CS v2 observations and bounded semantic drift. The authoritative copy is `signed_export.manifest.adcs`; each row carries its immutable audit reference. |
| `crypto_readiness` | Convenience copy of the canonical ordered graph-readiness dataset, bound actions, evidence references, recommendations, coverage wording, and `dataset_digest`. The authoritative copy is `signed_export.manifest.crypto_readiness`. |

To check a saved pack offline, pin the evidence signing key first
(`trstctl-cli compliance report-signing-key`, or `GET
/api/v1/compliance/report-signing-key`, over an authenticated channel), then run
`trstctl-cli compliance evidence-pack verify --pack <file> --public-key <key>`.
It verifies the signature over the exact manifest inside `signed_export`,
compares every field the file shows beside it (`custody`, `adcs`,
`crypto_readiness`, `framework`) with that manifest, refuses any other field, and
prints the framework, tenant, window and control verdicts; `--manifest <file>`
writes the verified manifest. The evidence key signs the manifest bytes exactly
as they appear inside `signed_export`, so a verifier must not re-serialize the
manifest before checking it.

The shipped control plane binds a separate `compliance-evidence` key in the
isolated signer's persistent keystore. Its private key does not enter the control
plane, and restarting either process retains the same public verification key.
Back up the signer keystore and KEK together. Pin the public key through an
authenticated, independent channel before accepting an offline pack; the
`public_key_der` supplied alongside a pack identifies its signing key but is
not, by itself, an independent trust anchor. Packs made by older builds with
process-local governance keys keep their original verification key only in
copies saved before that process stopped; the new persistent key cannot
retroactively sign them.

The v4 manifest is derived from tenant-scoped facts, not static product
capability labels. An audit-event reference contains the immutable event ID,
tenant-local sequence, event type, observation time, and audit-chain digest;
current inventory references name the exact tenant graph object and snapshot
time. A control is `evidenced` only when every named prerequisite resolves in
the signed window. Missing, stale, malformed, or wrong-tenant input becomes an
explicit `gap` with `missing` prerequisites. The signature authenticates these
bounded claims; it does not prove that an external auditor agrees with their
sufficiency.

`adcs` includes the exact normalized templates, enrollment services, configured
IIS endpoint observations, CA restriction states, and rule findings that the
Posture console serves. Only v2 observations containing the service-evidence
field qualify; historical template-only v1 events stay audit history rather
than being presented as complete posture. Before signing, findings are
recomputed from the event facts. The latest complete observation per domain and
every source/run/relay-bound v2 drift event in the 90-day window carry event ID,
type, tenant-local sequence, chain digest, and observation time. The convenience
copy is for rendering; offline users verify `signed_export.manifest.adcs`.

`custody` counts every tenant certificate by origin, storage class, and
exportability. `recorded` means all required custody facts are present;
`unrecorded` includes both wholly empty and partially recorded legacy rows. Every
unrecorded row is listed under `unrecorded_certificates` with its certificate ID,
fingerprint, subject, and exact `missing_fields`. A total can therefore never hide
which certificate needs remediation. These bytes are inside the signed manifest:
changing a count, deleting a gap row, or changing a storage locus invalidates the
export signature.

The manifest also includes CBOM-derived post-quantum and quantum-vulnerable
counts. Its `crypto_readiness` member is built from the same graph rows and
event-projected actions served to API, CBOM/Posture, Risk, and CSV/NDJSON export;
matching `dataset_digest` values prove those consumers saw the same ordered facts.
It carries the discovery coverage limitation, so zero observed dependents cannot be
misread as safe. The report separates what trstctl can prove from what your organization must
still attest:

- `soc2` marks CC6 only with a current credential inventory, complete ownership,
  and a completed access-review campaign; CC7 requires policy-decision,
  credential-lifecycle, and monitoring/incident events; CC8 requires an active
  authored policy, an approved change with distinct approver evidence, and a
  credential-lifecycle event. Trust-services scope, management assertion, and
  the CPA examination remain operator/auditor work — not a certification claim.
- `nist-800-53`, `nist-csf-2.0`, `fedramp`, `cmmc-2.0`, `eidas`, and `nis2`
  bind audit evidence, NHI inventory, and posture (least-privilege,
  stale/orphaned, static-credential, CBOM) to framework controls, leaving
  system boundary, authorization packages, CUI scope, and assessor
  decisions as operator/auditor attestations.
- `fips-140` marks a runtime POST only when the active process reports an active
  FIPS module and a passed self-test. The signed build provenance, crypto-boundary
  artifact, NIST CMVP certificate, and approved deployment configuration remain
  gaps unless separately supplied as exact evidence. Tenant custody validation
  and approved-algorithm inventory are evaluated independently.
- `common-criteria` maps attributable active-policy, approved-change, and
  credential-lifecycle facts while keeping the security target, evaluated TOE
  boundary, lab report, certificate, and protection profile as explicit gaps.
- `cabf-br` requires exact profile decision, CA issuance/revocation, tenant
  custody, and authority-ceremony events; it leaves
  CP/CPS publication and independent public-trust audit as
  operator/external-auditor work.
- `webtrust` and `etsi` add broader CA-audit posture, keeping the WebTrust
  opinion and ETSI conformity assessment as external residuals — trstctl
  serves the evidence pack; it does not self-award the certification.

## Compliance inventory report and signed schedules

An auditor or operator with `audit:read` can read the served reporting
coverage:

```sh
trstctl-cli compliance inventory-report
curl -fsS -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  "$TRSTCTL_SERVER/api/v1/compliance/inventory-report"
```

The response is intentionally mechanical: framework ids, report types
(`framework_evidence_pack`, `inventory_snapshot`, `cbom_posture`,
`audit_summary`, `nhi_compliance_mapping`, `crypto_risk`, `customer_assurance`,
`lifecycle_evidence`, `access_evidence`, `rotation_evidence`,
`incident_response_evidence`, `qualification_evidence`), served routes, evidence
references, inventory counts, and the first page of tenant report schedules.

Before enabling a schedule, set `audit.archive_dir` (or
`TRSTCTL_AUDIT_ARCHIVE_DIR`) to a durable, mounted 0700 directory writable by
the control plane, or set `audit.archive_object_store` (or
`TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE`) with an [object store](configuration.md#object-store).
The licensed governance signer must be attached. Preview returns `ready=false`
with blockers if either prerequisite is absent; create and resume return 503.
In the directory, the `reports/` subtree holds the tenant-scoped signed
artifacts; in the object store each one is created once under the tenant's
prefix (`tenant/<tenant-id>/reports/<run>/<sha256>.json`), and the run records
that object as its reference, so a download reads exactly the bytes the run
pinned. Artifacts can include inventory and audit metadata. Back up the
directory with the event log and PostgreSQL, or apply the bucket's own
replication and retention; access, retention and erasure of report artifacts
remain operator responsibilities, and an event-log backup alone is not a report
backup.

An operator with `audit:write` first reviews the exact definition and then records it.
Review returns a tenant-bound SHA-256 fingerprint, normalized definition, later writes,
recovery steps, and verification steps. It appends no event, projects no row, generates
no report, resolves no credential, and calls no destination. Creation is a
tenant-scoped, idempotent event. The leader later archives a signed artifact
for each due edge. Unless the schedule names a `dispatch` (see the
[customer assurance report](#customer-assurance-report)), it sends no email,
webhook, or ticket:

```sh
cat > soc2-schedule.json <<'JSON'
{"framework":"soc2","name":"weekly-soc2-pack","report_type":"framework_evidence_pack","interval_seconds":604800,"delivery":"audit_export","recipient_ref":"weekly-soc2"}
JSON
trstctl-cli compliance report-schedules preview -f soc2-schedule.json
trstctl-cli --idempotency-key weekly-soc2 compliance report-schedules create -f soc2-schedule.json
trstctl-cli compliance report-schedules list
trstctl-cli compliance report-schedules runs SCHEDULE_ID
trstctl-cli compliance report-runs get RUN_ID
trstctl-cli compliance report-runs download RUN_ID > signed-report.json
```

`delivery` is `audit_export` only; any other value is rejected, so an
unserved email/webhook delivery can never look like a category met. Cadence is bounded
to one hour through 366 days, preventing a malformed definition from becoming a tight
unbounded loop. The console intentionally accepts whole days from one through 366;
API and CLI automation may use the finer one-hour minimum.
`recipient_ref` is an optional non-secret correlation label in the schedule;
it does not route the report or override `audit.archive_dir`.

**What a notice by mail holds.** A `dispatch` sends an announcement, not the report:
the schedule's name, the run, the report's SHA-256 and the path to download it from
with `audit:read`. Attachments are not sent. A downloaded run holds the signed
manifest, its signature and the public key; for an evidence pack the manifest holds
the framework's controls with their verdicts and references, the gaps left to the
operator, the certificate-custody and AD CS summaries and the crypto-readiness data
of the evidence window.

The worker checks due schedules every minute, bounds each sweep to 100
attempts and each tenant to five, and locks the exact due edge in PostgreSQL.
Each receipt is `queued`, `retrying`, `failed`, or `completed`; failures retry
with bounded backoff and stop after five attempts. A completed receipt pins
the signed artifact's SHA-256 digest. The download returns the exact signed
bytes. Verify its embedded signature and compare the file's SHA-256 to
`artifact_digest` in the run receipt. Run reads need `audit:read`; a failed
run can be requeued with `audit:write`:

If the receipt says `signer_unavailable`, restore the isolated signer and
confirm the control-plane health endpoint before requeuing. Other failure
codes require checking signer and private archive health for the named code;
requeue only after the dependency is healthy, then verify the signed download.
The run ID and due edge stay the same across requeue, and its retry generation
advances so an operator can distinguish recovery from the original attempts.

```sh
trstctl-cli --idempotency-key retry-soc2-run-1 compliance report-runs requeue RUN_ID
```

### Report retention and legal holds

Signed reports are kept until removed. The report retention is part of Enterprise
audit compliance; it goes on after a license ends, and without any license it
removes nothing. Setting `audit.report_retention` (or
`TRSTCTL_AUDIT_REPORT_RETENTION`, a Go duration of at least `1h`, such as
`2160h`) turns on the report retention: on each scheduler sweep, every completed
run older than the window that no person holds has its removal queued, at most
100 per sweep. The outbox removes the report where the run's reference says, the
archive directory or the object store, then reads the archive; only when the
report is gone does the run record `artifact_expired_at`. From then on the run
receipt and its SHA-256 remain and the download answers `410 Gone`. A removal the
object store refuses, or acknowledges without applying, retries with backoff and
the run stays unexpired. While it fails, the run says why in
`artifact_removal_failure`: `reason` is `refused` (the archive refused the delete),
`kept` (it acknowledged the delete but still has the report), `unconfirmed` (it
could not be read to confirm the report is gone), `timeout` or `failed`, with the
`attempts` so far, whether it is still `retrying` and its `next_attempt_at`. The
console's signed runs show the same. The outbox keeps only that reason, never the
archive's own error text, which the log carries.

On a bucket that keeps versions (versioning is on whenever the bucket has S3 Object
Lock), a plain delete only adds a delete marker and leaves the report's version in
the bucket. The retention therefore lists the report's versions, deletes each one
and then the delete markers earlier deletes left, and records the run expired only
when the bucket lists no version of the report. The archive's credentials need
`s3:ListBucketVersions` and `s3:DeleteObjectVersion` on the bucket for this; without
them the removal fails, retries, and the run stays unexpired. A store that does not
implement version listing keeps no versions, and the retention deletes the report as
before. Runs an earlier release recorded expired on such a bucket may still have a
noncurrent version there; a lifecycle rule that expires noncurrent versions removes
it.

A legal hold keeps one completed report past the window. Placing it needs
`audit:write` and a reason (1 to 512 characters); the run shows who placed it,
when and why. A hold also cancels a removal that was already queued. Releasing
it returns the run to the retention, which removes the report on its next sweep
if the run is past the window:

```sh
cat > hold.json <<'JSON'
{"reason":"litigation hold 2026-117"}
JSON
trstctl-cli --idempotency-key hold-soc2-run-1 compliance report-runs legal-hold RUN_ID -f hold.json
trstctl-cli --idempotency-key release-soc2-run-1 compliance report-runs release-hold RUN_ID --force
```

A hold placed while that run's removal is in progress is refused with a retry,
never recorded after the report is gone. Holds, removal requests and removals are
events, so a projection rebuild reaches the same state, and it queues no removal a
second time for a request it projected before (A237L4-L1). The full backup skips
reports the retention already removed.

When the archive object store writes under S3 Object Lock
(`object_store.object_lock_mode` and `object_lock_retention`), the retention reads
the lock of every version of a report before removing any. Deleting would fail or
only hide the locked version, so a report the lock protects is left in place: the
run records `artifact_removal_deferred_until` (the retention's end, or a day later
under a legal hold on the object), the console says so, and the retention removes the
report once that time has passed and the lock no longer protects it.

On such an archive a report legal hold also places an S3 legal hold on the report's
object, recorded in the same event: the run shows that storage hold as pending until
the outbox has set it in the bucket and read it back, then applied, and releasing the
report's hold clears it the same way. Any other archive object under the tenant's
prefix, such as an audit archive segment, can be held on its own (`audit:write`):

```sh
cat > hold.json <<'JSON'
{"object":"tenant/TENANT_ID/audit/audit-12345.jws","reason":"litigation hold 2026-208"}
JSON
trstctl-cli --idempotency-key hold-segment-1 archives legal-holds place -f hold.json
trstctl-cli archives legal-holds list
trstctl-cli --idempotency-key release-segment-1 archives legal-holds release HOLD_ID --force
```

The console lists these holds under **Audit** > **Signatures and export** > **Archive
legal holds**, reviews a hold before placing it, and asks again before a release.

A hold reads failed, with the reason, when the bucket does not have Object Lock or
the object is gone; a bucket that acknowledges a hold without applying it leaves the
hold pending while the outbox retries.

A failed release does not prove the bucket hold is off. Fix the reported bucket
problem, then request release again with a **new** idempotency key; it creates a
new outbox command and keeps the earlier attempt's evidence. Wait for `released`,
which means clear-bucket readback or a fresh read proving that exact object absent.
A failed older hold cannot clear an object protected by a different active hold.

For a report-linked storage hold, release the report's hold first. If the storage
release fails, find its ID with `archives legal-holds list` (the row names its
`report_run_id`), then retry that storage release:

```sh
trstctl-cli --idempotency-key release-segment-retry-2 archives legal-holds release HOLD_ID --force
```

The storage route refuses direct release while the report remains held. Once the
report hold is released, its failed storage operation can use this recovery path.

Recovery preserves evidence instead of erasing history:

```sh
trstctl-cli --idempotency-key pause-weekly-soc2 \
  compliance report-schedules pause SCHEDULE_ID
trstctl-cli --idempotency-key resume-weekly-soc2 \
  compliance report-schedules resume SCHEDULE_ID
```

Pause writes a new immutable configuration event with `enabled=false`; it does not
delete the definition or prior evidence. Resume writes `enabled=true` and calculates a
fresh full interval. Read the schedule list and inventory report after either action to
verify both the exact row and the aggregate enabled-schedule count.
The console marks an enabled schedule **Overdue** when the server's latest inventory
report was generated after its `next_run_at`. This is a missed deadline signal;
open **Signed runs** for the receipt and artifact. A completed receipt means
the signed artifact is archived locally, not delivered to a third party.

## Customer assurance report

The customer assurance report (`customer_assurance`) is one tenant's account of
its credentials over a period, in plain sentences and in the tenant's
white-label brand, for a Provider (or the tenant's own team) to hand to the
customer. It covers:

- **Inventory and ownership**: active certificates, how many have a named
  owner (coverage is rounded down), cryptographic assets and discovery
  inventory records, and up to ten unowned certificates, soonest expiry first.
- **Expiring, renewed and failed credentials**: certificates that expire within
  30 days (the ten soonest, with owners), expired certificates still active,
  certificates renewed, added and revoked in the period, and the renewal runs
  and connector deliveries that failed in it (the ten newest, with reasons).
- **Verification**: deliveries verified in the period; the latest observation
  of each endpoint from each vantage (serving the expected certificate, a
  different one, or not reached); and, for the credentials whose lifecycle
  changed in the period (at most 50), how many were seen served from outside
  the product's own record, are known only from that record, or were not
  verified, read from their [assurance records](features/discovery-and-inventory.md).
- **Incidents**: credential-compromise and issuer-compromise runs open or
  updated in the period, each with its signed evidence bundle. A bundle over
  64 KiB is named by its SHA-256 digest instead.
- **Changes**: every figure compared with the previous report.
- **Limits**: what the report does not establish.

The report carries a short summary in sentences and a self-contained HTML
rendering: styles inline, the logo embedded, nothing fetched. The rendering
uses the tenant's brand: its product name, its logo when that is a PNG, JPEG,
GIF or WebP data URI of at most 256 KiB (SVG is never embedded), its
`token_overrides.accent` color when that is `#rgb` or `#rrggbb`, and its email
footer. It never names trstctl. A tenant without a white-label brand gets the
built-in one. Machine-readable format identifiers keep their schema names.

On demand, an operator with `audit:read` reads the report for the days ending
now (1 to 366, default 30), compared with the newest completed scheduled one:

```sh
trstctl-cli reports assurance --days 30
```

The console offers the same report under **Audit** > **Reports on demand**: choose the
report, read it in the page, and save it as JSON or as the self-contained HTML (the
console never renders that HTML itself).

Scheduled, each run covers the interval before its due edge and is compared
with the schedule's previous completed run, which is read back from the
archive and verified first. Add `dispatch` to announce each completed run on
the tenant's notification channels or in a ServiceNow ticket; the notice names
the run, its SHA-256 and its download route, never the report body:

```sh
cat > assurance-schedule.json <<'JSON'
{"framework":"soc2","name":"monthly-assurance","report_type":"customer_assurance","interval_seconds":2592000,"delivery":"audit_export","dispatch":{"channels":["webhook"]}}
JSON
trstctl-cli --idempotency-key monthly-assurance compliance report-schedules create -f assurance-schedule.json
```

### Verify a saved report offline

Every scheduled run is signed by the governance report key. Pin that key once,
compare its `sha256` with the Provider or operator over a channel of your own,
then verify any saved run on a machine with no access to the server:

```sh
trstctl-cli compliance report-signing-key | jq -r .public_key_pem > report-signing-key.pem
trstctl-cli compliance report-runs download RUN_ID > signed-report.json
trstctl-cli compliance report-runs verify --report signed-report.json \
  --public-key report-signing-key.pem --html assurance-report.html
```

The console's **Policy** page has the same two steps beside each schedule's signed
runs: **Download signing key** saves the PEM and shows its `sha256`, and **Run now**
(`audit:write`) makes an enabled schedule due immediately after a confirmation.

The verifier checks the signature over the run's manifest with the pinned key
(the key inside the file is never trusted) and that the manifest binds a
complete run. It works for every scheduled report type. For a customer
assurance report it also checks the HTML rendering against its digest, and only
then does `--html` write the rendering out.

A Provider schedules a customer's report through a
[tenant template](editions.md#provider-tenant-templates)'s report schedules,
reads the customer's signed runs with the signing key, and downloads a run to
share; see [Provider customer assurance reports](editions.md#provider-customer-assurance-reports).

## Evidence report templates

Five scheduled report types turn one window of the tenant's event log into
signed evidence an auditor can check offline:

| Report type | What it counts | Current state it reads |
|---|---|---|
| `lifecycle_evidence` | certificates issued, renewed, renewal problems, deployed and verified at the endpoint, revoked, retired or superseded, recorded from outside trstctl, key compromise | certificates, expiring within 30 days, without an owner; identities by status |
| `access_evidence` | members, roles, API tokens, access-change requests, agent access bundles and runs, privileged sessions, provider access | members by status, active API tokens, privileged sessions by status |
| `rotation_evidence` | certificate renewals, secret rotations and schedule runs, key rotations (tenant key domain, deployment KEK, CA, OCSP responder, break-glass, attester trust, SCEP challenge), lease renewals | rotation schedules enabled and overdue, last-run outcomes |
| `incident_response_evidence` | incidents, incident executions, fleet reissuance, key compromise effects, CA revocations, decoys, rogue certificates, break-glass | incident executions by status |
| `qualification_evidence` | rehearsals, restore drills, endpoint recovery checks, revocation health, CA ceremonies, post-quantum pilots, certificate transparency | rehearsal scenarios, runs and their verdicts |

The lifecycle report counts a certificate issued by this installation under **issued**.
Its ordinary inventory entry also carries its issuance origin. The **recorded from
outside trstctl** count requires an event identifying discovery or an import. A legacy
entry with an unknown origin contributes no external observation.

Each report names the event types it read (`scope`), counts each section's
events by type, tallies outcomes, and lists up to 25 subject IDs per section,
with `truncated` set when there were more. It never carries an event body: an
outcome is kept only as one closed lowercase word (`completed`, `rolled_back`)
and a subject only as a UUID, so a name, an email address, free text, a
certificate, a token or a secret has no field to travel in. People appear as
counts and IDs; the audit log names them.

The incident response report is the exception, because it answers who did what
and how long each site was exposed. It also lists:

- **incidents** and what each one covers, under the incidents section;
- **exposure**: one row per checked site, with its identity and destination. A
  site counts from the moment the compromise was declared, by whichever came
  first: an incident that a person opened, the start of a replacement run, or
  the revocation of its certificate or CA. It counts until a check saw another
  certificate. A site that was taken back adds up its times;
- **decisions**: each act of a person (open, approve, start, stop, go on, take
  back, revoke, remove trust, emergency certificate) with their name and the
  time.

Because this report names people, keep its archive as closely as your audit
exports. A signed run cannot be edited when a person is erased later.

Every report says what it could not observe in `unobserved`: the window's
edges, one line per section that recorded nothing in the window, and what the
product cannot see — for example, certificates issued outside trstctl until
discovery records them, credential use outside trstctl, a rotated secret's
adoption where no consumer acknowledged it, incidents handled elsewhere, and
read-only qualification checks, which record nothing.

A scheduled run covers the period that ends at its due edge, is signed like
every scheduled report, and verifies offline as above. To review a template
before scheduling it, render it unsigned over any window of up to 92 days:

```sh
trstctl-cli reports evidence access_evidence --from 2026-10-01T00:00:00Z --through 2026-11-01T00:00:00Z
```

**Audit** > **Reports on demand** renders the same unsigned report for a first and last
day (UTC, at most 92 days) and saves it as JSON. The cryptographic risk report is there
too, with a CSV download.

## What the operator must still do

trstctl enables the controls below; you operate them:

- **Custody and back up the signer key store plus its KEK.** The purpose-bound
  `audit-export` and separate `compliance-evidence` private keys live only there.
  `TRSTCTL_AUDIT_SIGNING_KEY_FILE`
  is a one-time legacy migration path, not live custody. Losing the sealed store
  or KEK means past bundles still verify but you cannot produce new ones under
  the same key; rotating it changes the verification key your auditor pins.
- Distribute the verification (public) key to auditors out of band.
- Connect report schedules to your evidence operations. A schedule's
  `dispatch` announces each completed run on notification channels or in a
  ServiceNow ticket, never with the report body; external WORM storage of the
  artifacts remains operator-run.
- Set a retention policy. By default the served audit view is retained
  indefinitely; setting `TRSTCTL_AUDIT_RETENTION` (e.g. `8760h`) with an
  archive target (`TRSTCTL_AUDIT_ARCHIVE_DIR` or
  `TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE`) makes a background worker enforce its
  logical query floor while preserving the AN-2 source envelopes: see
  [Audit retention and archive lifecycle](#audit-retention-and-archive-lifecycle)
  below. WORM retention on the archive is opt-in: set
  `object_store.object_lock_mode` and `object_lock_retention` and every archive
  object trstctl writes carries S3 Object Lock retention (the bucket needs
  Object Lock enabled; the doctor's OBJ-LOCK checks it), or use a WORM-backed
  archive directory. Scheduled reports follow
  `audit.report_retention` and legal holds instead: see
  [Report retention and legal holds](#report-retention-and-legal-holds).
- Schedule periodic signed exports to anchor the log over time (above).
- Handle privacy-erasure residue in old evidence. A served subject erasure
  activates a signed, sequence-preserving replacement history generation with
  matching subject bytes replaced by an erasure placeholder, then securely
  scrubs the superseded generation. Signed archives from before the erasure are
  historical artifacts outside that rewrite — process them under your WORM,
  legal-hold, or cryptographic-shredding policy, then record archive-erasure attestations
  through
  `POST /api/v1/privacy/archive-erasure-attestations`.
  `GET /api/v1/privacy/archive-erasure-attestations` returns the tenant
  evidence ledger for review.
- Run the rest of the program: access reviews, change management, incident
  response, vendor management, and framework-specific evidence your
  auditor requires.

Unlicensed exports report `anchor.kind=""` with detail
`anchoring requires an Enterprise license`. A licensed export whose configured
TSA fails instead reports that the timestamp authority did not answer. Both keep
the ordinary signed history export available and visibly unanchored.

## Anchoring, retention and signed schedules

<!-- edition-ledger:begin paid-audit_compliance -->
> **Needs an Enterprise license:** audit anchoring, retention and compliance packaging (`audit_compliance`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, schedules that are running, anchoring, retention and legal holds go on, but no schedule is added or resumed and no run is queued again.
<!-- edition-ledger:end paid-audit_compliance -->

The audit log, its signed export, offline verification, the on-demand reports and legal holds are
free. The sections below say which part needs the license.

## Audit retention and archive lifecycle

When Enterprise audit compliance is licensed, `TRSTCTL_AUDIT_RETENTION` is set,
and an archive target is configured (`TRSTCTL_AUDIT_ARCHIVE_DIR`, or
`TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE` with an object store), a bounded background
worker (per tenant, hourly) enforces the served audit-view policy in four
ordered steps:

1. Sign and verify. Records older than the window are signed as a
   self-contained, offline-verifiable bundle, verifiable with the audit
   verification key like a live export, and the worker verifies it —
   recovers it and checks the hash chain — before writing it anywhere.
2. Archive and read back. The bundle is written to
   `ARCHIVE_DIR/<tenant>/audit-<sequence>.jws` (`0600`), or created once in the
   object store under the tenant's prefix as
   `tenant/<tenant-id>/audit/audit-<sequence>.jws` with its SHA-256. The worker
   reads back what was stored and checks it is the verified segment before
   advancing any served boundary; a failed write or read-back aborts the run
   and the visible view is unchanged. If a crash interrupted an earlier
   attempt after its write, the object store already holds that attempt's
   segment: the worker accepts it only if it verifies and covers exactly the
   same records, and refuses anything else.
3. Record a replayable checkpoint. An `audit.archived` v2 event carries
   the global event boundary, cumulative tenant record count, chain head,
   archive locator, and an explicit retained-source assertion. Replaying
   it reconstructs the tenant-scoped, RLS-protected `audit_checkpoints`
   receiver after PostgreSQL loss.
4. Retire from the served view. The checkpoint becomes the visible
   suffix's chain anchor. Query and export omit the archived prefix, while
   every underlying AN-2 event envelope stays in JetStream for projection
   rebuild, disaster recovery, and authorized privacy rewrite. Each run
   increments
   `trstctl_audit_records_archived_total`,
   `trstctl_audit_source_records_retained_total`, and
   `trstctl_audit_retention_runs_total` on `/metrics`.

A tenant downloads its own archived segments without a custodian, and without
a license: archive download is a core audit right. With `audit:archive.read`
(held by the built-in admin and auditor roles; a custom role or a scoped token
can grant it), `GET /api/v1/audit/archives` lists the
segments by opaque ID, record range, chain head and archive time, and `GET
/api/v1/audit/archives/{id}` returns one segment's exact signed bytes
(`?format=jws` for the raw JWS; `trstctl-cli audit archives list|get`). A
segment that directly follows a legacy segment, whose event the log does not
give a start, lists the first record its own verified bundle holds (A234-L2);
only one whose bundle cannot be read and verified lists `first_record` 0. The server
finds a segment only through the tenant's own `audit.archived` event, rebuilds
its location from the configured archive, the tenant and the record count, and
verifies the bytes as that tenant's signed retention segment; anything else is
refused (404 for another tenant's or an unknown ID, 409 when the stored bytes
are missing, moved or do not verify). An `audit.archive.downloaded` event with
the segment ID, digest and record range is appended before the bytes leave, and
downloads are limited to six a minute per caller and thirty a minute per tenant (A234-L3). Verify a download offline
with `trstctl-cli audit verify --artifact segment.jws --format retention-jws
--audit-jwks audit.jwks.json --expected-tenant <tenant-id>`.

The worker splits a large overdue prefix into bounded, contiguous signed
segments below the isolated signer's message limit and drains the backlog in
the same sweep. It does not increase the signing service's transport limit.
Each archived segment chains onto the previous one. The complete event log
remains the AN-2 rebuild source; the signed bundles are independently
verifiable cold evidence, not a substitute event stream. At backup, restore,
and rebuild, trstctl verifies that every logical checkpoint still has its
complete tenant source prefix and fails before mutation if a legacy or
externally damaged source has gaps. Archiving to immutable/WORM storage
remains the operator's responsibility.

Historical administrative audit scopes that predate UUID tenant IDs retain
their original scope in the signed event and checkpoint. A deterministic,
separate UUID partitions their checkpoint rows under PostgreSQL RLS; it does
not merge them with customer or current Provider audit history. Backup and
rebuild use the preserved original scope to verify the retained event source.

## Framework mapping — *enables* vs. operator responsibility

This maps the controls trstctl's audit/identity subsystems help satisfy. It
is not an attestation; an assessor decides whether your overall program
meets each control.

| Framework | Controls trstctl's audit trail helps with | Still the operator's |
| --- | --- | --- |
| SOC 2 | CC6 (NHI logical access), CC7.2/7.3 (security event logging/investigation), CC8.1 (change tracking) — *tenant RBAC, NHI posture, attributable event trail, signed evidence* | Trust-services scope, management assertion, effectiveness sampling, subservice carve-outs, the independent CPA SOC 2 examination |
| ISO 27001 | A.8.15/8.16 (logging, monitoring), A.5.28 (evidence collection) — *event capture + exportable evidence* | Log review cadence, retention schedule, ISMS scope and operation |
| PCI DSS v4 | Req. 10 (log and monitor access) — *who/what/when trail*; 10.5 — *enforced served-view retention: archive → verify → checkpoint, when configured* | 10.5 the chosen window (≥12 months) + WORM archive storage + 3 available copies, daily review, FIM, key custody |
| HIPAA | §164.312(b) audit controls — *recording and examining activity* | §164.308 review procedures, retention (6 years), BAAs |
| FedRAMP / NIST 800-53 | AU-2/3 (event content), AU-9 (audit-info protection, via chain + signed export), AU-11 (served-view retention — *enforced archive + checkpoint when configured*), AU-12 (generation) | AU-6 review, AU-11 retention schedule + WORM storage, AU-9 storage hardening (WORM), FIPS-validated crypto (a build caveat) |
| NIST CSF 2.0 | Govern/Identify/Protect/Detect evidence mappings from NHI inventory, entitlement posture, credential posture, CBOM, and signed audit events | Organizational profile, risk appetite, target profile, and governance acceptance |
| CMMC 2.0 | AC/IA/AU/CM evidence mappings for NHI access, authenticator lifecycle, configuration accountability, and audit trail | CUI boundary, assessment level, assessor package, and organization policy evidence |
| eIDAS | Trust-service security, certificate lifecycle, issuer/subject evidence, and audit evidence mappings | Qualified trust-service status, supervisory notification, and conformity assessment |
| NIS2 | Article 21 risk-management and Article 23 incident-evidence support from NHI posture and audit events | Entity scope, national transposition obligations, management-body accountability, and legal notification process |
| FIPS 140 | FIPS-capable build artifact gate, `--fips` fail-closed POST, `crypto.fips.module_active` posture, single crypto boundary | NIST CMVP certificate for the deployed module, approved FIPS configuration, validation scope |
| Common Criteria | TOE evidence for API, signer, tenant isolation, RBAC, tamper-evident audit, crypto boundary, and release/change evidence | Protection profile, security target approval, external lab evaluation report, certificate, evaluated configuration guide |
| WebTrust for CAs | CA lifecycle event evidence, signer isolation, HSM-capable key-management posture, revocation/profile decision trail | CP/CPS publication, CA/Browser Forum policy program, independent WebTrust practitioner opinion |
| ETSI EN 319 411 | CA operations evidence, key-management posture, audit/profile/revocation trail | External conformity assessment, qualified trust-service status if claimed, subscriber and registration-authority procedures |

**Defensible today:** an attributable, tamper-evident, event-sourced audit
trail with signed, offline-verifiable evidence export, multi-tenant
isolation, and enforced logical retention (archive → verify → replayable
checkpoint → served-view retirement) when a window and an archive directory
are configured, while retaining the complete AN-2 rebuild source.
**Explicitly not claimed:** that trstctl is "compliant" or "certified" with
any framework, that FIPS-validated cryptography is in the *default* build
(it is a FIPS-*capable* opt-in via `make fips-build` / `--fips`; the trstctl product's own NIST CMVP certificate is a separate, external process — see
[FIPS cryptography](#fips-cryptography-a-fips-capable-build-path)),
that trstctl has a Common Criteria certificate or evaluated configuration by
itself,
or that your archive storage is WORM-hardened (that is yours to provide).

## FIPS cryptography: a FIPS-capable build path

trstctl ships a FIPS-capable build path. Building with the Go FIPS 140-3
Cryptographic Module enabled routes Go standard-library cryptography through
that module. CIRCL post-quantum algorithms and external HSM/KMS operations
remain separate validation boundaries:

```sh
make fips-build      # builds bin/<binary>-fips with GOFIPS140=v1.0.0
make fips-image      # builds trstctl:<version>-fips with the same pinned selector
```

For a licensed deployment, pass the vendor **public** license key to the image
build as `LICENSE_KEYS_B64`; keep the private license-signing key outside the
build context. The partner lab accepts `TRSTCTL_LAB_GOFIPS140=v1.0.0` with its
licensed Compose overlay to build the same module into both the control plane
and isolated signer. Set `TRSTCTL_LAB_FIPS_REQUIRED=1` there, or set
`TRSTCTL_FIPS=1` for both processes in another deployment, to make each process
fail closed if its own module is inactive. Both binaries also accept `--fips`.
The Helm chart's `fips.required=true` passes that requirement to both processes
in sidecar and isolated signer topologies when a FIPS-capable image is pinned.
Build the image for
the target architecture and verify its `GET /api/v1/editions` posture in the
running deployment; a local native binary does not establish image posture.

`make fips-build` and `make fips-image` set the pinned regulated selector
`GOFIPS140=v1.0.0` (the toolchain rejects `GOFIPS140=on`; the valid values are
`off|latest|inprocess|certified|vX.Y.Z`). The native target builds every
shipped Go binary and verifies the control plane has the module active —
`bin/trstctl-fips --check-config` reports `crypto.fips.module_active: true`,
and the build fails if it does not. The image build checks the control plane's
active-module posture and the matching Go module build setting in the control
plane, isolated signer, agent, and operator. The `internal/crypto` boundary
keeps Go-backed signature, hash, and AEAD operations on that module; the
algorithm and external-provider fences below still apply. A CI
job (`fips-capable build (GOFIPS140)`) builds and verifies this on every
change. The same module can also be turned on at runtime for a standard
build via `GODEBUG=fips140=on`. `GOFIPS140=latest` remains an explicit
compatibility-test override, not the regulated evidence selector.

The served platform posture is visible on `GET /api/v1/editions` and the
web console's **Platform** page. The response includes the live POST
booleans (`module_active`, `required`, `self_test_passed`) plus the FIPS
path details: `standard: FIPS 140-3`, `module: Go Cryptographic Module`,
`build_target: make fips-build`, `ci_gate: fips-capable build (GOFIPS140)`,
the `internal/crypto` boundary, and the external product-certification
residual.

The same response includes a `regulated_deployment_profile`:

- `go_fips_module_selector: v1.0.0` pins the regulated build selector.
- `approved_algorithms` lists the approved-mode set: ECDSA with SHA-2, RSA
  with PSS/PKCS#1 v1.5 and SHA-2, AES-256-GCM, SHA-2 digests, and ML-KEM-768
  and ML-KEM-1024.
- `non_fips_fences` keeps CIRCL PQC paths (ML-DSA, ML-KEM-512, SLH-DSA),
  Ed25519, and hybrid TLS/key profiles out of approved-mode FIPS claims
  unless routed through a separately validated module. ML-KEM-768 and
  ML-KEM-1024 run inside the Go module and are listed under
  `approved_algorithms`.
- `hsm_kms_validation_certificates` records the certificate references an
  auditor needs per external key-custody boundary: the Go module, AWS
  KMS/CloudHSM, Azure Managed HSM, Google Cloud KMS/Cloud HSM, and PKCS#11
  HSM. These are operator-attached records, not invented by trstctl.
- `operator_required_artifacts` names the remaining evidence: module
  certificate reference, approved configuration, external HSM/KMS
  certificates, signed evidence-pack export, and release manifest.

Enterprise governance packages and signs the same profile from
`GET /api/v1/compliance/evidence-packs/fips-140`: an offline-verifiable
pack proving the trstctl artifact and tenant posture, while still leaving
the product CMVP certificate, deployment-approved configuration, and
external module certificates as operator/lab artifacts.

**Power-on self-test, fail-closed.** A FIPS deployment runs the control plane
and signer with `--fips` (or `TRSTCTL_FIPS=1` on both). At startup, before either
process loads key material or serves
any request, trstctl runs a cryptographic power-on self-test (POST): a
known-answer sign/verify/reject round-trip through the boundary, plus —
under `--fips` — an assertion that the FIPS module is active. If FIPS is
required but the module is not active (a non-FIPS build run with `--fips`),
the binary fails closed and refuses to start, so a regulated deployment can
never silently fall back to an unvalidated module.

**What this is, precisely — and the external residual.** This is
FIPS-*capable*: it uses the Go Cryptographic Module, which carries a CMVP
validation. The trstctl product's own NIST CMVP certificate is a separate, external process (a lab evaluation and certificate issuance) that software
cannot perform; it is the one residual that the build path itself cannot
close. Two further boundaries the build cannot erase:

- The post-quantum schemes (ML-DSA/ML-KEM/SLH-DSA) come from Cloudflare's
  CIRCL, outside the FIPS module's boundary, so a FIPS-required deployment
  should not rely on them for validated operation.
- A key custodied in an external HSM/KMS is validated by that device's
  certificate, not this module.

Alongside the build path, trstctl delivers a BYOK/HSM key lifecycle
(generate-or-import → rotate → revoke → zeroize) for CA/issuing keys and the
secrets KEK — each step recorded as an event and the key material held in
locked, zeroizable memory, with HSM/KMS-resident keys retired through the
provider (disable + scheduled deletion) so the private key never leaves the
device. See [Key custody](limitations.md#ca-key-custody) and
[Configuration → Audit](configuration.md#audit) for the settings referenced
here.
