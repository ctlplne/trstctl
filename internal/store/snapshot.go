// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// This file holds the read-model snapshot persistence (SPINE-007 / EXC-SCALE-01).
// A snapshot is a per-tenant capture of the event-sourced read model together with
// the global event-stream offset it covers, so a cold boot or disaster restore can
// rehydrate the read model from the latest snapshot and replay ONLY the tail after
// it — turning startup from O(lifetime events) into O(events since the snapshot).
//
// The event log remains the source of truth (AN-2): a snapshot is purely an
// optimization, fully reconstructible by a Rebuild() from sequence 0, and a corrupt,
// missing, or unreadable snapshot is ignored in favor of a full replay. Nothing
// answers a query from a snapshot; the relational read model does. The snapshot only
// seeds that read model faster on boot.
//
// The capture and restore are schema-driven, not entity-typed: each read-model table
// is dumped with to_jsonb(row) and restored with jsonb_populate_recordset against the
// table's own row type, so every column (text[], timestamptz, jsonb, derived status
// columns like certificates.status/replaces_id) round-trips faithfully. This is why a
// snapshot reproduces the EXACT read model, including statuses that come from later
// events (revoked/superseded), without re-deriving them.

// SnapshotFormatVersion is the on-disk shape of a read-model snapshot payload
// (SPINE-007). It is stored on every snapshot row; a snapshot whose version the
// running code does not understand is ignored on restore (falling back to a full
// rebuild), so the blob shape can evolve without silently mis-decoding an old one.
// Bumped to 11 when the upstream authorization read model joined the snapshot
// set (epic B7). The bump is not cosmetic: a version-10 snapshot was taken
// before that table existed, so its covered offset already skips every
// observation event. Restoring it and resuming from that offset would leave the
// table permanently empty while the boot considered itself caught up — and an
// empty staleness surface reads as "nothing is stale", the one conclusion it
// must never invite falsely.
// Bumped to 12 when the endpoint verification read model joined the snapshot
// set (epic D2). A version-11 snapshot predates that table, so its covered
// offset already skips every verification observation; restoring one and
// resuming would leave the estate showing no verification state at all while
// boot considered itself caught up — and "no divergences recorded" reads as
// "nothing is wrong".
// Bumped to 13 when EIGHT tables that were truncated by restore but never
// reloaded joined the snapshot set: tenant_members, ca_authorities,
// agent_cert_revocations, and the I2/I3/I5/A5 projections. A v12 snapshot's
// payload carries none of them, so restoring one would empty all eight while
// the covered offset skipped their history. The class is now closed by
// TestEveryTruncatedReadModelTableIsRestoredBySnapshots rather than by
// remembering to update two lists.
// Bumped to 14 when the I5 MDM poll schedule joined the read model and the
// snapshot set together — the pairing the class-closing test now enforces.
// Bumped to 15 when the I3 ticket intake schedule did the same, 16 for the B6
// edge delegation projections, and 17 for the F4 AD CS database summary.
// Bumped to 18 when I4 enrollment diagnostics and their bounded event-id
// deduplication window became tenant-scoped read-model projections. A v17
// snapshot has neither table, so resuming after its covered sequence would
// otherwise turn "not restored" into the reassuring-looking empty state.
// Bumped to 19 when discovery findings gained recorded_ids. A v18 snapshot has
// no legacy-ID aliases; restoring it and skipping its covered history would make
// a later discovery.finding.triage_changed event unable to resolve the historical
// payload ID after AUD-96 canonicalized a duplicated natural key.
// Bumped to 20 when AUD-97 added tenant-visible outbox reconciliation conflict
// incidents. A v19 snapshot predates that projection, so resuming after its
// covered sequence would hide a quarantined receiver command from operators.
// Bumped to 21 for the single AUD-77/AUD-109 artifact. AUD-77 replaced standing
// approval tuples with event-sourced exact requests/decisions; AUD-109 added an
// immutable tenant+target order to secret-sync jobs. A v20 snapshot has neither
// the approval projections nor target_order, so accepting it would erase reviewer
// authority or make same-target receiver replay order unknowable.
// Bumped to 22 when snapshot capture became an all-tenant generation. Every row
// now carries the exact capture ID, projection head, tenant count, and digest of
// the sorted tenant IDs. A v21 row cannot prove that a privacy-erased tenant's row
// was not deleted while another tenant's positive offset survived, so it is never
// allowed to move a cold restore above sequence zero.
// Bumped to 23 when AD CS template posture became a real immutable-event
// projection. A v22 snapshot cannot carry that table and therefore must not skip
// the inventory observation events that rebuild it.
// Bumped to 24 when relay-verified CRL/OCSP endpoint health joined the immutable
// event read model. A v23 snapshot would skip those retained observations while
// restoring an empty, falsely reassuring health view.
// Bumped to 25 when executable CA migration aggregates joined the event read
// model. A v24 payload cannot restore a paused or partially verified run and
// must not skip its retained state transitions.
// Bumped to 26 when event-derived ownership-readiness exceptions joined the
// read model. A v25 payload cannot carry temporary deployment authority and
// must not skip its grant/revocation events.
// Bumped to 27 when AD CS enrollment-service posture joined the read model.
// Bumped to 28 when signed agent revocation-cache posture joined the agents
// projection. A v27 payload has the agent row but none of its signed cache
// evidence, so resuming after its covered sequence would show an empty cache
// surface even though the retained heartbeat observation was already skipped.
// Bumped to 29 when bounded CMDB sweep checkpoints and their minimal CI source
// inventory joined the read model. A v28 payload cannot resume the exact page
// or safely detect a later source deletion, so it must replay those events.
// Bumped to 30 when ticket intake gained durable provider-specific sweep
// checkpoints. A v29 payload can restore the schedule but not the exact
// ServiceNow keyset or Jira continuation token, so accepting one could restart
// page one while the projection head skips the page events that moved it.
// Bumped to 31 when exact enrollment-diagnostic operation refs and their
// prove-fixed endpoint links joined the read model. A v30 payload would advance
// past those events while restoring only the older protocol/step/cause rows.
// Bumped to 32 when AUD-52 added event-derived standing audit destinations and
// exact delivery receipts. A v31 payload cannot restore their cursor or retry
// evidence and therefore must replay the retained audit.feed.* events.
// Bumped to 33 when asset-specific ownership assignments joined the event
// read model. A v32 payload cannot restore the effective owner override and
// therefore must replay retained ownership.assigned decisions.
// Bumped to 34 when automatic notification-routing scopes joined recovery.
// A v33 payload carries no routing-policy table, so accepting it could skip the
// policy events and silently turn a configured alert path into no route.
// Bumped to 35 when declared discovery segments moved from independent backup
// state into the event-derived read model and gained their last-event ordering
// fields. A v34 payload has no segment rows, so restoring it above sequence zero
// would turn a declared blind-spot denominator into a reassuring empty page.
// Bumped to 36 when original broker issuance facts joined the certificate row.
// Older snapshots lack these facts and must replay instead of claiming complete
// history at a checkpoint that already skips the corresponding issuance events.
// Bumped to 37 to capture every restore-owned table. Older payloads omit six
// tables even though restoring them truncates those tables, so rebuild from
// retained events instead of treating those snapshots as a complete cache.
// Bumped to 38 for exact lifecycle issuance correlation and the certificate
// recording recovery cursor. A v37 checkpoint skips the events that populate
// these fields. A full retained rebuild is required; the startup snapshot floor
// alone does not rebuild already-populated rows with a warm checkpoint.
// Bumped to 39 for certificate metadata event order; old snapshots cannot prove
// that a missing recording predates an already-projected ownership/privacy event.
// Bumped to 40 for exact certificate metadata event completion. Earlier
// snapshots cannot distinguish completed old events from missing old effects.
// Version 41 retains the immutable certificate validity anchor. Older snapshots
// cannot establish this fact and must not erase it during restore.
// Version 42 makes persisted SCIM subject bindings part of the recovery contract.
// Older snapshot formats cannot assert that these identifiers were preserved.
// Version 43 retains the exact observed CBOM leaf fingerprint. Earlier
// snapshots lack this column and must replay observations rather than skip
// their covered history with an incomplete certificate identity.
// Version 44 includes each live tenant registration, including its event sequence.
// Older snapshots erase this row and cannot resume after their capture offset.
// Version 45 captures event-derived decoy credential metadata. Older snapshots
// cannot skip honeytoken creation and trigger events after truncating this table.
// Version 46 includes AWS decoy monitoring cursors and observed use. A version
// 45 snapshot cannot skip the events that project either table.
// Version 47 retains scheduled-report run receipts and their archive references.
// A v46 snapshot cannot skip the immutable events that project those receipts.
// Version 48 captures retained Kubernetes certificate provenance. Version 47
// would truncate that read model and skip the controller events that rebuild it.
// Version 49 carries exact upstream ACME ARI observations. An older snapshot
// would otherwise skip their events after truncation and quietly replace the
// CA's authoritative renewal window with a local estimate.
// Version 50 replays authenticated external-CA issuance events to recover the
// immutable issuer of already recorded leaves. A v49 certificate snapshot has
// only mutable observation source and cannot safely bind an upstream ARI poll.
// Version 51 retains tenant PAM registrations and disabled state across cold restore.
// Version 52 retains approved SSH signing intents so a restored deployment can
// revoke certificates whose signer call outlived the control-plane process.
// Version 53 retains event-projected CA cross-sign receipts. A version 52
// snapshot would skip their creation events after truncating the receipt table.
// Version 54 retains online break-glass signed bundles across restore.
// Version 55 retains emergency CA rotation and cross-sign public receipts.
// Version 56 retains discovery schedule retirement and event ordering. A v55
// snapshot could skip a pause or retirement event while restoring an enabled row.
// Version 57 retains agent lifecycle receipts (A91). A v56 snapshot carries none,
// so restoring one would empty the record the agents usage gauge reconciles
// against while the covered offset skipped the heartbeats that would rebuild it.
// Version 58 retains the customer's Provider-access policy, the Provider requests
// it saw and its consent decisions (A95). A v57 snapshot carries none, so a
// restore would forget a consent a Provider had already relied on.
// Version 59 retains the subject keys recorded as compromised by keyCompromise
// revocations (B11-8 fix). A v58 snapshot carries none, so a restore would let
// issuance certify a compromised key again while the covered offset skipped the
// revocation events that recorded it.
// Version 60 carries each tenant's control-plane key generation decision (owner
// decision 2026-10-24). A v59 snapshot carries none, so a restore would forget
// every decision while its covered offset skipped the events that recorded
// them, and a new tenant would quietly regain control-plane key generation.
// Version 61 carries the key origins derived from retained pre-custody
// issuance events (owner decision 2026-10-24). A v60 snapshot has no
// derivation columns, and restoring one would fill them with NULL.
// Version 62 carries the transit key lifecycle facts (A126). A v61 snapshot
// has none, so a restore would list every recorded version as unrecorded while
// its covered offset skipped the events that recorded them.
// Version 63 carries operator-granted agent roles (A191). A v62 snapshot has
// none, so a restore would forget a pending grant while its covered offset
// skipped the event that recorded it, and the agent's next renewal would keep
// its old roles.
// Version 64 carries the tenants' KMIP client registrations (A197). A v63
// snapshot has none, so a restore would refuse every enrolled KMIP client
// while its covered offset skipped the events that registered them.
// Version 65 carries named ticket-intake schedules and their owner-field
// mappings. Older snapshots contain only default schedules; a current writer
// must not hand named rows to an older restorer that uses a two-column key.
// Version 66 carries approved SSH fleet rollouts and each host receipt.
// Version 67 binds optional tenant ciphertext chunks to complete capture metadata.
// Older readers must replay source rather than interpret absent private arrays.
// Version 68 carries A163's rogue certificate revocations at their issuers; an
// older snapshot has none, and restoring it would truncate them while its
// covered offset skipped the events that recorded them.
// Version 69 carries G2's observed access of each dynamic-secret lease; an
// older snapshot has none, and restoring it would show every lease's grants as
// unread while its covered offset skipped the observations.
// Version 70 carries M1's credential usage, its sources and recording gaps; an
// older snapshot has none, so a restore would read every token as never used
// while its covered offset skipped the uses.
// Version 71 carries M1's hourly usage windows; an older snapshot has none, so a
// restore would forget every recent hour's counts while its covered offset
// skipped the uses.
// Version 72 carries P6's moved leaked-secret findings; an older snapshot has
// none, so a restore would unlink every moved finding from its secret while
// its covered offset skipped the moves.
// Version 73 carries A235's secrets workspace; an older snapshot has none, so a
// restore would open every restricted environment while its covered offset
// skipped the grants.
// Version 74 carries A237's scoped secret syncs; an older snapshot has none, so
// a restore would forget which destination keys each sync manages (and its
// queued deletes) while its covered offset skipped the applies.
// Version 75 carries A238's secret delivery reports; an older snapshot has none,
// so a restore would show every consumer as never having received a version
// while its covered offset skipped the reports. Version 76 carries A243's
// secret migrations: without them a restored store would forget which secrets
// an export's system still writes. Version 77 carries A247's rehearsal
// scenarios and runs: without them a restored store would forget what was
// rehearsed and what each run observed while its covered offset skipped them.
// Version 78 carries A251's access bundles, grants, runs and their activity:
// without them a restored store would forget who holds which bundle while its
// covered offset skipped the grants.
// Version 79 carries A265's switching imports and their rows.
// Version 80 carries A265's renewal waves and their rows.
// Version 81 carries N1's AD CS request decisions: without them a restored
// store would forget each decision's outcome while its covered offset skipped
// the decided events.
// Version 82 carries N2's Key Vault disables: without them a restored store
// would show every disabled version as never disabled while its covered offset
// skipped the readbacks.
// Version 83 carries N3's revocation_method on dynamic-secret leases: without
// it a restored store would forget how each AWS STS revocation ended while its
// covered offset skipped the completions.
// Version 84 carries N4's read trail files and the accounts, category and
// source of each decoy use: without them a restored store would read a trail
// file again as new and show every use as found by LookupEvents while its
// covered offset skipped the reads.
// Version 85 carries N8's Slack app installs, user links and approval
// messages: without them a restored store would forget the workspace, who
// linked which Slack user and which messages were decided while its covered
// offset skipped the events.
// Version 86 carries N9's MDM device check-ins: without them a restored store
// would show every acknowledged check-in as still queued while its covered
// offset skipped the acknowledgements.
// Version 87 carries P12's factory batches and birth certificates: without
// them a restored store would forget which birth certificates a station
// issued, which are over the quota and which devices enrolled, while its
// covered offset skipped those events.
// Version 88 carries P13's incident closures: without them a restored store
// would show every closed incident as open while its covered offset skipped
// the closures.
// Version 89 carries A255's session recordings and their chunk index: without
// them a restored store would lose where each sealed recording lives and its
// signed manifest while its covered offset skipped the events.
// Version 90 carries A258's brokered account credential health, access
// templates, emergency responders and emergency grants: without them a
// restored store would show every failing account as never checked and lose
// every template, responder and pending post-incident review while its
// covered offset skipped their events.
// Version 91 carries A260's privileged account discovery: without its
// sources, runs, run changes and staged accounts a restored store would scan
// nothing on schedule and show every account a re-scan finds as new while
// its covered offset skipped their events.
// Version 92 carries A260's imported accounts and dismissals: without them a
// restored store would show every reviewed import as never applied and every
// dismissed account as staged while its covered offset skipped their events.
// Version 93 carries A261's check-outs: without them a restored store would
// lose which vaulted credentials were revealed and must still be rotated
// while its covered offset skipped their events.
// Version 94 carries A261's folders, each registered target's folder and each
// template's recording rule: without them a restored store would drop the
// template every account in a folder takes, and let a request skip the
// recording its template requires, while its covered offset skipped their
// events.
// Version 95 carries A261 automatic approval rules and their frozen evaluations.
// Version 96 carries command rules, frozen session policies and command actions;
// restoring an older shape must not skip those authority-bearing source events.
// Version 97 adds reviewed cloud machine change intents and native results.
// A v96 snapshot would skip their events beneath its covered offset.
// Version 98 carries exact cloud replacement adoption evidence.
// Version 99 retains native static-rotation authority and sealed preparation.
// Version 100 retains exact AD account/host bindings and signed dependent scans.
// Version 101 retains queued provider scan intents and nullable completion times.
// Version102 retains service-account rotation parent/step source projections.
// Version103 retains the complete bounded rotation-review manifest and ordered pages.
// Version104 retains canonical source-bound native execution cursors.
// Version106 retains sealed-command native host generation and signed receipts.
// Version 107 carries A269's per-template desktop clipboard policy.
// Version 108 carries A274's recorded sign-ins: without them a restored store
// would lose which sign-ins bypass detection read and what explained each,
// while its covered offset skipped their events.
// Version 109 carries A276's brokered account flags: without them a restored
// store would lose which accounts were flagged orphaned or unused and what
// approved action resolved each, while its covered offset skipped their
// events.
// Version 110 carries A277's per-template fresh-sign-in window.
// Version 111 carries A278's gateway pools: without them a restored store
// would lose which gateways share sessions and which are draining, while its
// covered offset skipped their events.
// Version 112 carries the certificate recording recovery state on the
// metadata watermark row (A266: checkpoint, re-verification cursor, recheck
// marker): an older payload has no such columns, and restoring it would fail
// their NOT NULL rather than start from zero.
// Version 113 carries G1-L1's requested_by on dynamic-secret leases: without
// it a restored store would forget who requested each lease while its covered
// offset skipped the pending events.
// Version 114 carries N5-L3's workload JWT key rotations: without them a
// restored store would sign with, and publish, the first key again while its
// covered offset skipped the rotations.
// Version 115 carries Q6-L1's secret decoy readers: without them a restored
// store would forget who already read each decoy, and a reader reading again
// would alert again.
// Version 116 carries N8-L1's granted Slack scopes: a payload without them
// would restore an install that cannot say whether it checks the approval
// channel before posting.
// Version 117 carries N1-L1's held external CA issuances: without them a
// restored store would forget which CA request each held issuance waits on,
// and the issuance could not be resumed once approved.
// Version 118 carries N1-L2's AD CS pending requests: without them a restored
// store would list no pending request until the CA is read again.
// Version 119 carries N9-L2's MDM check-in waves: without them a restored
// store would show a wave's check-ins without the wave that queued them.
// Version 120 carries P5-L4's audit feed auth_scheme: a version-119 payload
// has no such column, and a restored Elasticsearch feed would present its
// credential the wrong way.
// Version 121 carries P5-L2's audit feed client_cert_ref: a version-120
// payload has no such column, and a restored syslog feed would stop
// presenting its client certificate.
// Version 122 carries X3-L5's pilot observed-traffic requirement, window and
// wave traffic_checked_at: a version-121 payload has no such columns, and a
// restored pilot would advance on its probe alone.
// Version 123 carries P9-L1's code-signing key chains attached through the
// API: without them a restored key would serve only its configured chain.
// Version 124 carries X6-L3's crypto asset import_source: a version-123
// payload has no such column, and a restored import's facts would belong to
// no source, so its next import would not retire what that BOM dropped.
// Version 125 carries P9-L2's code-signing transparency entries: without them
// a restored deployment could not serve a signature's Rekor bundle.
// Version 126 carries Q6-O1's decoy files (honey_tokens file_host, file_path
// and file_key_fingerprint): a version-125 payload has no such columns, and a
// restored file decoy would name no host or path, so its opens would alert
// nobody.
// Version 127 carries Q6-O2's Kubernetes decoys (honey_tokens k8s_cluster,
// k8s_namespace, k8s_service_account and k8s_secret): a version-126 payload
// has no such columns, and a restored Kubernetes decoy would match no audit
// event.
// Version 128 carries X3-L1's wire evidence for replaced endpoints
// (endpoint_verifications replaced_fingerprint, replaced_at,
// traffic_observed_at, traffic_finding_id, traffic_unobserved_since): an
// older payload has no such columns, and a restored endpoint would forget it
// was replaced and wait for no evidence.
// Version 129 carries OD-8's upstream standing approvals
// (ca_upstream_standing_approvals): an older payload has no such table, and a
// restore from it would forget a granted approval or, worse, a revocation.
// Version 130 carries OD-9's access bundle standing approvals
// (access_bundle_standing_approvals), for the same reason.
// Version 131 carries MSP-2's billing sync pushes
// (provider_billing_sync_pushes): an older payload has no such table, and a
// restore from it would forget a queued or delivered period and push it again.
// Version 135 carries A245-L1's SSH certificate revocations
// (ssh_certificate_revocations): an older payload has none, and a restore from
// it would drop the operations ledger's SSH revocations while its covered
// offset skipped their events.
// Version 136 carries A245-L2's listener session counts
// (listener_session_observations): an older payload has none, and a restore
// from it would lose the revocation report's session evidence.
// Version 137 carries G1-L6's PAM session approval links
// (pam_session_approval_links) and sessions' approval_link: an older payload
// has neither, and a restore from it would leave a session from before the
// link unrecorded while its covered offset skipped the activation that names
// its approval.
// Version 138 carries X2-L7's crypto asset config_source and product_version:
// an older payload has neither, and a restore from it would read a product
// default as a stated fact while its covered offset skipped the observation
// that marked it.
// Version 139 carries A274L1-L1's recent credential health checks
// (pam_account_health_checks): an older payload has none, and a restore from
// it would leave a sign-in collection only each account's latest check while
// its covered offset skipped the earlier checks' events.
// Version 140 includes rotation reference provenance and the last applied
// dynamic revocation event. Rebuild older payloads from the retained journal
// and outbox so a snapshot cannot skip either projection's authority.
// Version 141 carries classified discovery run diagnostics and separately
// recorded refused origins. Rebuild older snapshots from the event log.
// Version 142 carries agent certificate/name bindings. Restoring an older
// snapshot and skipping its covered enrollment and renewal events would reopen
// the same-name clone path, so the old snapshot must trigger a full replay.
// Version 143 carries exact read-model projection receipts for ordered source replay.
// Version 144 carries the Kubernetes cluster-to-controller-agent bindings; an
// older snapshot would restore clusters unbound and let any agent re-claim them.
// Version 145 carries the trust domain, authority, approval and revocation of
// SPIRE upstream JWT keys; an older payload would restore them unattributed and
// serve nothing, or skip the revocation events its covered offset hides.
// Version 146 carries the staged parts of a CRL published across several events
// (C0182); an older payload would drop parts its covered offset hides and the
// CRL's last part could then never be assembled.
// Version 147 carries the tenant's CAA issuer setting (M0084); an older
// snapshot would restore a tenant with the tenant-wide CAA check off.
// Version 148 carries the tenant's single-operator setting; an older snapshot
// would restore a tenant with it off.
// Version 149 carries the tenant's provider permissions; an older snapshot
// would restore a claimed tenant with its refusals gone, so the provider could
// act where the tenant had said no.
// Version 150 carries the install state and setup secret hashes; an older
// snapshot would restore an unclaimed install without its live secret record.
// Version 151 carries the local sign-in credentials (Argon2id hashes) and the
// install claim digest; an older snapshot would restore a claimed install whose
// administrator cannot sign in.
// Version 152 retains the source schema and event identity for each local verifier.
// Version 153 includes tenant setup progress and the first authenticated agent heartbeat.
// Version 154 preserves an explicit setup issuer when the tenant has selected one.
// Version 155 preserves the local sign-in policy and the last disable receipt.
// Version 156 preserves passkey accounts and registered authenticators.
// Version 157 retains consumed and superseded administrator invitations.
// Version 158 preserves CA account order membership across certificate refreshes.
// Version 159 retains an imported certificate's approval requirement for transfer.
// Version 160 retains the reviewed CA order and selected owner of a staged import.
// Version 161 retains the named policy, CA account and target from an imported row.
// Version 162 carries the reviewed application membership and each linked
// version. Earlier snapshots omit the evidence needed for comparison.
// Version 163 retains each local invitation's role. Earlier snapshots must
// rebuild from the log so a limited grant can never become an administrator.
// Version 164 retains failed and successful CBOM service assessments. An
// earlier snapshot can lack a failed service even though it has its old assets.
// Version 165 preserves individual acceptance, handoff and unanswered expiry decisions.
// Version 166 preserves the interim responder revision, including an explicit clear.
// Version 167 keeps the people who signed in through a provider, and whether a code-signing
// key was switched off.
// Version 168 keeps why an approval request ended, and whether an only operator's decision
// covers a signing request.
// Version 169 keeps the answers of the people named in an owner record.
// Version 170 keeps who made a rotation schedule.
// Version 171 keeps the authority and the rule that an API token is limited to; an earlier
// snapshot would restore such a token without its limit.
// Version 172 keeps where a scan read another certificate in place of one, and the owner
// proposed for the certificate that took the place.
// Version 173 keeps how often a privileged target was changed, and the moves of every
// certificate of one authority.
// Version 174 keeps the tickets in ServiceNow and Jira, how often the retirement of a rotated
// account was tried again, what each external CA last answered to an order and to a check,
// and which workload each agent ID belongs to. An earlier snapshot would let any workload
// take an ID again.
// Version 175 keeps who first signed in with an administrator's right, and whether the customer
// itself set what a provider may do. Without both a customer would count as not claimed again.
// It also keeps on each certificate receipt the digest of its issuance key and the fingerprint
// of its evidence. An earlier snapshot restores receipts that are "not filled", and lookups
// read the history until they are filled. And it keeps the Workload API identities and which of
// them are held; without that a revoked identity would get a new certificate.
// Version 176 keeps the work sessions of a provider's staff, the roles that the customer allows
// them, the plain words and the certificate request that a person reads beside an approval
// request, which certificates a person imported, and which trust source each agent ID is bound to.
// Version 177 keeps who was taken out of the writers of a secrets project, and by whom. An
// earlier snapshot would let the remover approve alone again. It keeps the code-signing keys
// made through the API and which keys were exchanged; without them an exchanged key would sign
// again. It also keeps what an organization decided about the access keys that its people make
// for themselves, every change of a provider's work session, and installed files that changed
// on a host.
// Version 178 keeps the incidents of compromise, open and closed. An earlier snapshot would
// restore an installation that no longer knows of an incident nobody has closed. It also keeps
// the reconciled offline emergency certificates.
// Version 179 keeps who took the right to decide from whom. Without it a restored read
// model would let a person who removed the others stand alone. It also keeps which agent
// certificates were used, how old a sign-in may be before a person's own keys rest, and which
// certificate on a destination a person called theirs, and which emergency certificates
// somebody asked to revoke; an earlier snapshot has no value for any of these columns.
// Version 180 keeps which keys people make for their own assistants; an earlier snapshot
// has no value for that column.
// Version 181 keeps ordered rollouts and their runs. An earlier snapshot would restore an
// installation that renews a server alone although a firewall has to hold the certificate first.
// Version 182 keeps the holds on recordings one by one; an earlier snapshot would
// restore a held recording without saying who keeps it.
// Version 183 keeps how often the source of a sign-in is asked again and when it last refused
// a person; without the second a resting key would wake.
const SnapshotFormatVersion = 183

const snapshotSetPayloadKey = "_trstctl_snapshot_set"

// snapshotSetMetadata is copied into every tenant payload written by one complete
// capture. The tenant IDs themselves stay in their tenant rows; only their
// domain-separated digest is repeated. Restore recomputes that digest from the
// rows it can actually see, which makes a deleted or partially written set
// unusable instead of letting a neighbor's positive offset skip missing history.
type snapshotSetMetadata struct {
	ID              string    `json:"id"`
	CoveredSequence uint64    `json:"covered_seq"`
	TenantCount     int       `json:"tenant_count"`
	TenantSetSHA256 string    `json:"tenant_set_sha256"`
	CapturedAt      time.Time `json:"captured_at,omitempty"`
}

type completeSnapshotSet struct {
	metadata  snapshotSetMetadata
	tenantIDs []string
}

type snapshotSetQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// snapshotTables are the read-model tables captured in a per-tenant snapshot, in
// dependency order (parents before children) so a restore's inserts never trip a
// foreign key. It includes every ReadModelTables entry, arranged so the tenant
// registration is restored first and owners precede the identities/certificates that reference them and
// identity_transitions (which references identities) comes last. The revocation
// responder tables have no foreign keys, but they are pure projections too, so
// snapshots carry them with the rest of the tenant read model.
var snapshotTables = []string{"tenants", "owners", "ownership_assignments", "ownership_role_answers", "issuers", "certificate_profiles", "acme_dns01_provider_configs", "acme_upstream_authorizations", "endpoint_verifications", "revocation_endpoint_health", "migration_runs", "mdm_scep_policies", "workload_attester_trust_sources", "secret_sync_workload_identity_sources", "projection_applied_event_receipts", "tenant_key_domains", "transit_key_facts", "identities", "ownership_readiness_exceptions", "certificates", "compromised_subject_keys", "acme_upstream_ari", "certificate_metadata_watermarks", "certificate_metadata_receipts", "crypto_assets", "pqc_migration_campaigns", "pqc_migration_campaign_findings", "pqc_pilots", "pqc_pilot_waves", "agents", "agent_role_grants", "kmip_clients", "kubernetes_controller_posture", "kubernetes_cluster_controllers", "kubernetes_trust_rollouts", "kubernetes_trust_rollout_clusters", "ssh_trust_fleet_rollouts", "ssh_trust_fleet_hosts", "audit_anchors", "tsa_certificates", "external_observers", "external_observations", "spiffe_upstream_jwt_keys", "ca_upstream_standing_approvals", "tenant_custom_roles", "archive_legal_holds", "endpoint_recovery_checks", "installation_checks", "scanned_certificate_chains", "certificate_scts", "certificate_der_recoveries", "ca_rollover_drafts", "kubernetes_certificate_provenance", "ca_key_ceremonies", "ca_ceremony_approvals", "ca_cross_sign_receipts", "ca_offline_rekey_receipts", "breakglass_issue_receipts", "breakglass_authority_receipts", "ca_issued_certs", "ca_crls", "ca_crl_parts", "ca_ocsp_responders", "discovery_segments", "discovery_sources", "discovery_schedules", "discovery_runs", "discovery_findings", "discovery_coverage", "notification_channels", "notification_routing_policies", "notification_reads", "notification_responses", "expiry_interim_responders", "notification_threshold_deliveries", "notification_test_operations", "notification_delivery_receipts", "connector_delivery_receipts", "lifecycle_rotation_runs", "outbox_reconciliation_conflicts", "incident_executions", "incident_fleet_reissuance_runs", "remediation_playbook_runs", "pam_sessions", "pam_targets", "pam_ssh_activations", "pam_session_approval_links", "compliance_report_schedules", "compliance_report_runs", "secret_rotation_schedules", "dynamic_secret_operations", "dynamic_secret_leases", "secret_sync_jobs", "managed_key_operations", "managed_keys", "code_signing_operations", "privacy_subject_erasures", "privacy_retention_runs", "privacy_archive_erasure_attestations", "nhi_access_review_campaigns", "nhi_access_review_items", "access_change_requests", "access_change_request_decisions", "machine_sessions", "machine_auth_method_overrides", "identity_transitions",
	// Format 13. EIGHT tables sat in ReadModelTables without entering this
	// list or the capture payload — and the restore truncates the WHOLE read
	// model, then reloads only what snapshots carry, so any restore erased
	// them while boot considered itself caught up past their events. Five are
	// recent (I2/I3/I5/A5); tenant_members, ca_authorities and
	// agent_cert_revocations were older, found by the class-closing test
	// rather than by anyone reading lists. The version bump is what protects
	// existing deployments: a v12 snapshot's payload does not contain these
	// tables, and restoring one would wipe them again. ca_authorities is
	// captured ordered by (created_at, id) because it references itself
	// (parent_id, replaces_id) and both always point at strictly older rows,
	// so creation order is insertion-safe.
	"tenant_members", "ca_authorities", "agent_cert_revocations",
	"agent_certificate_bindings",
	"owner_ownership_conflicts", "cmdb_ci_inventory", "cmdb_reconcile_schedules", "issuance_requests",
	"mdm_device_correlations", "agent_upgrade_campaigns", "agent_upgrade_dispatches",
	// Format 14: the I5 poll schedule joined ReadModelTables, so it must join
	// the snapshot set in the same change — the class test enforces exactly
	// this pairing now.
	"mdm_poll_schedules",
	// Format 15: the I3 ticket intake, same pairing.
	"ticket_intake_schedules",
	// Format 16: the B6 edge sub-CA read models, same pairing.
	"edge_segment_policies", "edge_delegations", "edge_issuances",
	// Format 17: the F4 AD CS certificate-database summary, same pairing.
	"adcs_ca_databases",
	// Format 68: A163's rogue certificate revocations at their issuers.
	"rogue_certificate_revocations",
	// Format 69: G2's observed access of each dynamic-secret lease.
	"dynamic_secret_lease_access",
	// Format 70: M1's credential usage, its sources and recording gaps.
	"credential_usage", "credential_usage_sources", "credential_usage_gaps",
	// Format 71: M1's hourly usage windows.
	"credential_usage_windows",
	// Format 72: P6's leaked-secret findings moved into the native store.
	"discovery_finding_secret_moves",
	// Format 73: A235's secrets workspace.
	"secret_projects", "secret_project_environments", "secret_project_members", "secret_project_removed_writers",
	// Format 74: A237's scoped secret syncs.
	"secret_scoped_syncs", "secret_scoped_sync_keys", "secret_scoped_sync_deletes",
	// Format 75: A238's secret delivery reports.
	"secret_deliveries",
	// Format 76: A243's secret migrations.
	"secret_migrations", "secret_migration_objects", "secret_migration_consumer_reads",
	// Format 77: A247's rehearsals.
	"rehearsal_scenarios", "rehearsal_runs",
	// Format 78: A251's access bundles; grants reference their bundle.
	"access_bundles", "access_bundle_grants", "access_bundle_runs", "access_bundle_activity", "access_bundle_standing_approvals",
	"switching_imports", "switching_import_rows", "switching_waves", "switching_wave_rows", "issuer_moves", "itsm_tickets",
	"external_ca_order_notes", "external_ca_checks", "broker_agents",
	"workload_identities",
	"application_catalog_reviews",
	"cbom_tls_coverage",
	"ca_account_order_observations",
	// Format 131: MSP-2's billing sync pushes.
	"provider_billing_sync_pushes",
	// Format 132: MSP-3's PSA tickets.
	"provider_psa_tickets",
	// Format 133: MSP-9's RMM devices.
	"provider_rmm_devices",
	// Format 134: MSP-14's documentation records.
	"provider_doc_records",
	// Format 135: A245-L1's SSH certificate revocations.
	"ssh_certificate_revocations",
	// Format 136: A245-L2's listener session counts.
	"listener_session_observations",
	// Format 81: N1's AD CS request decisions.
	"adcs_request_decisions",
	// Format 117: N1-L1's held external CA issuances.
	"external_ca_held_issues",
	// Format 118: N1-L2's AD CS pending requests.
	"adcs_ca_pending_requests",
	// Format 82: N2's Key Vault disables.
	"certificate_key_vault_disables",
	// Format 86: N9's MDM device check-ins.
	"mdm_device_check_ins",
	// Format 119: N9-L2's MDM check-in waves.
	"mdm_check_in_waves",
	// Format 123: P9-L1's code-signing key chains attached through the API.
	"code_signing_key_certificates", "code_signing_key_states", "host_file_changes", "code_signing_transparency_entries",
	// Format 177: code-signing keys made through the API, and exchanged keys.
	"code_signing_keys",
	// Format 178: the incidents of compromise; no foreign keys.
	"compromise_incidents",
	"compromise_incident_covers",
	"breakglass_offline_receipts",
	// Format 179: who took the right to decide from whom.
	"tenant_removed_deciders",
	// Format 181: ordered rollouts, their runs, units and copies of keys.
	"ordered_rollouts", "ordered_rollout_runs", "ordered_rollout_units", "ordered_rollout_key_copies",
	// Format 87: P12's factory batches and their birth certificates.
	"factory_batches", "factory_birth_certificates",
	// Format 88: P13's incident closures.
	"incident_closures",
	// Format 89: A255's session recordings and their chunks.
	"pam_session_recordings", "pam_session_recording_chunks",
	// Format 181: the holds on recordings.
	"pam_recording_holds",
	// Format 90: A258's brokered account credential health, access
	// templates, emergency responders and emergency grants.
	"pam_account_health", "pam_account_health_checks", "pam_access_templates", "pam_emergency_responders", "pam_emergency_grants",
	// Format 91: A260's privileged account discovery sources, runs, run
	// changes and staged accounts; format 92 adds its imported accounts.
	"pam_discovery_sources", "pam_discovery_runs", "pam_discovery_run_changes", "pam_discovered_accounts",
	"pam_imported_accounts",
	// Format 93: A261's check-outs of vaulted accounts.
	"pam_checkouts",
	// Format 94: A261's account folders.
	"pam_folders",
	"service_account_hosts", "service_account_host_scans", "windows_local_account_scans", "windows_local_account_rotations",
	"service_account_rotations", "service_account_rotation_steps",
	"service_account_rotation_manifests", "service_account_rotation_manifest_pages", "service_account_rotation_manifest_hosts", "service_account_rotation_manifest_entries",
	"pam_auto_approval_rules",
	"cloud_machine_changes",
	"pam_command_actions",
	// Format 108: A274's recorded sign-ins.
	"pam_signin_records",
	// Format 109: A276's brokered account flags.
	"pam_account_flags",
	// Format 111: A278's gateway pools.
	"pam_gateway_pools",
	// Format 114: N5-L3's workload JWT key rotations.
	"workload_jwt_keys",
	// Format 18: I4's tenant-scoped diagnostic projection.
	"enrollment_diagnostic_observations", "enrollment_diagnostics",
	// Format 23: normalized AD CS template/ACL posture is now rebuilt from the
	// signed inventory observation event instead of an ephemeral SQL callback.
	"adcs_template_posture",
	// Format 27: AUD-37 enrollment-service posture is projected by the same
	// immutable observation as templates and must survive snapshot restore.
	"adcs_enrollment_service_posture",
	// Format 21: parent before child keeps restore safe for the decision table's
	// composite foreign key into the immutable request.
	"operation_approval_requests", "operation_approval_decisions",
	"profile_edit_approvals",
	// Format 32: parent before child for the delivery FK.
	"audit_feed_destinations", "audit_feed_deliveries",
	"honey_tokens", "aws_honey_scans", "aws_honey_uses",
	// Format 84: N4's read trail files.
	"aws_honey_trail_objects",
	// Format 115: Q6-L1's secret decoy readers.
	"honey_token_readers",
	// Format 85: N8's Slack app.
	"slack_installs", "slack_user_links", "slack_approval_messages",
	// Format 57 (A91): agent lifecycle receipts, the record the agents usage
	// gauge is reconciled against; same pairing with ReadModelTables.
	"agent_lifecycle_receipts",
	// Format 58 (A95): the customer's Provider-access policy, requests and
	// consent decisions; same pairing with ReadModelTables.
	"provider_access_policy", "provider_access_requests", "provider_access_consents",
	// Format 60: the tenant's control-plane key generation decision; same
	// pairing with ReadModelTables.
	"tenant_control_plane_keygen",
	// Format 147 (M0084): the tenant's CAA issuer setting; same pairing with
	// ReadModelTables.
	"tenant_acme_caa_policy",
	// Format 148: the tenant's single-operator setting; same pairing with
	// ReadModelTables.
	"tenant_single_operator",
	// Format 149: the tenant's provider permissions; same pairing with
	// ReadModelTables.
	"tenant_provider_permissions",
	// Format 177: every change of a provider's work session; same pairing with ReadModelTables.
	"tenant_provider_work_changes",
	// Format 150: the install state and setup secret hashes; same pairing with
	// ReadModelTables.
	"install_state", "setup_secrets",
	// Format 151: the local sign-in credentials; same pairing with ReadModelTables.
	"local_credentials", "tenant_setup_preferences", "tenant_local_signin_policy",
	"local_passkey_accounts", "local_passkeys", "local_passkey_revocations", "administrator_invitations",
	// Format 167: the people who signed in through a provider; same pairing with
	// ReadModelTables.
	"sso_people",
	// Format 177: the organization's rule for personal access keys; same pairing
	// with ReadModelTables.
	"tenant_personal_keys",
	// The organization's rule for asking the source of a sign-in again; same pairing with ReadModelTables.
	"tenant_sign_in_checks"}

// joinReadModel renders the read-model table list for a TRUNCATE, matching the set
// the rebuild path empties so a snapshot restore starts from the same clean slate.
func joinReadModel() string { return strings.Join(ReadModelTables, ", ") }

// ErrNoSnapshot is returned by LatestSnapshotOffset when no tenant has a snapshot
// yet, so the boot path knows to fall through to the existing checkpoint catch-up
// (or a full rebuild) rather than treating the absence as an error.
var ErrNoSnapshot = errors.New("store: no read-model snapshot")

// ErrSnapshotTooLarge says that a tenant's rows do not fit into one JSON document of
// PostgreSQL, which ends at 256 MB: about 30,000 to 50,000 certificate records.
var ErrSnapshotTooLarge = errors.New("store: the read model is too large for a snapshot")

// snapshotLimit reports PostgreSQL's size limits (SQLSTATE 54000) as ErrSnapshotTooLarge.
func snapshotLimit(err error) error {
	var limit *pgconn.PgError
	if errors.As(err, &limit) && limit.Code == "54000" {
		return fmt.Errorf("%w: %s", ErrSnapshotTooLarge, limit.Message)
	}
	return err
}

// WriteTenantSnapshot captures one tenant's current read-model rows. It is the
// compatibility entry point for narrow callers; the periodic worker uses
// WriteReadModelSnapshots so every tenant row belongs to one complete generation.
// A direct write still stamps the exact current tenant set. In a multi-tenant
// deployment that deliberately makes the partial generation unrestorable until a
// complete capture replaces it; one tenant's new positive offset can never be
// mistaken for coverage of its missing neighbors.
//
// The shared privacy history-operation barrier is outermost, followed by the
// projection lock and only then PostgreSQL reads/writes. This is the global order
// used by catch-up, rebuild, restore, and privacy erasure. The barrier is
// re-entrant through its callback context, so a higher-level guarded caller does
// not consume another pool connection or deadlock itself.
func (s *Store) WriteTenantSnapshot(ctx context.Context, tenantID string, coveredSeq uint64, protection ...SnapshotProtection) error {
	provider, err := snapshotProtectionArgument(protection)
	if err != nil {
		return err
	}
	if tenantID == "" {
		return fmt.Errorf("store: WriteTenantSnapshot requires a tenant id (AN-1)")
	}
	return s.WithPrivacyReadModelReplacementBarrier(ctx, func(barrierCtx context.Context) error {
		return s.WithProjectionLock(barrierCtx, func(projectionCtx context.Context) error {
			checkpoint, err := s.ProjectionCheckpoint(projectionCtx)
			if err != nil {
				return fmt.Errorf("store: read checkpoint for direct snapshot: %w", err)
			}
			if coveredSeq != checkpoint {
				return fmt.Errorf(
					"store: direct snapshot offset %d differs from projection checkpoint %d",
					coveredSeq, checkpoint,
				)
			}
			tenants, err := s.ListTenants(projectionCtx)
			if err != nil {
				return fmt.Errorf("store: list tenants for direct snapshot: %w", err)
			}
			metadata, found := newSnapshotSetMetadata(coveredSeq, tenants, tenantID)
			if !found {
				return fmt.Errorf("store: direct snapshot tenant %s is not registered", tenantID)
			}
			return s.writeTenantSnapshotInSet(projectionCtx, tenantID, coveredSeq, metadata, provider)
		})
	})
}

// WriteReadModelSnapshots captures the exact current tenant set at one projection
// head. The operation is intentionally crash-conservative: it first invalidates
// the current-format generation, then writes each tenant row separately. A crash
// can leave a partial set, but its stamped count/digest cannot validate, so restore
// falls back to event history. Zero tenants explicitly leaves no v22 snapshots.
func (s *Store) WriteReadModelSnapshots(ctx context.Context, protection ...SnapshotProtection) (int, error) {
	provider, err := snapshotProtectionArgument(protection)
	if err != nil {
		return 0, err
	}
	var written int
	err = s.WithPrivacyReadModelReplacementBarrier(ctx, func(barrierCtx context.Context) error {
		return s.WithProjectionLock(barrierCtx, func(projectionCtx context.Context) error {
			coveredSeq, err := s.ProjectionCheckpoint(projectionCtx)
			if err != nil {
				return fmt.Errorf("store: read checkpoint for snapshot set: %w", err)
			}
			tenants, err := s.ListTenants(projectionCtx)
			if err != nil {
				return fmt.Errorf("store: list tenants for snapshot set: %w", err)
			}
			metadata, _ := newSnapshotSetMetadata(coveredSeq, tenants, "")
			// A complete generation is published by its repeated metadata, not by a
			// mutable pointer row. Removing the prior current-format rows first means a
			// crash exposes only an obviously incomplete generation.
			if _, err := s.pool.Exec(projectionCtx,
				//trstctl:system-query — cross-tenant system invalidation removes only the reconstructible current snapshot generation; every replacement row is captured under its tenant's FORCE-RLS context (AN-1 exemption).
				`DELETE FROM read_model_snapshots WHERE format_version = $1`,
				SnapshotFormatVersion); err != nil {
				return fmt.Errorf("store: invalidate prior snapshot set: %w", err)
			}
			if len(tenants) == 0 {
				return nil
			}
			for _, tenant := range tenants {
				if err := s.writeTenantSnapshotInSet(
					projectionCtx, tenant.TenantID, coveredSeq, metadata, provider,
				); err != nil {
					return err
				}
				written++
			}
			complete, err := readCompleteSnapshotSet(projectionCtx, s.pool)
			if err != nil {
				return fmt.Errorf("store: verify completed snapshot set: %w", err)
			}
			if complete.metadata != metadata {
				return errors.New("store: completed snapshot set metadata changed during capture")
			}
			return nil
		})
	})
	return written, err
}

func newSnapshotSetMetadata(
	coveredSeq uint64,
	tenants []Tenant,
	requiredTenantID string,
) (snapshotSetMetadata, bool) {
	tenantIDs := make([]string, 0, len(tenants))
	found := requiredTenantID == ""
	for _, tenant := range tenants {
		tenantIDs = append(tenantIDs, tenant.TenantID)
		if tenant.TenantID == requiredTenantID {
			found = true
		}
	}
	sort.Strings(tenantIDs)
	basis := []byte("trstctl:read-model-snapshot-tenant-set:v1\x00" + strings.Join(tenantIDs, "\x00"))
	return snapshotSetMetadata{
		ID:              uuid.NewString(),
		CoveredSequence: coveredSeq,
		TenantCount:     len(tenantIDs),
		TenantSetSHA256: crypto.SHA256Hex(basis),
		CapturedAt:      time.Now().UTC().Truncate(time.Microsecond),
	}, found
}

func (s *Store) writeTenantSnapshotInSet(
	ctx context.Context,
	tenantID string,
	coveredSeq uint64,
	metadata snapshotSetMetadata,
	provider SnapshotProtection,
) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// Build a jsonb document {table: [row, ...], ...} entirely inside PostgreSQL so
		// the row encoding is the database's own (handles every column type), and it is
		// scoped to this tenant by the RLS context already set on tx.
		//
		// jsonb_agg over to_jsonb(t.*) yields the rows; coalesce to an empty array when
		// the table has none. The per-table sub-selects are assembled into one object.
		//trstctl:system-query — runs under the tenant's RLS context (WithTenant set the role + trstctl.tenant_id GUC), so FORCE-d row-level security confines every sub-select to THIS tenant's rows; the snapshot blob therefore holds only this tenant's data even though the SQL carries no literal tenant_id predicate (AN-1 enforced by RLS, not by the clause).
		const payloadSQL = `
SELECT jsonb_build_object(
  'owners',                (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM owners t),
  'issuers',               (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM issuers t),
  'certificate_profiles',  (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificate_profiles t),
  'acme_dns01_provider_configs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM acme_dns01_provider_configs t),
  'mdm_scep_policies',     (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM mdm_scep_policies t),
  'identities',            (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM identities t),
  'certificates',          (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificates t),
  'crypto_assets',         (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM crypto_assets t),
  'pqc_migration_campaigns', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pqc_migration_campaigns t),
  'pqc_migration_campaign_findings', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pqc_migration_campaign_findings t),
  'agents',                (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agents t),
  'ca_key_ceremonies',     (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_key_ceremonies t),
  'ca_ceremony_approvals', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_ceremony_approvals t),
  'ca_issued_certs',       (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_issued_certs t),
  'ca_crls',               (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_crls t),
  'ca_ocsp_responders',    (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_ocsp_responders t),
  'discovery_sources',     (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_sources t),
  'discovery_schedules',   (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_schedules t),
  'discovery_runs',        (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_runs t),
  'discovery_findings',    (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_findings t),
  'discovery_coverage',    (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_coverage t),
  'notification_channels', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_channels t),
  'notification_reads',     (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_reads t),
  'notification_threshold_deliveries', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_threshold_deliveries t),
  'notification_test_operations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_test_operations t),
  'notification_delivery_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_delivery_receipts t),
  'connector_delivery_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM connector_delivery_receipts t),
  'lifecycle_rotation_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM lifecycle_rotation_runs t),
  'incident_executions',   (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM incident_executions t),
  'incident_fleet_reissuance_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM incident_fleet_reissuance_runs t),
  'remediation_playbook_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM remediation_playbook_runs t),
  'pam_sessions',          (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_sessions t),
  'compliance_report_schedules', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM compliance_report_schedules t),
  'secret_rotation_schedules', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_rotation_schedules t),
  'dynamic_secret_operations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM dynamic_secret_operations t),
  'dynamic_secret_leases', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM dynamic_secret_leases t),
  -- Secret-sync restore must reproduce the committed target order byte-for-byte.
  -- Array order is explicit too: jsonb aggregation has no implicit row order.
  'secret_sync_jobs',      (SELECT coalesce(jsonb_agg(to_jsonb(t.*) ORDER BY t.target, t.target_order, t.id), '[]'::jsonb) FROM secret_sync_jobs t),
  'managed_key_operations',(SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM managed_key_operations t),
  'managed_keys',          (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM managed_keys t),
  'code_signing_operations',(SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM code_signing_operations t),
  'privacy_subject_erasures', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM privacy_subject_erasures t),
  'privacy_retention_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM privacy_retention_runs t),
  'privacy_archive_erasure_attestations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM privacy_archive_erasure_attestations t),
  'nhi_access_review_campaigns', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM nhi_access_review_campaigns t),
  'nhi_access_review_items', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM nhi_access_review_items t),
  'access_change_requests', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_change_requests t),
  'access_change_request_decisions', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_change_request_decisions t),
  'machine_sessions',      (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM machine_sessions t),
  'machine_auth_method_overrides', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM machine_auth_method_overrides t),
  'identity_transitions',  (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM identity_transitions t)
) || jsonb_build_object(
  -- Lives in the SECOND object on purpose: the first is at Postgres's
  -- hard ceiling of 100 function arguments (50 tables), and a 51st entry
  -- there fails capture outright with SQLSTATE 54023 rather than
  -- degrading. Add new tables here.
  'certificate_metadata_watermarks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificate_metadata_watermarks t),
  'certificate_metadata_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificate_metadata_receipts t),
  'adcs_enrollment_service_posture', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM adcs_enrollment_service_posture t),
  'adcs_template_posture', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM adcs_template_posture t),
  'kubernetes_controller_posture', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM kubernetes_controller_posture t),
  'kubernetes_certificate_provenance', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM kubernetes_certificate_provenance t),
  'migration_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM migration_runs t),
  'notification_routing_policies', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_routing_policies t),
  'ownership_readiness_exceptions', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ownership_readiness_exceptions t),
  'discovery_segments', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_segments t),
  'acme_upstream_authorizations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM acme_upstream_authorizations t),
  'acme_upstream_ari', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM acme_upstream_ari t),
  'endpoint_verifications', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM endpoint_verifications t),
  'revocation_endpoint_health', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM revocation_endpoint_health t),
  'workload_attester_trust_sources', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM workload_attester_trust_sources t),
  'secret_sync_workload_identity_sources', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_sync_workload_identity_sources t),
  'tenant_key_domains', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_key_domains t),
  'transit_key_facts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM transit_key_facts t),
  'tenant_members', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_members t),
  -- ORDER BY inside the aggregate: ca_authorities references itself
  -- (parent_id, replaces_id), both FKs point at strictly older rows, and the
  -- restore inserts each table as one statement in array order.
  'ca_authorities', (SELECT coalesce(jsonb_agg(to_jsonb(t.*) ORDER BY t.created_at, t.id), '[]'::jsonb) FROM ca_authorities t),
  'agent_cert_revocations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agent_cert_revocations t),
  'agent_lifecycle_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agent_lifecycle_receipts t),
  'provider_access_policy', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_access_policy t),
  'provider_access_requests', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_access_requests t),
  'provider_access_consents', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_access_consents t),
  'tenant_control_plane_keygen', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_control_plane_keygen t),
  'owner_ownership_conflicts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM owner_ownership_conflicts t),
  'ownership_assignments', (SELECT coalesce(jsonb_agg(to_jsonb(t.*) ORDER BY t.inventory_id), '[]'::jsonb) FROM ownership_assignments t),
  'cmdb_reconcile_schedules', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM cmdb_reconcile_schedules t),
  'cmdb_ci_inventory', (SELECT coalesce(jsonb_agg(to_jsonb(t.*) ORDER BY t.source_ref), '[]'::jsonb) FROM cmdb_ci_inventory t),
  'issuance_requests', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM issuance_requests t),
  'mdm_device_correlations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM mdm_device_correlations t),
  'agent_upgrade_campaigns', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agent_upgrade_campaigns t),
  'agent_upgrade_dispatches', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agent_upgrade_dispatches t),
  'mdm_poll_schedules', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM mdm_poll_schedules t),
  'ssh_trust_fleet_rollouts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ssh_trust_fleet_rollouts t),
  'ssh_trust_fleet_hosts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*) ORDER BY t.rollout_id,t.position), '[]'::jsonb) FROM ssh_trust_fleet_hosts t),
  'ticket_intake_schedules', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ticket_intake_schedules t),
  'edge_segment_policies', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM edge_segment_policies t),
  'edge_delegations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM edge_delegations t),
  'edge_issuances', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM edge_issuances t),
  'adcs_ca_databases', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM adcs_ca_databases t),
  'enrollment_diagnostic_observations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM enrollment_diagnostic_observations t),
  'enrollment_diagnostics', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM enrollment_diagnostics t),
  'outbox_reconciliation_conflicts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM outbox_reconciliation_conflicts t),
  'operation_approval_requests', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM operation_approval_requests t),
  'profile_edit_approvals', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM profile_edit_approvals t),
  'operation_approval_decisions', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM operation_approval_decisions t),
  'audit_feed_destinations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM audit_feed_destinations t),
  'audit_feed_deliveries', (SELECT coalesce(jsonb_agg(to_jsonb(t.*) ORDER BY t.queued_at, t.batch_id), '[]'::jsonb) FROM audit_feed_deliveries t)
) || jsonb_build_object(
  -- Further tables join this extension object, never the first 50-table object
  -- above (PostgreSQL caps jsonb_build_object at 100 arguments).
  'compliance_report_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM compliance_report_runs t),
  'ca_cross_sign_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_cross_sign_receipts t),
  'ca_offline_rekey_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_offline_rekey_receipts t),
  'breakglass_issue_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM breakglass_issue_receipts t),
  'breakglass_authority_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM breakglass_authority_receipts t),
  'pam_targets',           (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_targets t),
  'pam_ssh_activations',  (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_ssh_activations t),
  'tenants',               (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenants t),
  'honey_tokens',          (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM honey_tokens t),
  'aws_honey_scans',       (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM aws_honey_scans t),
  'aws_honey_uses',        (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM aws_honey_uses t),
  'honey_token_readers',   (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM honey_token_readers t),
  'pqc_pilots',            (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pqc_pilots t),
  'pqc_pilot_waves',       (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pqc_pilot_waves t),
  'compromised_subject_keys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM compromised_subject_keys t),
  'kubernetes_trust_rollouts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM kubernetes_trust_rollouts t),
  'kubernetes_trust_rollout_clusters', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM kubernetes_trust_rollout_clusters t),
  'audit_anchors', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM audit_anchors t),
  'tsa_certificates', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tsa_certificates t),
  'external_observers', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM external_observers t),
  'external_observations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM external_observations t),
  'spiffe_upstream_jwt_keys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM spiffe_upstream_jwt_keys t),
  'tenant_custom_roles', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_custom_roles t),
  'archive_legal_holds', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM archive_legal_holds t),
  'endpoint_recovery_checks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM endpoint_recovery_checks t),
  'scanned_certificate_chains', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM scanned_certificate_chains t),
  'certificate_scts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificate_scts t),
  'certificate_der_recoveries', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificate_der_recoveries t),
  'ca_rollover_drafts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_rollover_drafts t),
  'agent_role_grants', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agent_role_grants t),
  'kmip_clients', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM kmip_clients t),
  'rogue_certificate_revocations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM rogue_certificate_revocations t),
  'dynamic_secret_lease_access', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM dynamic_secret_lease_access t),
  'credential_usage', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM credential_usage t),
  'credential_usage_sources', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM credential_usage_sources t),
  'credential_usage_gaps', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM credential_usage_gaps t),
  'credential_usage_windows', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM credential_usage_windows t),
  'discovery_finding_secret_moves', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM discovery_finding_secret_moves t),
  'secret_projects', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_projects t),
  'secret_project_environments', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_project_environments t),
  'secret_project_members', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_project_members t),
  'secret_scoped_syncs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_scoped_syncs t),
  'secret_scoped_sync_keys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_scoped_sync_keys t),
  'secret_scoped_sync_deletes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_scoped_sync_deletes t),
  'secret_deliveries', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_deliveries t),
  'secret_migrations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_migrations t),
  'secret_migration_objects', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_migration_objects t),
  'secret_migration_consumer_reads', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_migration_consumer_reads t),
  'rehearsal_scenarios', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM rehearsal_scenarios t),
  'rehearsal_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM rehearsal_runs t)
) || jsonb_build_object(
  -- The third object is full (50 tables, 100 arguments): A251 starts a fourth.
  'access_bundles', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_bundles t),
  'access_bundle_grants', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_bundle_grants t),
  'access_bundle_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_bundle_runs t),
  'access_bundle_activity', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_bundle_activity t),
  'switching_imports', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM switching_imports t),
  'switching_import_rows', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM switching_import_rows t),
  'switching_waves', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM switching_waves t),
  'switching_wave_rows', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM switching_wave_rows t),
  'adcs_request_decisions', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM adcs_request_decisions t),
  'external_ca_held_issues', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM external_ca_held_issues t),
  'certificate_key_vault_disables', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM certificate_key_vault_disables t),
  'incident_closures', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM incident_closures t),
  'pam_session_recordings', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_session_recordings t),
  'pam_session_recording_chunks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_session_recording_chunks t),
  'pam_account_health', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_account_health t),
  'pam_access_templates', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_access_templates t),
  'pam_emergency_responders', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_emergency_responders t),
  'pam_emergency_grants', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_emergency_grants t),
  'pam_discovery_sources', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_discovery_sources t),
  'pam_discovery_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_discovery_runs t),
  'pam_discovery_run_changes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_discovery_run_changes t),
  'pam_discovered_accounts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_discovered_accounts t),
  'pam_imported_accounts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_imported_accounts t),
  'pam_checkouts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_checkouts t),
  'pam_folders', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_folders t),
  'service_account_hosts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_hosts t),
  'service_account_host_scans', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_host_scans t),
  'windows_local_account_scans', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM windows_local_account_scans t),
  'windows_local_account_rotations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM windows_local_account_rotations t),
  'service_account_rotations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_rotations t),
  'service_account_rotation_steps', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_rotation_steps t),
  'service_account_rotation_manifests', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_rotation_manifests t),
  'service_account_rotation_manifest_pages', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_rotation_manifest_pages t),
  'service_account_rotation_manifest_hosts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_rotation_manifest_hosts t),
  'service_account_rotation_manifest_entries', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM service_account_rotation_manifest_entries t),
  'pam_auto_approval_rules', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_auto_approval_rules t),
  'cloud_machine_changes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM cloud_machine_changes t),
  'pam_command_actions', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_command_actions t),
  'pam_signin_records', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_signin_records t),
  'pam_account_flags', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_account_flags t),
  'pam_gateway_pools', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_gateway_pools t),
  'workload_jwt_keys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM workload_jwt_keys t),
  'aws_honey_trail_objects', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM aws_honey_trail_objects t),
  'slack_installs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM slack_installs t),
  'slack_user_links', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM slack_user_links t),
  'slack_approval_messages', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM slack_approval_messages t),
  'mdm_device_check_ins', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM mdm_device_check_ins t),
  'factory_batches', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM factory_batches t),
  'factory_birth_certificates', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM factory_birth_certificates t),
  '_trstctl_snapshot_set', jsonb_build_object(
    'id', $1::text,
    'covered_seq', $2::bigint,
    'tenant_count', $3::integer,
    'tenant_set_sha256', $4::text,
    'captured_at', $5::timestamptz
  )
) || jsonb_build_object(
  'host_file_changes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM host_file_changes t),
  -- The fourth object is full (49 tables and the snapshot set, 100
  -- arguments): N1-L2 starts a fifth.
  'tenant_personal_keys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_personal_keys t),
  'issuer_moves', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM issuer_moves t),
  'external_ca_order_notes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM external_ca_order_notes t),
  'external_ca_checks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM external_ca_checks t),
  'broker_agents', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM broker_agents t),
  'workload_identities', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM workload_identities t),
  'secret_project_removed_writers', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM secret_project_removed_writers t),
  'ownership_role_answers', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ownership_role_answers t),
  'installation_checks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM installation_checks t),
  'expiry_interim_responders', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM expiry_interim_responders t),
  'notification_responses', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM notification_responses t),
  'cbom_tls_coverage', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM cbom_tls_coverage t),
  'application_catalog_reviews', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM application_catalog_reviews t),
  'ca_account_order_observations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_account_order_observations t),
  'adcs_ca_pending_requests', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM adcs_ca_pending_requests t),
  'mdm_check_in_waves', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM mdm_check_in_waves t),
  'code_signing_key_certificates', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM code_signing_key_certificates t),
  'code_signing_key_states', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM code_signing_key_states t),
  'code_signing_transparency_entries', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM code_signing_transparency_entries t),
  'ca_upstream_standing_approvals', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_upstream_standing_approvals t),
  'access_bundle_standing_approvals', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM access_bundle_standing_approvals t),
  'provider_billing_sync_pushes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_billing_sync_pushes t),
  'provider_psa_tickets', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_psa_tickets t),
  'itsm_tickets', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM itsm_tickets t),
  'provider_rmm_devices', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_rmm_devices t),
  'provider_doc_records', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM provider_doc_records t),
  'ssh_certificate_revocations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ssh_certificate_revocations t),
  'listener_session_observations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM listener_session_observations t),
  'pam_session_approval_links', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_session_approval_links t),
  'pam_account_health_checks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_account_health_checks t),
  'agent_certificate_bindings', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM agent_certificate_bindings t),
  'code_signing_keys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM code_signing_keys t),
  'projection_applied_event_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM projection_applied_event_receipts t),
  'kubernetes_cluster_controllers', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM kubernetes_cluster_controllers t),
  'ca_crl_parts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ca_crl_parts t),
  'tenant_acme_caa_policy', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_acme_caa_policy t),
  'tenant_single_operator', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_single_operator t),
  'tenant_provider_permissions', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_provider_permissions t),
  'install_state', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM install_state t),
  'setup_secrets', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM setup_secrets t),
  'local_credentials', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM local_credentials t),
  'tenant_local_signin_policy', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_local_signin_policy t),
  'local_passkey_accounts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM local_passkey_accounts t),
  'local_passkeys', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM local_passkeys t),
  'administrator_invitations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM administrator_invitations t),
  'local_passkey_revocations', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM local_passkey_revocations t),
  'sso_people', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM sso_people t),
  'tenant_setup_preferences', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_setup_preferences t),
  'tenant_provider_work_changes', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_provider_work_changes t)
) || jsonb_build_object(
  -- The fifth object is full: the incidents of compromise start a sixth.
  'compromise_incidents', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM compromise_incidents t),
  'compromise_incident_covers', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM compromise_incident_covers t),
  'breakglass_offline_receipts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM breakglass_offline_receipts t),
  'tenant_removed_deciders', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_removed_deciders t),
  'ordered_rollouts', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ordered_rollouts t),
  'ordered_rollout_runs', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ordered_rollout_runs t),
  'ordered_rollout_units', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ordered_rollout_units t),
  'ordered_rollout_key_copies', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM ordered_rollout_key_copies t),
  'pam_recording_holds', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM pam_recording_holds t),
  'tenant_sign_in_checks', (SELECT coalesce(jsonb_agg(to_jsonb(t.*)), '[]'::jsonb) FROM tenant_sign_in_checks t)
)`
		var payload []byte
		if err := tx.QueryRow(ctx, payloadSQL,
			metadata.ID, int64(metadata.CoveredSequence), // #nosec G115 -- the projection sequence is stored in a PostgreSQL bigint throughout this file (CWE-190)
			metadata.TenantCount, metadata.TenantSetSHA256, metadata.CapturedAt,
		).Scan(&payload); err != nil {
			return fmt.Errorf("store: capture snapshot payload: %w", snapshotLimit(err))
		}
		defer secret.Wipe(payload)
		encoded, err := protectSnapshotPayload(ctx, tenantID, metadata, payload, provider)
		if err != nil {
			return fmt.Errorf("store: protect snapshot payload: %w", err)
		}
		// Upsert the single per-tenant snapshot row. tenant_id is written explicitly and
		// the RLS WITH CHECK confirms it matches the GUC, so the row is this tenant's.
		_, err = tx.Exec(ctx,
			`INSERT INTO read_model_snapshots (tenant_id, covered_seq, format_version, payload, created_at)
			      VALUES ($1, $2, $3, $4, now())
			 ON CONFLICT (tenant_id) DO UPDATE
			      SET covered_seq = EXCLUDED.covered_seq,
			          format_version = EXCLUDED.format_version,
			          payload = EXCLUDED.payload,
			          created_at = now()`,
			tenantID, int64(coveredSeq), SnapshotFormatVersion, encoded) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
		if err != nil {
			return fmt.Errorf("store: write snapshot: %w", snapshotLimit(err))
		}
		return nil
	})
}

// LatestSnapshotOffset returns the one projection head covered by a complete v22
// snapshot generation. Completeness is proven from the rows themselves: every row
// must name the same capture ID/head/count/set digest, and recomputing the digest
// over the actual tenant IDs must match. Missing, mixed, legacy, or partial sets
// return ErrNoSnapshot, so a cold database replays sanitized history from its zero
// checkpoint instead of trusting a surviving neighbor's positive offset.
func (s *Store) LatestSnapshotOffset(ctx context.Context) (uint64, error) {
	set, err := readCompleteSnapshotSet(ctx, s.pool)
	if err != nil {
		return 0, err
	}
	return set.metadata.CoveredSequence, nil
}

func readCompleteSnapshotSet(
	ctx context.Context,
	querier snapshotSetQuerier,
) (completeSnapshotSet, error) {
	//trstctl:system-query — cross-tenant read of reconstructible snapshot metadata; tenant IDs are used only to prove the exact complete capture set before a system restore (AN-1 exemption).
	rows, err := querier.Query(ctx, `SELECT tenant_id::text, covered_seq,
		payload -> $2, payload -> 'tenants'
		FROM read_model_snapshots
		WHERE format_version = $1
		ORDER BY tenant_id`, SnapshotFormatVersion, snapshotSetPayloadKey)
	if err != nil {
		return completeSnapshotSet{}, fmt.Errorf("store: read snapshot set metadata: %w", err)
	}
	defer rows.Close()

	var out completeSnapshotSet
	seen := make(map[string]struct{})
	for rows.Next() {
		var (
			tenantID        string
			coveredSeq      int64
			raw             []byte
			registrationRaw []byte
		)
		if err := rows.Scan(&tenantID, &coveredSeq, &raw, &registrationRaw); err != nil {
			return completeSnapshotSet{}, err
		}
		// A complete capture contains exactly its own live registration. An
		// absent/empty array otherwise inserts zero rows without a SQL error,
		// permanently losing service authority below the captured checkpoint.
		var registrations []struct {
			TenantID string `json:"tenant_id"`
		}
		if err := json.Unmarshal(registrationRaw, &registrations); err != nil ||
			len(registrations) != 1 || registrations[0].TenantID != tenantID {
			return completeSnapshotSet{}, ErrNoSnapshot
		}
		if coveredSeq < 0 || len(raw) == 0 {
			return completeSnapshotSet{}, ErrNoSnapshot
		}
		var metadata snapshotSetMetadata
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return completeSnapshotSet{}, ErrNoSnapshot
		}
		metadata.CapturedAt = metadata.CapturedAt.UTC()
		parsedID, err := uuid.Parse(metadata.ID)
		if err != nil || parsedID.String() != metadata.ID || metadata.TenantCount <= 0 ||
			metadata.CoveredSequence != uint64(coveredSeq) ||
			len(metadata.TenantSetSHA256) != 64 {
			return completeSnapshotSet{}, ErrNoSnapshot
		}
		if _, duplicate := seen[tenantID]; duplicate {
			return completeSnapshotSet{}, ErrNoSnapshot
		}
		seen[tenantID] = struct{}{}
		if len(out.tenantIDs) == 0 {
			out.metadata = metadata
		} else if metadata != out.metadata {
			return completeSnapshotSet{}, ErrNoSnapshot
		}
		out.tenantIDs = append(out.tenantIDs, tenantID)
	}
	if err := rows.Err(); err != nil {
		return completeSnapshotSet{}, err
	}
	if len(out.tenantIDs) == 0 || len(out.tenantIDs) != out.metadata.TenantCount {
		return completeSnapshotSet{}, ErrNoSnapshot
	}
	// ORDER BY tenant_id already gives the canonical order. Sort defensively so a
	// future query refactor cannot weaken the digest proof by changing row order.
	sort.Strings(out.tenantIDs)
	basis := []byte("trstctl:read-model-snapshot-tenant-set:v1\x00" + strings.Join(out.tenantIDs, "\x00"))
	if crypto.SHA256Hex(basis) != out.metadata.TenantSetSHA256 {
		return completeSnapshotSet{}, ErrNoSnapshot
	}
	return out, nil
}

// RestoreSnapshotsTx truncates the event-sourced read model and reloads every
// tenant's snapshot rows into it on the caller's transaction (SPINE-007). It is the
// boot/DR rehydration primitive: after it returns, the read model holds exactly what
// the snapshots captured (as-of each tenant's covered offset), and the caller replays
// the tail after the lowest covered offset to bring it fully current.
//
// It runs as the owner (system) role on the rebuild's transaction — it must TRUNCATE
// and write every tenant's rows in one pass, exactly like RebuildReadModelTx — so RLS
// is bypassed; every INSERT carries tenant_id explicitly (the snapshot row's
// tenant_id), so AN-1 holds. Restoring is atomic with the truncate: a failure rolls
// back to the prior read model rather than leaving a half-loaded inventory.
//
// The live tenant registration is restored with its original event sequence.
// Its registration event normally precedes the covered offset, so tail replay
// cannot reconstruct it. Later offboard events still erase it. Each per-table reload
// uses jsonb_populate_recordset against the table's own row type, so every column
// type (text[], timestamptz, jsonb, derived status columns) is reconstructed exactly.
func (s *Store) RestoreSnapshotsTx(ctx context.Context, tx pgx.Tx, protection ...SnapshotProtection) (restored int, err error) {
	provider, err := snapshotProtectionArgument(protection)
	if err != nil {
		return 0, err
	}
	// Validate completeness on the caller's exact restore transaction BEFORE the
	// destructive truncate. A target snapshot deleted by privacy preparation leaves
	// its neighbors stamped with the old larger tenant set, so this returns
	// ErrNoSnapshot and the caller replays sanitized history from its checkpoint.
	complete, err := readCompleteSnapshotSet(ctx, tx)
	if err != nil {
		return 0, err
	}
	// 2) Load every known-format tenant snapshot, parents before children. We read all
	// snapshot payloads first (one query), then insert per tenant per table.
	// cross-tenant by design: the boot/DR restore rehydrates EVERY tenant's read model
	// in one pass (owner role, like RebuildReadModelTx); each tenant's rows are then
	// re-inserted under that tenant's id, so AN-1 holds even with RLS bypassed here.
	rows, err := tx.Query(ctx,
		//trstctl:system-query — cross-tenant read of all tenants' snapshots for the boot/DR restore; owner role, not under RLS (AN-1 exemption).
		`SELECT tenant_id, payload FROM read_model_snapshots
		 WHERE format_version = $1 AND payload -> $2 ->> 'id' = $3
		 ORDER BY tenant_id`,
		SnapshotFormatVersion, snapshotSetPayloadKey, complete.metadata.ID)
	if err != nil {
		return 0, fmt.Errorf("store: read snapshots for restore: %w", err)
	}
	type snap struct {
		tenantID string
		payload  []byte
	}
	var snaps []snap
	defer func() {
		for _, sn := range snaps {
			secret.Wipe(sn.payload)
		}
	}()
	for rows.Next() {
		var sn snap
		if err := rows.Scan(&sn.tenantID, &sn.payload); err != nil {
			rows.Close()
			return 0, err
		}
		snaps = append(snaps, sn)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for index := range snaps {
		opened, err := openSnapshotPayload(ctx, snaps[index].tenantID, complete.metadata, snaps[index].payload, provider)
		if err != nil {
			if errors.Is(err, ErrSnapshotErased) {
				return 0, &snapshotErasedGeneration{captureID: complete.metadata.ID}
			}
			return 0, err
		}
		secret.Wipe(snaps[index].payload)
		snaps[index].payload = opened
	}
	if err := preserveIndependentAttestationsTx(ctx, tx); err != nil {
		return 0, err
	}
	// All payloads and owners are authenticated before the first replacement.
	if _, err := tx.Exec(ctx, `TRUNCATE `+joinReadModel()+` CASCADE`); err != nil {
		return 0, fmt.Errorf("store: truncate read model for snapshot restore: %w", err)
	}
	for _, sn := range snaps {
		// Set the tenant GUC so any tenant-scoped logic sees the right tenant during the
		// reload (the inserts themselves carry tenant_id explicitly; the owner role
		// bypasses RLS, exactly like the atomic rebuild).
		if _, err := tx.Exec(ctx, "SELECT set_config('trstctl.tenant_id', $1, true)", sn.tenantID); err != nil {
			return 0, fmt.Errorf("store: set tenant for snapshot restore: %w", err)
		}
		for _, table := range snapshotTables {
			// Insert the table's rows from the payload's per-table array using the table's
			// own row type, so every column is reconstructed with the correct type. The
			// `-> table` extracts that table's array; jsonb_populate_recordset(null::table,
			// arr) turns it into a typed rowset. A NULL/absent array yields no rows.
			// cross-tenant restore (owner role, like RebuildReadModelTx): rows come from
			// THIS tenant's snapshot blob, carry their own tenant_id, and the
			// trstctl.tenant_id GUC is set above, so each lands under the correct tenant.
			sql := fmt.Sprintf(
				//trstctl:system-query — cross-tenant snapshot reload into the read model; owner role, not under RLS; each row carries its tenant_id (AN-1 exemption).
				`INSERT INTO %s SELECT (jsonb_populate_recordset(NULL::%s, $1::jsonb -> $2)).*`,
				table, table)
			if table == "certificates" {
				// Only the trusted owner-role full snapshot replacement may
				// preserve captured metadata order. The trigger independently
				// checks owner identity and the held AccessExclusive relation lock.
				if _, err := tx.Exec(ctx, `SET LOCAL trstctl.certificate_snapshot_restore = 'true'`); err != nil {
					return 0, err
				}
			}
			if _, err := tx.Exec(ctx, sql, sn.payload, table); err != nil {
				return 0, fmt.Errorf("store: restore snapshot rows into %s: %w", table, err)
			}
			if table == "certificates" {
				if _, err := tx.Exec(ctx, `SET LOCAL trstctl.certificate_snapshot_restore = 'false'`); err != nil {
					return 0, err
				}
			}
		}
		restored++
	}
	if restored != complete.metadata.TenantCount {
		return 0, ErrNoSnapshot
	}
	if err := restoreIndependentAttestationsTx(ctx, tx); err != nil {
		return 0, err
	}
	return restored, nil
}

// deleteTenantSnapshotTx removes one tenant's disposable derived cache inside a
// caller-owned transaction and returns the exact physical row count (zero or one).
// Privacy preparation uses this primitive so cache deletion, its crash marker, and
// the non-PII count evidence commit or roll back together.
func deleteTenantSnapshotTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID string,
) (int, error) {
	tag, err := tx.Exec(ctx,
		`DELETE FROM read_model_snapshots WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("store: delete tenant read-model snapshot: %w", err)
	}
	deleted := tag.RowsAffected()
	if deleted < 0 || deleted > 1 {
		return 0, fmt.Errorf("store: tenant snapshot deletion changed %d rows", deleted)
	}
	return int(deleted), nil
}

func (s *Store) tenantSnapshotCount(ctx context.Context, tenantID string) (int, error) {
	var count int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*) FROM read_model_snapshots WHERE tenant_id = $1`,
			tenantID,
		).Scan(&count)
	})
	return count, err
}

// DeleteAllSnapshots removes every read-model snapshot (SPINE-007). It is used by an
// explicit Rebuild (the read model is re-derived from sequence 0, so any snapshot is
// stale relative to the rebuilt state and would mislead the next boot) and is
// available to operators/tests that want to force a full-replay boot to prove the log
// remains the source of truth. It is a system (RLS-bypassing) write.
func (s *Store) DeleteAllSnapshots(ctx context.Context) error {
	//trstctl:system-query — cross-tenant by design: a full Rebuild invalidates ALL tenants' snapshots at once (they are stale relative to the from-zero rebuild); runs on the pool, not under RLS (AN-1 exemption).
	if _, err := s.pool.Exec(ctx, `DELETE FROM read_model_snapshots`); err != nil {
		return fmt.Errorf("store: delete snapshots: %w", err)
	}
	return nil
}

// SnapshotCount returns how many read-model snapshots are currently stored. It backs
// tests asserting a snapshot was (or was not) written and lets the boot path log how
// many tenants it rehydrated. It is a system (RLS-bypassing) read.
func (s *Store) SnapshotCount(ctx context.Context) (int, error) {
	var n int
	//trstctl:system-query — cross-tenant by design: counts snapshots across ALL tenants (a fleet/boot diagnostic); runs on the pool, not under RLS (AN-1 exemption).
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM read_model_snapshots`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count snapshots: %w", err)
	}
	return n, nil
}
