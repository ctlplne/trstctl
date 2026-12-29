# Privacy Data Catalog

This catalog is the human-readable copy of the platform's machine-readable
privacy catalog: direct personal-data locations, why each field exists,
and what the `privacy.subject.erased` and `privacy.retention.enforced`
projections do to tenant read surfaces. Unless noted, a subject-access
export (below) returns every matching row for that location.

| ID | Location | Erasure behavior |
| --- | --- | --- |
| `events.actor.subject` | `events.Actor.Subject` | Tenant audit reads replace erased subjects with subject-ref placeholders. |
| `events.data.subject-values` | `events.Event.Data` | Audit reads redact exact erased subject values from old immutable event payloads. |
| `ssh.revocation.key-ids` | `ssh.cert.revoked.key_id` and `ssh.krl.adopted.key_ids` in event history | Erasure keeps exact key IDs so KRL replay continues to deny revoked SSH certificates. It clears free-text revocation reasons. Avoid personal data in new key IDs; an existing key ID remains in revocation history while its denial must remain effective. |
| `ca_ceremony_effect_commands.pending-actor` | `ca_ceremony_effect_commands.event_actor/event_payload` | A pending CA leaf release retains only the exact actor and event bytes needed to recover an ambiguous append. Subject erasure pseudonymizes matching actors in the command and event; successful projection scrubs the command bytes and keeps opaque digests and the event ID. The release reason is a fixed code, not personal free text. |
| `owners.email` | `owners.name/email/application_id/service/business_unit/escalation_chain/ownership_verified_by` | Export includes every matching ownership-accountability field. Erasure pseudonymizes the owner and verification actor and clears contact, application-model, and escalation values. Retention applies the same cleanup to inactive, unreferenced owners. `environment` stays opaque because it is a deployment classification, not a person. |
| `ownership.assigned.actor-reason` | Immutable event fields `assigned_by/reason`; current `ownership_assignments` rows contain only opaque owner, inventory, event, sequence, and time references. | Event privacy policy pseudonymizes an exact matching actor and clears free-text reason material while preserving opaque decision structure. The current projection contains no copied actor or reason. |
| `ownership_role_answers.person-reason` | Immutable events `ownership.role_asked` and `ownership.role_answered`; current `ownership_role_answers` rows hold a person reference, role, answer time and the free-text reason of a decline. | The event privacy policy clears a reason that contains the subject and keeps references opaque. Erasure of the person clears the reason of each of their answers in the current rows, which hold no address or name. |
| `person_columns.registry` | The registry of `internal/store/privacy_person_columns.go`: about 170 columns such as `created_by`, `requested_by`, `decided_by`, `requester`, `subject` and `reason`, in the records of every domain | Erasure reads the distinct values of each registered column in the tenant and replaces an account name that is the person with the erasure placeholder. In registered free text it replaces only the tokens that are the person, so the text stays non-empty, and it clears the reason of a role the person declined. A rebuild skips the tables it refills, because their events already carry the placeholder. The preview counts the rows under `person_columns`, and the subject export lists each table with the number of rows that name the person. |
| `secret_store_versions.written_by` | `secret_store_versions.written_by/secret_store_tombstone_versions.written_by` | Erasure replaces the writer of each version of a live or deleted secret with the erasure placeholder, through the registry above. |
| `ownership_readiness_exceptions.actor-reason` | `ownership_readiness_exceptions.granted_by/reason/revoked_by/revocation_reason` | Export includes attributed grant/revoke evidence. Erasure pseudonymizes matching actors and clears free text; retention does the same after expiry. Identity, event, grant/expiry, and revocation timestamps remain immutable authority. |
| `tenant_members.subject` | `tenant_members.subject/display_name/email` | Replaces offboarded subjects with erased placeholders. Clears display/contact fields. |
| `sso_people.subject` | `sso_people.subject/display_name/email` | Deletes the person's row on `privacy.subject.erased`. The sign-in event fields are pseudonymized like a member's. |
| `api_tokens.subject` | `api_tokens.subject` | Revokes direct erasure matches. Pseudonymizes expired/revoked token subjects. |
| `identities.name-attributes` | `identities.name/attributes` | Pseudonymizes terminal identity names. Clears attributes. |
| `certificates.subject-sans` | `certificates.subject/sans` | Pseudonymizes terminal certificate subjects. Clears SANs. |
| `certificates.location-source` | `certificates.deployment_location/source` | Clears terminal deployment location and source values. |
| `ssh_keys.comment-location` | `ssh_keys.comment/location` | Clears orphaned, stale SSH key comment and location fields. |
| `attestations.evidence` | `attestations.evidence` | Clears stale evidence JSON. |
| `approvals.actors` | `issuance_approval_requests.requester / issuance_approvals.approver` | Pseudonymizes stale requester and approver subjects. Preserves resource/action evidence. |
| `application_secret_mutation_fences.requester` | `application_secret_mutation_fences.requester_sealed/requester_ref` | `privacy.subject.erased` deletes every matching pre-finalization fence. If exact approval authority is already bound, its requester is atomically pseudonymized and pending/approved authority is superseded first. Approval binding/finalization clears both requester fields; target projection deletes a finalized fence. |
| `application_secret_mutation_fences.actor` | `application_secret_mutation_fences.actor/actor_subject_ref` | The fence keeps the exact authenticated subject and role set needed to reproduce a crash-interrupted event. Erasure deletes matching commands before finalization. After finalization, the history-operation barrier atomically rewrites `actor.subject` and the exact approval requester to the tenant-bound placeholder, preserves roles, clears the selector, and lets target projection delete the fence. |
| `read_model_snapshots.payload` | `read_model_snapshots.payload` | This disposable JSON cache can copy every personal-data field in the tenant read model. Durable erasure preparation deletes the target tenant row in the same SQL transaction as its crash marker and records the exact zero-or-one deletion count. An active marker blocks every replacement writer. |
| `profiles.created-by` | `certificate_profiles.created_by` | Pseudonymizes stale profile author values. |
| `agents.name` | `agents.name` | Pseudonymizes stale agent names. Preserves agent id/status/version. |
| `discovery_findings` (third-party scan sources) | `discovery_findings.ref/provenance/metadata` | Deletes redacted leaked-secret locations from third-party artifact scans after `TRSTCTL_PRIVACY_RETENTION_THIRD_PARTY_SCANS`. Preserves the discovery run record. |
| `agents.offboarding-evidence` | `agents.offboarded_by/offboard_reason` | Erasure pseudonymizes matching offboard actors and clears free-form reasons. Retention clears stale offboarding evidence, keeping agent id/status/version/offboarded_at. |
| `service_account_dependents.actors` | `service_account_hosts.saved_by/service_account_host_scans.queued_by` | Export returns matching selections and scans. Erasure replaces exact matching actors, keeping native authority and signed metadata. The 397-day discovery evidence window pseudonymizes stale selection actors and terminal scan requesters. |
| `honey_tokens.readers` | `honey_tokens.trigger_subject`; `honey_token_readers.reader_ref/first_read_at/last_read_at/reads` (each reader as a tenant-bound one-way reference); the text of `notification.honeytoken` alerts in the outbox | Export includes the decoys the subject read, first or later, with their own reads. Erasure pseudonymizes the decoy's first reader, moves the subject's reader record to their placeholder's reference (the decoy keeps its reader and read counts), and replaces the subject in the text of their alerts, delivered or still waiting; other readers' alerts are kept. An alert's key keeps a one-way digest of its reader. |
| `pam_sessions.subjects` | `pam_sessions.subject/requested_by/reason/audit/attestation/revocation_requested_by/revocation_reason` | Erasure pseudonymizes matching session and revocation actors and clears free-form reasons, audit, and verified-attestation metadata. Revocation attempt keys and closed failure classes contain no credential material. Retention covers terminal PAM session metadata after the access window; `revocation_failed` does not prove target removal. |
| `discovery_findings.triage` | `discovery_findings.triage_actor/triage_reason` | Erasure pseudonymizes matching triage actors and clears free-form triage reasons. Retention covers stale triage metadata once discovery evidence ages out. |
| `discovery_sources.config` | `discovery_sources.config` | Exported as matching JSON values, not rows. Erasure pseudonymizes exact matching JSON string values. Retention clears stale source-config PII paths once discovery evidence ages out. |
| `discovery_findings.metadata` | `discovery_findings.metadata` | Exported as matching JSON values, not rows. Erasure pseudonymizes exact matching JSON string values. Retention clears stale finding-metadata PII paths once discovery evidence ages out. |
| `notification_threshold_deliveries.subject` | `notification_threshold_deliveries.subject/channel` | Erasure pseudonymizes matching threshold-delivery subjects/channels. Retention covers stale threshold-delivery metadata once notification evidence ages out. |
| `incident_executions.operator-evidence` | `incident_executions.created_by/reason/evidence_bundle/failed_targets/rollback_refs` | Erasure pseudonymizes matching operators and clears free-form incident evidence, keeping non-PII status and identity IDs. Retention covers stale incident evidence. |
| `nhi_access_reviews.actors` | `nhi_access_review_campaigns.reviewer_subject/requested_by; nhi_access_review_items.decision_by/decision_reason` | Erasure pseudonymizes matching access-review actors and clears free-form decision metadata. Retention covers stale access-review metadata once governance evidence ages out. |
| `access_change_requests.actors` | `access_change_requests.requester_subject/reason; access_change_request_decisions.approver_subject/reason` | Erasure pseudonymizes matching requester/approver subjects and clears free-form reasons/evidence refs. Retention covers stale access-change metadata once governance evidence ages out. |
| `pam_discovery.actors` | `pam_discovery_sources.saved_by`, `pam_discovery_runs.requested_by`, `pam_discovered_accounts.dismissed_by/dismissed_reason`, `pam_imported_accounts.imported_by/reason` | Erasure pseudonymizes matching discovery source authors, scan requesters, dismissers and importers and clears free-form dismissal and import reasons. Retention keeps a finished scan's requester as a digest after the access window. |
| `discovery_runs.requester` | `discovery_runs.requested_by` | Erasure pseudonymizes matching discovery-run requesters. Retention covers stale requester subjects once discovery evidence ages out. |
| `notification_routing_policies.owner-contact` | `notification_routing_policies.owner_ref/owner_email` | Erasure pseudonymizes matching routing owners and clears contact metadata. Retention covers stale routing owner/contact metadata once routing evidence ages out. |
| `remediation_playbook_runs.operator-evidence` | `remediation_playbook_runs.created_by/reason/evidence_refs/rollback_refs` | Erasure pseudonymizes matching remediation operators and clears free-form evidence, keeping non-PII run state. Retention covers stale remediation evidence. |
| `compliance_report_schedules.recipient` | `compliance_report_schedules.recipient_ref` | Erasure pseudonymizes matching compliance-report recipient references. Retention covers stale recipient references once schedule evidence ages out. |
| `incident_fleet_reissuance_runs.operator-evidence` | `incident_fleet_reissuance_runs.created_by/reason/evidence_bundle/failed_targets/rollback_refs` | Erasure pseudonymizes matching fleet-reissuance operators and clears free-form incident evidence, keeping non-PII run state. Retention covers stale fleet-reissuance evidence. |
| `browser_sessions.pseudonymous-authority` | `browser_sessions.session_hash/subject_hash/created_at/last_seen_at/expires_at/revoked_at` | Stores only tenant-bound digests (keyed with the tenant's reference key; plain SHA-256 for a tenant registered before reference keys existed) needed for shared revocation and idle-time checks. Raw session IDs, subject names, email addresses, and roles never enter this table. Logout or subject offboarding revokes matching rows; tenant offboarding deletes them. Expired rows are removed when that tenant next creates a browser session. |
| `oidc_prelogin.client-metadata` | `oidc_prelogin_states.client_ip/user_agent_digest` | Deletes the pre-login row on consume or TTL expiry; the next sign-in start prunes expired rows (TTL 10 minutes). No read model or event stores the client IP/user-agent digest. |

Default non-audit retention runs every `24h`, using these class windows:
owners `17520h`; identities/certificates/approvals/profiles/attestations
`9528h`; SSH keys/agents/agent offboarding evidence `4320h`; and access
subjects/PAM subjects `2160h`. Governance, discovery, notification,
remediation, compliance-schedule, ownership-exception, and incident free-form evidence follows
the 397-day operational evidence window unless an operator configures a
shorter policy. OIDC pre-login metadata is ephemeral and expires after
`10m`. Browser-session rows expire at the configured browser-session TTL; an
expired cookie cannot authorize a request, and the next session creation for the
same tenant deletes expired rows. Operators can override the other classes via the
`TRSTCTL_PRIVACY_RETENTION_*` settings (`docs/configuration.md`).

## Lifecycle policy version evidence

Policy draft, activation and rollback events retain their author or operator and
review evidence. Subject erasure pseudonymizes the exact actor and clears matching
free-text descriptions, change references, reasons and evidence references. The
version identifiers, module digests and executable Rego source remain unchanged.

Rego can contain an explicit subject in an authorization condition. Erasure does
not rewrite or silently ignore that executable text: if the selected subject
occurs in a stored module, history erasure fails closed before staging a rewrite.
Review the rule and the documented history-retention obligations; a successful
metadata-only rewrite must never be reported as removal of that literal.

## Read-model snapshot cache

Read-model snapshots are accepted only as one complete capture generation. Every
tenant row carries the same projection head, capture ID, expected tenant count,
and digest of the exact sorted tenant IDs. A missing target row, mixed capture,
legacy format, or crash-partial capture is ignored before any read-model table is
truncated; a cold restore then starts from checkpoint zero and replays sanitized
event history. After erasure completion, the periodic writer may create a new
snapshot from the already-sanitized read model.

## In the console (`/privacy`)

The web console exposes this stack as **Evidence privacy** at `/privacy`
(see **[The web console](web-console.md)**). It answers the boundary first:
`privacy:read` can review tenant evidence, `privacy:write` is required to change
retention or erasure evidence, retention is named per catalog entry, and every
request stays inside the current tenant. Exact controls stay in four closed
sections and load only when an operator opens them:

- **Policy and data map** — browse the maintained rows from `GET
  /api/v1/privacy/catalog`, including location, owner, purpose, and retention
  class.
- **Subject rights** — enter a subject and optional reason, then review the exact
  tenant-scoped match at `POST /api/v1/privacy/subject-erasures/preview` before
  erasing. The review returns the normalized request, subject ref, per-class and
  total record counts, archive-attestation and active-legal-hold counts, a
  tenant-bound fingerprint, the later writes, and recovery/verification steps.
  It writes no row or event and makes no external call. Confirmation calls
  `POST /api/v1/privacy/subject-erasures` with the reviewed fingerprint, which
  is refused if the matched records changed since the review, and shows the count erased from the
  `privacy.subject.erased` projection. Export a
  subject's cataloged record counts through `POST
  /api/v1/privacy/subject-exports`. Secret values and token material are not
  rendered. The subject must contain at least three Unicode characters and a
  letter or number. Text matches a complete identity token; JSON matches string
  values rather than keys or punctuation. This keeps nearby names and JSON
  structure from selecting unrelated records.
  The long-running erasure receiver uses its dedicated history/recovery fence;
  it does not hold an idle route-wide tenant-key transaction while rewriting
  history. Its cached HTTP result is still sealed separately under the tenant
  key after completion. If that short sealing step cannot acquire cryptographic
  access, retry the same request with the same `Idempotency-Key`; the durable
  receiver reconciles instead of erasing twice.
- **Archive removal evidence** — inspect or record tenant-scoped proof that a
  backup or signed audit archive was deleted, cryptographically shredded, or
  retained under legal hold through `GET` and `POST` on
  `/api/v1/privacy/archive-erasure-attestations`.
- **Retention jobs** — review the effective tenant cutoffs and exact currently
  eligible counts at `POST /api/v1/privacy/retention-runs/preview`, then confirm
  `POST /api/v1/privacy/retention-runs`. The preview is an effect-free read. The
  history shows run id, cutoffs, affected records, and requester on top of the
  scheduled `24h` default. Already-pseudonymized rows are excluded from later
  affected counts, so a fresh review reflects only work that remains.
  Like direct erasure, the potentially long retention receiver does not hold an
  idle route-wide tenant-key transaction; its idempotency response remains
  independently tenant-sealed and replay-bound.

Opening the page does not eagerly fetch these evidence sets. This keeps the
default view short and avoids moving tenant evidence into the browser before the
operator asks to review that section.

## Data-subject access and portability

Beyond erasure and retention, an operator answering a data-subject
**access / portability** request can export every record tied to a
subject in one tenant-scoped call:

```
POST /api/v1/privacy/subject-exports
{ "subject": "alice@corp.example.com" }
```

The response collects the subject's owners, identities, certificates
(matched on subject CN or SAN), SSH keys, attestations, tenant members,
and API tokens (the token hash is never included — only the principal
subject, scopes, and lifecycle timestamps), plus dual-control approvals
(requester and approver ties) and a per-category `counts` map. It is a
read — it changes no state, carries no `Idempotency-Key`, and reads under
PostgreSQL row-level security for the caller's tenant only: a subject in
another tenant with the same name is never returned. It requires the
`privacy:read` permission.

This is the inverse of subject **erasure**
(`POST /api/v1/privacy/subject-erasures`): export discloses the subject's
data, erasure removes it. Erasure emits `privacy.subject.erased`; export is a
pure read and emits no event.

## Recovery and verification

Direct-data erasure and completed retention pseudonymization are intentionally
irreversible. Recovery therefore means finishing safely, not restoring personal
data:

1. Export any records policy allows you to retain, and record backup or signed
   audit-archive disposition before erasing direct operational data.
2. If an erasure response is interrupted, retry the unchanged request with the
   same `Idempotency-Key`. The durable operation returns the original result
   instead of erasing twice. On restart, trstctl completes any prepared history
   rewrite before normal service resumes.
3. Read the erasure or retention history, repeat the effect-free review, and
   inspect the audit event. The raw subject must be absent while pseudonymized
   security evidence remains verifiable. Raw-subject export and repeat erasure
   review exclude already-pseudonymized member and token rows, so retained
   revocation/offboarding evidence does not look like unfinished erasure work.

An archive `legal_hold` is not silently overridden. The erasure review names
active holds and explains that the held artifact remains; direct operational
erasure and archived-artifact disposition are separate evidence boundaries.
