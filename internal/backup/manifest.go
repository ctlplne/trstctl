// SPDX-License-Identifier: BUSL-1.1

package backup

import "trstctl.com/trstctl/internal/store"

// The backup-set manifest (SF.4). Disaster recovery is only trustworthy if every
// persistent store is accounted for, so this manifest classifies each PostgreSQL
// table by HOW it is recovered. The manifest test enforces that the classified
// set is exactly the set of tables the migrations create — so a new persistent
// store cannot be added without a deliberate decision about how it is backed up
// and restored. This turns the "any new persistent store joins the backup set"
// convention from prose into an enforced contract.
//
// Recovery classes:
//
//   - RecoveredByLogRebuild — pure projections of the event log (AN-2). The event
//     log is the backup; on restore these are truncated and re-derived by
//     projections.Rebuild. This set must equal store.ReadModelTables (the manifest
//     test asserts it), so a projection table can never drift out of the rebuild.
//   - RecoveredFromPostgresBackup — independent state plus durable receivers whose
//     exact rows are needed during restore preflight (tokens, discovery inventory,
//     attestations, the outbox, idempotency keys, audit checkpoints, …). Recovered
//     from the PostgreSQL dump in the backup set.
//   - Ephemeral — state that is NOT required to recover and regenerates on its own
//     (rate-limit token buckets). Captured incidentally by the PostgreSQL dump but
//     never depended on for a correct restore.
//   - TargetLocal — durable recovery admission and proof state owned by the
//     destination. It must survive a target import but must never come from the
//     source PostgreSQL artifact.

// RecoveredByLogRebuild is the event-sourced read model; the event-log backup +
// projections.Rebuild restores it.
var RecoveredByLogRebuild = append([]string(nil), store.ReadModelTables...)

// RecoveredFromPostgresBackup is independent persistent state restored from the
// PostgreSQL dump in the backup set.
var RecoveredFromPostgresBackup = []string{
	"api_tokens",
	// A quarantine is a durable service-admission denial. Full log replay may
	// rediscover a poison event, but retained history can be privacy-erased;
	// restore the marker with PostgreSQL so service never opens on an unsafe
	// partial read model after a backup restore.
	"projection_tenant_quarantines",
	// An erasure that the database refused waits here to be tried again. Restore it
	// with PostgreSQL, so that an owed erasure is not forgotten with its marker.
	"projection_held_erasures",
	// CA signer-handle first-writer claims and retired digests are independent
	// security authority. A log replay cannot reconstruct a reservation that
	// committed before its CA event append.
	"ca_signer_handle_claims",
	// Exact IdP logout assertions and callback cutoffs must survive a database
	// restore; they cannot be reconstructed from event projections.
	"oidc_logout_receipts",
	// First-writer revocation commands and terminal denial tombstones must
	// survive restores independently of the token read model and event log.
	"api_token_revocation_commands",
	// A pending CA cancellation denies signing before its event projection.
	"ca_ceremony_cancel_commands",
	// A release command can commit before its event append. Keep the exact
	// pending first-writer fence across restore and projection rebuild.
	"ca_ceremony_effect_commands",
	// A Provider suspension denies service before its event projects.
	"provider_suspend_commands",
	// Attester trust removal blocks new proofs before its event projects.
	"workload_attester_trust_commands",
	"workload_attester_trust_receipts",
	// Terminal identity admission remains denied before lifecycle projection.
	"identity_terminal_commands",
	"identity_terminal_receipts",
	// Revocation denial and exact recoverable commands survive restore.
	"certificate_revocation_authority_commands",
	"certificate_revocation_authority_fences",
	// A pending agent removal denies old mTLS authority before its source event
	// reaches the read model; restore its exact first-writer command.
	"agent_removal_commands",
	// Pending member removal is immediate denial authority; completed opaque
	// subject markers retain replay order independently of the read model.
	"tenant_member_offboard_commands",
	// A pending member role update is a first-writer cookie authority fence.
	"tenant_member_upsert_commands",
	// Machine-login method disable and pending enable must survive restore
	// independently of the replayable operator read model.
	"machine_auth_method_commands",
	// The per-account CloudTrail lookup slot is independent PostgreSQL quota
	// coordination. Replay cannot reconstruct its next allowed time; restoring
	// it prevents a recovery from immediately bursting past AWS lookup limits.
	"aws_honey_cloudtrail_slots",
	"agent_bootstrap_tokens",
	// A3 credential redemptions. Independent persistent state, not a log
	// projection: nothing in the event log can rebuild WHICH attempt already
	// redeemed, and that fact is the single-use gate itself. Losing it would
	// make every in-flight attempt redeemable a second time after a restore —
	// so it is restored from the PostgreSQL dump like the bootstrap tokens it
	// sits beside, and for the same reason.
	"agent_job_credential_redemptions",
	// A1 signed job receipts. The event log carries every receipt — statement,
	// signature and signer fingerprint travel on agent.job.executed,
	// agent.job.failed and agent.job.receipt.rejected — so in principle this
	// could be rebuilt from a replay. There is no projector that does it: the
	// rows are written by the report handler alongside the event. Classifying
	// it as a log projection would therefore be a claim about a rebuild that
	// does not happen, and the first person to find out would be an operator
	// whose receipt history came back empty after a restore. It is restored
	// from the PostgreSQL dump, honestly, until a projector exists.
	"agent_job_receipts",
	// Original agent recipients are operational outbox authority. Neither
	// lease reclamation nor event replay can reconstruct a lost binding.
	"agent_job_attempt_bindings",
	"agent_job_operator_releases",
	// A122: an appliance's own reference for a job's key request (ISE's CSR
	// ID). Operational state beside the outbox it belongs to; replay cannot
	// rebuild it, and losing it would orphan the request on the appliance.
	"agent_job_appliance_references",
	"attestations",
	// audit_checkpoints is a dual-recovery receiver. The PostgreSQL copy is paired
	// with the event artifact so full restore can prove hidden tenant prefixes are
	// complete before mutation; audit.archived v2 also reconstructs the row during
	// an event-only projection rebuild.
	"audit_checkpoints",
	"credentials",
	"ct_log_checkpoints",
	"ct_watched_domains",
	// Migration 0072 backfilled immutable revisions for deployment targets that
	// predate deployment_target.upserted events. The event log therefore cannot
	// reconstruct the complete target history; both halves restore together from
	// the same PostgreSQL backup cut.
	"deployment_target_revisions",
	"deployment_targets",
	"federation_peer_checkpoints",
	"idempotency_keys",
	// A consumed Intune-style SCEP JWS nonce is a single-use security receiver.
	// No event contains the complete spent set, so log replay cannot rebuild
	// it. Restoring the exact tenant-scoped hashes prevents a challenge from
	// becoming usable again after disaster recovery.
	"mdm_scep_nonce_fences",
	"issuance_approval_requests",
	"issuance_approvals",
	"outbox",
	// Failed account-rotation attempts retain their retry backoff across a
	// restore, so the recovered worker does not immediately repeat them.
	"pam_account_rotation_retries",
	// A278: a gateway's recording chunk staged with its outbox entry in one
	// transaction, until the outbox worker stores it in the object store and
	// deletes the row. Delivery state like the outbox: a chunk not yet stored
	// is recovered with its entry from the PostgreSQL dump and delivered again.
	"pam_recording_uploads",
	"policy_bindings",
	// Per-tenant policy command serialization uses a durable lock row. Restore
	// the row so a recovered replica can acquire the same tenant lock.
	"policy_version_tenant_locks",
	// This event-populated AN-5 receiver deliberately survives read-model rebuild:
	// a pending raw Idempotency-Key still needs the exact canonical erasure
	// response and request binding even before or independently of projection.
	"privacy_subject_erasure_operations",
	// The staged privacy-generation crash marker is independent cross-store
	// recovery authority. A healthy capture refuses while any row is active, but
	// classifying it as PostgreSQL state makes restore behavior explicit and keeps
	// externally produced/older artifacts from silently dropping that authority.
	"privacy_subject_erasure_preparations",
	"secret_shares",
	"vault_cubbyhole",
	// Approved target fences are the durable bridge across a broker ACK / SQL
	// rollback. They are independent command state, not event-derived read models;
	// restore must preserve the exact event bytes and already-claimed capability.
	"approved_target_event_fences",
	// Exact application-secret mutation receipts commit beside the sealed primary
	// state. They survive approval read-model rebuilds so the same target event is
	// re-consumed without rotating or deleting the secret twice.
	"application_secret_mutation_fences",
	"application_secret_import_batches",
	"application_secret_import_name_fences",
	"application_secret_tenant_epochs",
	"application_secret_rewrap_gates",
	"application_secret_mutation_receipts",
	"application_secret_import_receipts",
	// One bounded row per tenant retains the UUID-ring position and live-replica
	// lease for fair scheduled-rotation scans. It is operational PostgreSQL
	// authority, not an event-derived schedule projection.
	"secret_rotation_schedule_scan_cursors",
	// One row per outer run-due Idempotency-Key freezes the PostgreSQL cutoff,
	// ring start, row_started snapshot, logical budgets, ordered receipt, and
	// canonical terminal HTTP bytes. Its FK to idempotency_keys gives it the same
	// retention/reuse lifecycle, so both rows must cross a full restore together.
	"secret_rotation_schedule_ticks",
	// Immutable per-tick work membership and tuples. These rows cascade with the
	// outer tick but must be captured/restored explicitly so a resumed ordinal can
	// never be reconstructed from a mutable schedule projection.
	"secret_rotation_schedule_tick_rows",
	// One row binds an exact scheduled-rotation due edge before its canonical
	// application-secret event/outbox is committed. It is an independent AN-5
	// crash receiver with an operational lease, not a read-model snapshot: losing
	// it could rerun an already-started command after retained-event reconciliation.
	"secret_rotation_schedule_commands",
	// A14/A15: static-provider rotation commands hold the sealed staged
	// credential between phases; losing them would strand a live successor
	// with no retirement record.
	"secret_static_rotation_commands",
	"secret_store",
	"secret_store_versions",
	// A236-L4: deleted secrets kept, sealed, for the retention window; like the
	// live store they are never derived from the event log.
	"secret_store_tombstones",
	"secret_store_tombstone_versions",
	"ssh_keys",
	// L3: white-label branding. RecoveredFromPostgresBackup — an operator's
	// presentation choice, never derived from the event log, and a rebuild that
	// lost it would silently show every customer our name instead of theirs.
	"tenant_branding",
	// L4: silo placement and residency. RecoveredFromPostgresBackup — it is an
	// operator's placement decision, never derived from the event log, and a
	// rebuild that lost it would silently revert every tenant to the shared
	// default.
	"tenant_silos",
	// A125: the sealed transit keyrings every replica shares. Independent
	// state by design: key bytes are never event-sourced, so a log replay
	// cannot rebuild them, and losing them would leave every transit
	// ciphertext undecryptable.
	"transit_keyrings",
	// A198: the deployment KEK's generations, wrapped. Losing the row would
	// leave every data key a rotation moved to a later generation
	// undecryptable. The operator tenant's deployment.kek.* history carries
	// the same snapshots, and replaying it re-applies them in sequence order.
	"deployment_kek_domain",
	// N0220: each tenant's subject-reference key salt. Never event-sourced, so
	// a replay cannot rebuild it; a restore that lost it would give the tenant
	// a new key and every stored reference would stop matching.
	"tenant_privacy_ref_keys",
	// C0432: the installation's ID and license clock floor. Minted once and
	// never event-sourced, so a replay cannot rebuild it; a restore that lost
	// it would mint a new ID and the installation's license would stop
	// matching.
	"installation_identity",
	// The certificates of the deployment's own CAs. The certificate files and the
	// signer's keys restore the CA itself; losing this table would lose the earlier
	// certificates that issued leaves name.
	"own_ca_certificates",
	// L2: provider-plane billing meters. RecoveredFromPostgresBackup, NOT a log
	// projection — usage is counted from live activity, never replayed from the
	// event log, so a rebuild cannot reconstruct it. Losing these to a
	// classification mistake means a provider cannot invoice for the period,
	// and the coverage row is what would have told them the figure was short.
	"provider_usage_meters",
	"provider_usage_coverage",
	// L2: durable per-customer quotas. RecoveredFromPostgresBackup — a limit is
	// a provider's decision written through the provider plane, no event
	// replays it, and losing it fails OPEN: the customer's caps silently
	// vanish and creation is unbounded again, which is the pre-durability
	// defect reintroduced by a restore.
	"provider_tenant_quotas",
	// L1: Provider operator lifecycle. The full-binary EE projection CAN rebuild
	// this table from Provider events, but core's recovery manifest cannot import
	// EE or promise that licensed projection is attached during an event-only
	// restore. The full PostgreSQL artifact therefore carries the projection as
	// a redundant restore receiver; normal full-binary rebuild still erases and
	// replays it from the immutable log.
	"provider_operators",
	// M4: single-use records of machine login tokens. A restore without them
	// would re-admit a still-valid oidc/jwt token once, so the dump carries them.
	"machine_credential_replays",
	// C0093: the first-key bindings of static attestation proofs. A restore
	// without them would let a copied proof bind a new key.
	"attested_proof_bindings",
	// N8: the Slack app's single-use install states and link codes, for the
	// same reason.
	"slack_one_time_codes",
	// M2: Enterprise misuse findings share provider_operators' dual recovery
	// posture: the licensed projection rebuilds them from misuse.finding.detected
	// at boot, and the full PostgreSQL artifact carries the rows for a restore
	// that starts without the governance edition attached.
	"misuse_findings",
	// M2-L2: the tenants' misuse detection policies, the same posture.
	"misuse_policies",
	// M2-L3: the misuse incidents findings open, the same posture.
	"misuse_incidents",
	// A90: custom Provider roles share provider_operators' dual recovery
	// posture: the EE projection rebuilds them from provider.role.* events, and
	// the full PostgreSQL artifact carries the rows for an event-only restore
	// that starts without the Provider edition attached. Losing them fails
	// closed the same quiet way: every operator on a custom role is refused.
	"provider_roles",
	// L1: provider operator delegations use the same dual recovery posture as
	// provider_operators. AUD-62 made normal writes event-sourced; retaining the
	// projected rows in a full backup also preserves pre-AUD-62 bootstrap state
	// when a restore initially starts without the Provider edition attached.
	//
	// The failure mode of losing these is the QUIET one: the plane fails closed,
	// so a restore that dropped the table would leave every operator refused on
	// every customer, reading as "the provider plane is broken" rather than "the
	// grants did not come back". Failing safe is not the same as failing
	// visibly.
	"provider_operator_delegations",
	// Grant episodes are an event-projected history view in the fixed Provider
	// authority partition. Keep the SQL copy beside delegations for a full
	// restore that boots core before the licensed Provider projector attaches.
	// Dropping it would hide superseded grants from the operator's audit view.
	"provider_operator_grant_episodes",
	// Provider's licensed projection can rebuild completion receipts and upgrade
	// state from captured history. A full restore may initially run without that
	// projection, so preserve them alongside the authority rows: losing receipts
	// could let an old grant overwrite a restored revocation; losing upgrade
	// uncertainty could bypass required legacy capture.
	"provider_authority_projection_receipts",
	"provider_authority_projection_state",
	// L3: the durable provider tenant registry uses the same dual recovery
	// posture. The licensed projection rebuilds current history, but core-only
	// restore must retain the PostgreSQL copy, including legacy registry state.
	// Core service admission honors its persisted restrictions even without a
	// Provider attachment; dropping it could reopen a suspended customer.
	"provider_tenants",
	// Provider tenant templates and each customer's last application share
	// provider_roles' dual recovery posture: the EE projection rebuilds them
	// from provider.template.recorded and provider.tenant_template.applied, and
	// the full PostgreSQL artifact carries the rows for a restore that starts
	// without the Provider edition attached. Losing them hides which version a
	// customer was onboarded from, so drift could not be read back.
	"provider_tenant_templates",
	"provider_tenant_template_bindings",
	// MSP-2: each customer's company in each billing target shares the same
	// dual recovery posture: the EE projection rebuilds it from
	// provider.tenant.billing_company.set/.cleared, and the full PostgreSQL
	// artifact carries the rows for a restore that starts without the Provider
	// edition attached. Losing it stops billing pushes until it is remapped;
	// it never routes counts to another customer's company.
	"provider_billing_companies",
	// L4: the break-glass grant ledger with two-person consent state.
	// RecoveredFromPostgresBackup — grants, consents, denials, revocations and
	// use counts are written directly by the plane, never derived from the log.
	// Losing it fails DANGEROUS in one direction: an emergency grant's consent
	// history is the audit trail a regulator asks for, and a restore that
	// dropped it would erase who approved reading into a customer's tenancy.
	"provider_breakglass_grants",
}

// TargetLocal state is durable on the destination and is never imported from
// source. A crash must retain its marker and unresolved admission evidence.
var TargetLocal = []string{
	// Authenticated restore/rebuild proof material belongs to the recovery
	// target and an exact operation. Importing a source's rows would authorize
	// the wrong key state; successful rebuild consumes and clears its own rows.
	"trstctl_recovery.tenant_key_domain_snapshots",
	"trstctl_recovery.recovery_pair_proofs",
	"trstctl_recovery.restore_outbox_pairs",
	"trstctl_recovery.raw_history_journal",
	"trstctl_recovery.restore_markers",
	"trstctl_recovery.restore_activity_tokens",
	"trstctl_recovery.event_ingress_journal",
	// The notice that a restore leaves for administrators belongs to the
	// deployment that was restored, never to the backup that it came from.
	"trstctl_recovery.restore_notices",
}

// Ephemeral state is not required for a correct restore (it regenerates).
var Ephemeral = []string{
	"rate_limits",
	// P15-L7: ACME nonces and finalize claims replicas share. A restore without
	// them only makes a client fetch a new nonce, or lets an order's finalize
	// be claimed again; they expire on their own.
	"acme_nonces",
	"acme_finalize_claims",
	// Browser-session rows are shared runtime revocation/idle-time authority so
	// normal replica changes and rolling restarts do not log an operator out.
	// Disaster recovery may safely discard them: every restored browser must
	// authenticate again, which fails closed and avoids extending a pre-disaster
	// login into the recovered control plane. The PostgreSQL dump may carry these
	// rows incidentally, but restore correctness never depends on them.
	"browser_sessions",
	// Local sign-in failure counters are runtime throttling state; a restore
	// that drops them only forgives earlier failures.
	"local_signin_attempts",
	// A recovery receipt fences cleanup of one live credential revision. An
	// ordinary rebuild preserves it with sessions and counters. On a fresh
	// disaster-recovery target those runtime rows are absent and the credential
	// event recreates the receipt before a new session is issued.
	"local_credential_recovery_receipts",
	"webauthn_challenges",
	// Locators name only live browser cookies. Restored cookies are invalidated,
	// so these are cleared with the browser-session authority on restore.
	"oidc_session_locators",
	// Ten-minute sign-in starts. A restore that drops them only makes a
	// browser start its sign-in again.
	"oidc_prelogin_states",
	// This durable deployment-local red light is recreated by migration and then
	// managed by the restore coordinator. Copying it from the source PostgreSQL
	// artifact would be wrong in both directions: an event-only target must remain
	// fenced, while a full restore clears the target's row only after importing and
	// validating exact receiver authority.
	"secret_sync_recovery_authority",
	// projection_checkpoint is the read-model projection watermark (SPINE-007). On
	// restore the read model is truncated and re-derived by projections.Rebuild,
	// which resets the checkpoint to head — so it is regenerated, never depended on.
	"projection_checkpoint",
	// outbox_reconciliation_checkpoint is the boot repair watermark for deriving
	// missing side-effect intents from the event log (SPINE-003). If it is absent or
	// reset on restore, the reconciler simply scans more history; EnqueueIfAbsent
	// keeps already-restored outbox intents idempotent, so correctness does not
	// depend on preserving this cursor.
	"outbox_reconciliation_checkpoint",
	// read_model_snapshots is a boot/DR optimization (EXC-SCALE-01): a periodic
	// snapshot of the read model at an event offset so boot replays only the tail.
	// It is reconstructible by full replay of the event log (the source of truth,
	// AN-2); a missing/corrupt snapshot degrades to a full Rebuild, never data loss —
	// so it is not required for a correct restore.
	"read_model_snapshots",
	// C0489: where the decoy sign-in watcher stopped in each provider's server
	// log. Without it the watcher reads the current log from its start, as it
	// did before the cursor was saved; it is never needed for a correct restore.
	"decoy_log_cursors",
	// N0064: when the previous MySQL sign-in collection of a source ended.
	// Without it the next collection dates connections from the lookback
	// start, as before; it is never needed for a correct restore.
	"pam_signin_cursors",
	// Sealed copies of private keys that a run of an ordered rollout carries from
	// the key home to a destination, deleted as soon as the destination used them.
	// They are in no backup on purpose: a backup is kept for long, and a run that
	// lost its copies ends or stops and starts again with a new key.
	"ordered_rollout_sealed_copies",
	// What an open session asks its identity provider with, and the last answer: both are
	// asked again after the next sign-in.
	"sign_in_answers", "sign_in_tokens",
}

// RecoveryClass names how a table is recovered in a disaster.
type RecoveryClass string

const (
	ClassLogRebuild     RecoveryClass = "recovered-by-log-rebuild"
	ClassPostgresBackup RecoveryClass = "recovered-from-postgres-backup"
	ClassEphemeral      RecoveryClass = "ephemeral"
	ClassTargetLocal    RecoveryClass = "target-local"
)

// Classify returns the recovery class of a table and whether it is in the
// manifest at all. A persistent table that is not classified is a disaster-
// recovery gap — the manifest test fails on it.
func Classify(table string) (RecoveryClass, bool) {
	for _, t := range RecoveredByLogRebuild {
		if t == table {
			return ClassLogRebuild, true
		}
	}
	for _, t := range RecoveredFromPostgresBackup {
		if t == table {
			return ClassPostgresBackup, true
		}
	}
	for _, t := range Ephemeral {
		if t == table {
			return ClassEphemeral, true
		}
	}
	for _, t := range TargetLocal {
		if t == table {
			return ClassTargetLocal, true
		}
	}
	return "", false
}
