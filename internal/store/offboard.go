// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/tenancy"
)

// TenantOffboardReceiverKeyPrefix identifies the durable core command receiver.
// It is committed before deletion is appended and disappears only when the
// tenant's SQL erase commits. Its presence therefore blocks new service even
// when an edition projection has already folded the retained deletion event.
const TenantOffboardReceiverKeyPrefix = "trstctl.internal.tenant-offboard.v1/"

// TenantOffboardReceiverExistsTx reads only the specified tenant under the
// caller's transaction/RLS context. Unknown receiver states also fail closed.
func TenantOffboardReceiverExistsTx(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT `+tenantOffboardReceiverExistsSQL, tenantID).Scan(&exists); err != nil {
		return false, fmt.Errorf("store: inspect tenant offboard receiver: %w", err)
	}
	return exists, nil
}

// TenantOffboardPending is a narrow status-command guard. A Provider suspend
// or resume cannot overtake a core erasure request prepared before its event.
func (s *Store) TenantOffboardPending(ctx context.Context, tenantID string) (bool, error) {
	var pending bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		pending, err = TenantOffboardReceiverExistsTx(ctx, tx, tenantID)
		return err
	})
	return pending, err
}

// RequireLiveTenantService requires a current tenant row, no persisted customer
// restriction, and no pending erase. Reading an existing restriction is core
// tenancy enforcement; the licensed plane still owns its management and events.
// Completed erasure removes its receiver too, so receiver absence alone cannot
// authorize an old credential. This is independent of editions and does not
// replace the operation lifetime that excludes concurrent lifecycle changes.
func (s *Store) RequireLiveTenantService(ctx context.Context, tenantID string) error {
	if fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence); fence.answersLive(s, tenantID) {
		return nil
	}
	// The five conditions are read in one statement, in a read-only
	// transaction of its own sent as one round trip, and refused in the order
	// they always were, each naming its own reason.
	return s.tenantQueryRow(ctx, tenantID, liveTenantServiceSQL, []any{tenantID}, func(row pgx.Row) error {
		var state tenantServiceState
		if err := state.scan(row); err != nil {
			return err
		}
		return state.refusal()
	})
}

// liveTenantServiceSQL reads a tenantServiceState.
const liveTenantServiceSQL = `SELECT EXISTS (SELECT 1 FROM tenants WHERE tenant_id=$1),
			EXISTS (SELECT 1 FROM provider_tenants WHERE tenant_id=$1 AND status IS DISTINCT FROM 'active'),
			` + providerSuspendCommandActiveSQL + `,
			` + tenantOffboardReceiverExistsSQL + `,
			COALESCE((SELECT first_failed_seq FROM projection_tenant_quarantines WHERE tenant_id=$1), 0),
			COALESCE((SELECT reason_code FROM projection_tenant_quarantines WHERE tenant_id=$1), '')`

type tenantServiceState struct {
	registered, restricted, suspended, erasing bool
	// stoppedAt is the record that stopped the organization, or zero.
	stoppedAt     int64
	stoppedReason string
}

func (t *tenantServiceState) scan(row pgx.Row) error {
	if err := row.Scan(&t.registered, &t.restricted, &t.suspended, &t.erasing, &t.stoppedAt, &t.stoppedReason); err != nil {
		return fmt.Errorf("store: inspect live tenant service: %w", err)
	}
	return nil
}

// refusal says why the tenant's service is not live, or nil when it is.
func (t *tenantServiceState) refusal() error {
	// The provider_tenants registry is retained during core-only rebuild
	// and in PostgreSQL backups. Removing an edition must not restore a
	// suspended or legacy offboarded customer's access. Ordinary core
	// tenants have no row there; only an explicit active row is
	// unrestricted when a row does exist.
	//
	// Each refusal reads as ErrServiceUnavailable, as it always did, so no caller's
	// answer changes; the reason rides on it for the server.
	switch {
	case !t.registered && t.stoppedAt == 0:
		return tenancy.Refused("the tenant is not registered")
	case t.restricted:
		return tenancy.Refused("the tenant's provider record is not active")
	case t.suspended:
		return tenancy.Refused("a provider suspension is pending or in force")
	case t.erasing:
		return tenancy.Refused("the tenant's erasure is pending")
	case t.stoppedAt > 0:
		return stoppedRefusal(uint64(t.stoppedAt), t.stoppedReason) // #nosec G115 -- a stored event sequence is never negative (CWE-190)
	}
	return nil
}

// The reserved prefix is fixed for every request. Keeping it in the statement
// lets a generic prepared plan use the partial index on erasure receivers.
const tenantOffboardReceiverExistsSQL = `EXISTS (SELECT 1 FROM idempotency_keys
	WHERE tenant_id=$1 AND key LIKE '` + TenantOffboardReceiverKeyPrefix + `%')`

// TenantScopedTables is the authoritative, ordered list of every tenant-scoped
// table OffboardTenant erases (TENANT-002). Order matters: a child that holds a
// foreign key into another tenant table is listed before its parent, so a
// RESTRICT foreign key never blocks the erase (e.g. attestations -> identities ->
// owners/issuers; certificates -> owners; ca_ceremony_approvals -> ceremonies).
// The tenant's own row in `tenants` is deleted last, after all rows that belong
// to it are gone.
//
// AN-1: every entry carries tenant_id and is confined by a FORCE-d
// USING (tenant_id = GUC) row-level-security policy, so OffboardTenant can delete
// from each one under Store.WithTenant and reach only the offboarded tenant's
// rows. A new tenant-scoped table MUST be added here (and to the read-model/backup
// classification) or its rows would survive an offboarding — the offboarding
// completeness test (internal/store offboarding suite / the projections two-tenant
// test) guards that this set stays in sync with the schema.
var TenantScopedTables = []string{
	// Children first (foreign keys point "up" to the tables below them).
	// This operational denial belongs to the tenant's lifecycle and must be
	// erased before a later registration can start a fresh epoch for the UUID.
	"projection_tenant_quarantines",
	"projection_held_erasures",
	"policy_version_tenant_locks",
	"projection_applied_event_receipts",
	"attestations",
	"discovery_coverage",
	"application_catalog_reviews",
	"cbom_tls_coverage",
	"ca_account_order_observations",
	"discovery_findings",
	"notification_reads",
	"notification_responses", "expiry_interim_responders",
	"notification_threshold_deliveries",
	"notification_delivery_receipts",
	"notification_test_operations",
	"discovery_runs",
	"discovery_schedules",
	"discovery_sources",
	"remediation_playbook_runs",
	"outbox_reconciliation_conflicts",
	"incident_fleet_reissuance_runs",
	"incident_executions",
	"pam_account_rotation_retries",
	"pam_sessions",
	"pam_targets",
	"pam_ssh_activations",
	"pam_session_approval_links",
	"compliance_report_runs",
	"compliance_report_schedules",
	"secret_rotation_schedule_tick_rows",
	"secret_rotation_schedule_ticks",
	"secret_rotation_schedule_scan_cursors",
	"secret_rotation_schedule_commands",
	"secret_static_rotation_commands",
	"secret_rotation_schedules",
	"dynamic_secret_operations",
	"dynamic_secret_leases",
	"secret_sync_jobs",
	"managed_key_operations",
	"kubernetes_controller_posture",
	"kubernetes_certificate_provenance",
	"kubernetes_cluster_controllers",
	// A138: rollout clusters reference their rollout.
	"ssh_trust_fleet_hosts",
	"ssh_trust_fleet_rollouts",
	"kubernetes_trust_rollout_clusters",
	"kubernetes_trust_rollouts",
	// A147: the audit anchor series projection.
	"audit_anchors",
	// A145: the TSA's certificates.
	"tsa_certificates",
	// A180: external observations, then the observers they reference.
	"external_observations",
	"external_observers",
	// A205: JWT signing keys SPIRE servers published.
	"spiffe_upstream_jwt_keys",
	"ca_upstream_standing_approvals",
	// A207: tenant custom roles.
	"tenant_custom_roles",
	// A208: archive objects' legal holds.
	"archive_legal_holds",
	// A210: contained targets' recovery checks.
	"endpoint_recovery_checks", "installation_checks",
	// A211: issuer certificates scans kept.
	"scanned_certificate_chains",
	// A213: CT logs' SCTs and inclusion proofs.
	"certificate_scts",
	// A215: how certificate bytes were recovered.
	"certificate_der_recoveries",
	// A216: drafted CA rollover ceremonies.
	"ca_rollover_drafts",
	"managed_keys",
	"code_signing_operations",
	"access_change_request_decisions",
	"access_change_requests",
	"nhi_access_review_items",
	"nhi_access_review_campaigns",
	"pqc_migration_campaign_findings",
	"pqc_migration_campaigns",
	"pqc_pilot_waves",
	"pqc_pilots",
	"privacy_archive_erasure_attestations",
	"privacy_retention_runs",
	"privacy_subject_erasure_preparations",
	"privacy_subject_erasure_operations",
	"privacy_subject_erasures",
	"connector_delivery_receipts",
	"lifecycle_rotation_runs",
	"acme_upstream_ari",
	"compromised_subject_keys",
	"certificates",
	"certificate_metadata_watermarks", "certificate_metadata_receipts",
	"identity_transitions",
	"ownership_role_answers",
	"host_file_changes",
	"compromise_incident_covers",
	"compromise_incidents",
	"breakglass_offline_receipts",
	"tenant_removed_deciders",
	// Ordered rollouts: no foreign keys.
	"ordered_rollout_sealed_copies", "ordered_rollout_key_copies", "ordered_rollout_units", "ordered_rollout_runs", "ordered_rollouts",
	"ownership_readiness_exceptions",
	"identities",
	"ca_ceremony_approvals",
	"ca_key_ceremonies",
	// AUD-77 exact approvals are event-sourced tenant data. Decisions carry a
	// composite FK to requests, so erase them first. The legacy pair below remains
	// independently backed-up history until its retention window ends.
	"operation_approval_decisions",
	"operation_approval_requests",
	"profile_edit_approvals",     // OPP-R09: parked profile create/edit approvals leave with the tenant
	"issuance_approvals",         // EXC-WIRE-03: FK -> issuance_approval_requests
	"issuance_approval_requests", // EXC-WIRE-03: served dual-control approval state
	// I3: the first-class request object. Tenant history — who asked for what,
	// who denied it and why — and it leaves with the tenant.
	"issuance_requests",
	// I4: both the collapsed diagnosis and its bounded event-id deduplication
	// window are tenant operational telemetry and leave with the tenant.
	"enrollment_diagnostic_observations",
	"enrollment_diagnostics",
	// AUD-52: exact delivery receipts reference their standing destination.
	"audit_feed_deliveries",
	"audit_feed_destinations",
	// AUD-58 Provider workforce authority uses the fixed zero-UUID Provider
	// partition, not a customer tenant. Keeping both tables in the exhaustive
	// tenant_id catalog makes that exception visible: a customer offboard runs
	// the normal tenant predicate and therefore deletes no global operator or
	// retained delegation evidence; the Provider authority event separately
	// revokes that customer's standing grants.
	"provider_operator_delegations",
	"provider_operator_grant_episodes", // fixed Provider partition; customer offboard revokes live episodes but retains history
	"provider_operators",
	// A90: custom Provider roles live under the fixed Provider authority tenant.
	"provider_roles",
	// Provider tenant templates live there too; a customer offboard deletes none.
	"provider_tenant_templates",
	"provider_authority_projection_receipts", // same fixed Provider partition; no customer state or secret payload
	"provider_authority_projection_state",    // upgrade/recovery status for the same fixed partition
	// Independent tenant-scoped tables (no inbound RESTRICT foreign key).
	// I2: ownership disagreements reference an owner_id. Listed BEFORE owners so
	// the order stays correct if that reference ever becomes a real foreign key —
	// and because a conflict about an owner who no longer exists is not something
	// an offboarded tenant should leave behind.
	"owner_ownership_conflicts",
	// AUD-46: bounded CMDB source inventory is tenant operational evidence and
	// must leave before its schedule and matched owners.
	"cmdb_ci_inventory",
	// I2: a tenant's standing instruction to reconcile its own CMDB. It names
	// the tenant's instance and credential reference, so it leaves with the
	// tenant — and a schedule that outlived its tenant would keep dispatching
	// relay reads on behalf of an account that no longer exists.
	"cmdb_reconcile_schedules",
	// I3: the ticket intake, for the same reason — a schedule that outlived
	// its tenant would keep reading an ITSM for an account that is gone.
	"ticket_intake_schedules",
	// B6: the edge sub-CA ledger. Issuances reference their delegation and
	// delegations their segment policy only logically (no FKs), but erase
	// leaf-first anyway so a partial failure never leaves issuance rows whose
	// delegation is gone.
	"edge_issuances",
	"edge_delegations",
	"edge_segment_policies",
	// F4: the AD CS certificate-database summary, a per-CA projection.
	"adcs_ca_databases",
	// A163: rogue certificates revoked at their issuers, per finding and
	// authority; no foreign keys.
	"rogue_certificate_revocations",
	// G2: what each dynamic-secret lease reaches; no foreign keys.
	"dynamic_secret_lease_access",
	// M1: credential usage, its sources and recording gaps; no foreign keys.
	"credential_usage", "credential_usage_sources", "credential_usage_gaps",
	// M1's hourly usage windows and the licensed misuse findings (M2).
	"credential_usage_windows", "misuse_findings", "misuse_policies", "misuse_incidents",
	// P6: leaked-secret findings moved into the native store; no foreign keys.
	"discovery_finding_secret_moves",
	// A235: the secrets workspace; no foreign keys.
	"secret_projects", "secret_project_environments", "secret_project_members", "secret_project_removed_writers",
	// A237: scoped syncs; keys reference their definition, so they go first.
	"secret_scoped_sync_keys", "secret_scoped_sync_deletes", "secret_scoped_syncs",
	// A238: secret delivery reports; no foreign keys.
	"secret_deliveries",
	// A243: secret migrations, their objects and consumer reads; no foreign keys.
	"secret_migration_consumer_reads", "secret_migration_objects", "secret_migrations",
	// A247: rehearsal scenarios and their runs; no foreign keys.
	"rehearsal_runs", "rehearsal_scenarios",
	// A251: runs, then grants (which reference their bundle), then bundles.
	// OD-9: standing approvals reference their bundle too.
	"access_bundle_standing_approvals", "access_bundle_activity", "access_bundle_runs", "access_bundle_grants", "access_bundles",
	// MSP-2: the customer's billing sync pushes; no foreign keys.
	"provider_billing_sync_pushes",
	// A245-L1: SSH certificate revocations; no foreign keys.
	"ssh_certificate_revocations",
	// A245-L2: listener session counts; no foreign keys.
	"listener_session_observations",
	// MSP-3: the customer's PSA tickets; no foreign keys.
	"provider_psa_tickets",
	// MSP-9: the customer's RMM devices; no foreign keys.
	"provider_rmm_devices",
	// MSP-14: the customer's documentation records; no foreign keys.
	"provider_doc_records",
	// A265: wave rows, then waves (which reference their import), then the
	// import's rows, then imports.
	"workload_identities", "broker_agents", "issuer_moves", "itsm_tickets", "switching_wave_rows", "switching_waves", "switching_import_rows", "switching_imports",
	// N1: AD CS request decisions; no foreign keys.
	"adcs_request_decisions",
	// N1-L1: issuances an external CA holds for approval; no foreign keys.
	"external_ca_held_issues",
	// External CA answers; no foreign keys.
	"external_ca_order_notes",
	"external_ca_checks",
	// N1-L2: AD CS CAs' pending requests; no foreign keys.
	"adcs_ca_pending_requests",
	// N9: MDM device check-ins; no foreign keys.
	"mdm_device_check_ins",
	// N9-L2: MDM check-in waves; no foreign keys.
	"mdm_check_in_waves",
	// P9-L1: code-signing key chains attached through the API; no foreign keys.
	"code_signing_key_certificates", "code_signing_key_states", "code_signing_keys",
	"code_signing_transparency_entries",
	// P12: factory birth certificates, then their batches; no foreign keys.
	"factory_birth_certificates", "factory_batches",
	// P13: incident closures; no foreign keys.
	"incident_closures",
	// A255: session recording chunks, then their recordings; no foreign keys.
	"pam_session_recording_chunks", "pam_session_recordings", "pam_recording_holds",
	// A258: credential health, templates, responders and emergency grants;
	// no foreign keys.
	"pam_account_health", "pam_account_health_checks", "pam_access_templates", "pam_emergency_responders", "pam_emergency_grants",
	// A260: discovery sources, runs, run changes, staged and imported
	// accounts; no foreign keys.
	"pam_discovery_sources", "pam_discovery_runs", "pam_discovery_run_changes", "pam_discovered_accounts",
	"pam_imported_accounts",
	// A261: check-outs of vaulted accounts; no foreign keys.
	"pam_checkouts",
	// A261 part 3: account folders; no foreign keys.
	"pam_folders",
	"service_account_hosts", "service_account_host_scans", "windows_local_account_scans", "windows_local_account_rotations",
	"service_account_rotations", "service_account_rotation_steps",
	"service_account_rotation_manifests", "service_account_rotation_manifest_pages", "service_account_rotation_manifest_hosts", "service_account_rotation_manifest_entries",
	"pam_auto_approval_rules",
	"cloud_machine_changes",
	"pam_command_actions",
	// A274: recorded sign-ins of managed accounts; no foreign keys.
	"pam_signin_records",
	// A276: brokered account flags; no foreign keys.
	"pam_account_flags",
	// A278: gateway pools; no foreign keys.
	"pam_gateway_pools",
	// N5-L3: workload JWT key rotations; no foreign keys.
	"workload_jwt_keys",
	// A278: recording chunks staged for the object store; no foreign keys.
	"pam_recording_uploads",
	// N2: Key Vault disables; no foreign keys.
	"certificate_key_vault_disables",
	// M4: single-use records of machine login tokens.
	"machine_credential_replays",
	"decoy_log_cursors",
	// N0064: previous-read time of each PAM sign-in discovery source.
	"pam_signin_cursors",
	// C0093: static attestation proof bindings.
	"attested_proof_bindings",
	// P15-L7: shared ACME nonces and finalize claims (tenant rows, no
	// foreign keys).
	"acme_nonces", "acme_finalize_claims",
	// N8: the Slack app's messages, user links, one-time codes and install;
	// no foreign keys.
	"slack_approval_messages", "slack_user_links", "slack_one_time_codes", "slack_installs",
	// Asset overrides reference owners through a composite tenant FK.
	"ownership_assignments",
	"owners",
	"issuers",
	"deployment_target_revisions",
	"deployment_targets",
	"agent_cert_revocations",
	"agent_certificate_bindings",
	// A191: the roles operators granted its agents.
	"agent_role_grants",
	// A197: its self-service KMIP client registrations.
	"kmip_clients",
	// A91: the event-derived first-seen / offboarded record behind the agents gauge.
	"agent_lifecycle_receipts",
	// A95: the customer's Provider-access policy, the requests it saw and its decisions.
	"provider_access_policy",
	"provider_access_requests",
	"provider_access_consents",
	// Owner decision 2026-10-24: the tenant's control-plane key generation decision.
	"tenant_control_plane_keygen",
	// The organization's rule for personal access keys.
	"tenant_personal_keys",
	// How often the source of a sign-in is asked again, and what it said.
	"tenant_sign_in_checks", "sign_in_answers", "sign_in_tokens",
	// M0084: the tenant's CAA issuer setting.
	"tenant_acme_caa_policy",
	// The tenant's single-operator setting.
	"tenant_single_operator",
	// First run: the install state and its setup secrets (hashes only).
	"tenant_setup_preferences",
	"tenant_local_signin_policy",
	"install_state",
	"setup_secrets",
	// Local sign-in: the credential projection and the ephemeral failure counters.
	"administrator_invitations",
	"local_passkey_revocations",
	"local_passkeys",
	"local_passkey_accounts",
	"local_credentials",
	"local_signin_attempts",
	"local_credential_recovery_receipts",
	"webauthn_challenges",
	// The tenant's provider permissions.
	"tenant_provider_permissions", "tenant_provider_work_changes",
	// N0220: the tenant's subject-reference key salt. Deleting it destroys the
	// key, so references left in backups and exports can no longer be matched.
	"tenant_privacy_ref_keys",
	// A5: staged upgrade campaigns and their dispatch ledger are the tenant's
	// own rollout history.
	"agent_upgrade_campaigns",
	"agent_upgrade_dispatches",
	// I5: the tenant's MDM poll instruction and device correlations leave
	// with the tenant.
	"mdm_poll_schedules",
	"agents",
	"agent_bootstrap_tokens",
	// A3: the credential-redemption ledger. It holds no credential values, but
	// it does record which agent redeemed which job attempt and when — tenant
	// history that must leave with the tenant.
	"agent_job_credential_redemptions",
	// A1: the signed receipt ledger. Statements and signatures are public
	// material, but they name the tenant's agents and the work they did, which
	// is tenant history and must leave with the tenant.
	"agent_job_receipts",
	"agent_job_attempt_bindings",
	"agent_job_operator_releases",
	// A122: ISE CSR IDs recorded per job.
	"agent_job_appliance_references",
	// C3: declared segments. An operator's own description of the networks
	// they own is tenant data and leaves with the tenant.
	"discovery_segments",
	// F1: AD CS template posture is a tenant's own directory observation and
	// leaves with the tenant.
	"adcs_template_posture",
	"adcs_enrollment_service_posture",
	"policy_bindings",
	"tenant_members",
	"sso_people",
	"api_tokens",
	"api_token_revocation_commands",
	"ca_ceremony_cancel_commands",
	"ca_ceremony_effect_commands",
	"provider_suspend_commands",
	"workload_attester_trust_commands",
	"workload_attester_trust_receipts",
	"identity_terminal_commands",
	"identity_terminal_receipts",
	"certificate_revocation_authority_fences",
	"certificate_revocation_authority_commands",
	"agent_removal_commands",
	"tenant_member_offboard_commands",
	"tenant_member_upsert_commands",
	"machine_auth_method_commands",
	"aws_honey_trail_objects",
	"aws_honey_uses",
	"aws_honey_scans",
	"aws_honey_cloudtrail_slots",
	// Q6-L1: secret decoy readers; no foreign keys.
	"honey_token_readers",
	"honey_tokens",
	"machine_sessions",
	"machine_auth_method_overrides",
	"ca_cross_sign_receipts", "ca_offline_rekey_receipts",
	"breakglass_issue_receipts", "breakglass_authority_receipts",
	"ca_authorities",
	"ca_issued_certs",
	"ca_crls",
	// C0182: staged CRL parts; no foreign keys.
	"ca_crl_parts",
	"ca_ocsp_responders",
	"ssh_keys",
	"ct_watched_domains",
	"ct_log_checkpoints",
	"crypto_assets",
	"credentials",
	// A125: the tenant's sealed transit keyring leaves with the tenant.
	"transit_keyrings",
	// A126: and the projection of its lifecycle facts.
	"transit_key_facts",
	"certificate_profiles",
	"secret_sync_workload_identity_sources",
	"workload_attester_trust_sources",
	"acme_dns01_provider_configs",
	"acme_upstream_authorizations",
	"endpoint_verifications",
	"revocation_endpoint_health",
	// H2: a migration run is the tenant's event-projected trust-wave state. It
	// has no child foreign keys, but it still must leave with the tenant and be
	// deleted before the tenant row during an offboard/rebuild.
	"migration_runs",
	// I5: the MDM device join. It names the tenant's own devices and leaves
	// with the tenant.
	"mdm_device_correlations",
	"mdm_scep_nonce_fences",
	"mdm_scep_policies",
	"audit_checkpoints",
	"notification_channels",
	"notification_routing_policies",
	"secret_shares",
	"vault_cubbyhole",
	"approved_target_event_fences",
	"application_secret_mutation_fences",
	"application_secret_rewrap_gates",
	"application_secret_import_name_fences",
	"application_secret_import_batches",
	"application_secret_import_receipts",
	"application_secret_tenant_epochs",
	"application_secret_mutation_receipts",
	// A236-L4: deleted secrets kept for the retention window (child first).
	"secret_store_tombstone_versions",
	"secret_store_tombstones",
	"secret_store_versions",
	"secret_store",
	"read_model_snapshots",
	"tenant_key_domains",
	// Operational/system tenant-scoped tables.
	"browser_sessions",
	// Fixed OIDC auth partition: customer offboard explicitly removes matching
	// locator rows by browser_tenant_id inside this same transaction. Receipts
	// are provider-bound replay/cutoff authority and outlive one customer.
	"oidc_session_locators",
	"oidc_logout_receipts",
	// Short-lived sign-in starts in the same fixed partition; a customer
	// offboard finds none of them, and they expire in minutes.
	"oidc_prelogin_states",
	// Fixed signer-claim partition: customer ownership is scrubbed under the
	// lifecycle fence, while handle digests remain as denial tombstones.
	"ca_signer_handle_claims",
	"idempotency_keys",
	"outbox",
	"rate_limits",
	// The tenant's own identity row, last.
	// L3: the tenant's white-label brand. It leaves with the tenant — a brand
	// row outliving its tenant would keep claiming a custom domain nobody owns.
	"tenant_branding",
	// L4: the tenant's silo placement and residency zone. It leaves with the
	// tenant — a placement row outliving its tenant would keep asserting a
	// residency guarantee for an account that no longer exists.
	"tenant_silos",
	// L2: the provider plane's own billing record for this tenant. Not
	// tenant-readable (a tenant must not see or edit the meter that bills them),
	// but it is about this tenant and must leave when they do.
	"provider_usage_meters",
	"provider_usage_coverage",
	"provider_tenant_quotas",
	// MSP-2: the customer's company in each billing target leaves with the
	// customer; a mapping outliving it could route a later customer's counts.
	"provider_billing_companies",
	// The customer's template binding (which version it holds, and the last
	// application's outcome) leaves with the customer.
	"provider_tenant_template_bindings",
	// L3: the provider's durable registry rows for this customer. The
	// break-glass grants reference the customer's id; both leave with the
	// tenant, and the registry row is the provider-plane analog of the core
	// `tenants` row deleted last.
	"provider_breakglass_grants",
	"provider_tenants",
	"tenants",
}

// TenantDeletionAttestation is the proof-of-erasure OffboardTenant returns: the
// number of rows deleted from each tenant-scoped table, the grand total, and the
// (post-delete, re-counted) residue per table — which a complete erase leaves at
// zero everywhere. It is the record an operator keeps to attest a contractual
// data-deletion / right-to-erasure request was honored. It carries no secret
// material (counts only), so it is safe to log and to project into an audit event.
type TenantDeletionAttestation struct {
	TenantID string         `json:"tenant_id"`
	Deleted  map[string]int `json:"deleted"`  // table -> rows deleted
	Total    int            `json:"total"`    // sum of Deleted
	Residue  map[string]int `json:"residue"`  // table -> rows still present after the delete (all 0 on success)
	Complete bool           `json:"complete"` // true iff every table's residue is 0
}

// TenantSecretSyncNotQuiescentError identifies receiver authority that can still
// write stale bytes after local deletion. Lease expiry is deliberately absent:
// once a generation crossed the receiver boundary, only exact single-generation
// terminal evidence proves that no older call can finish later.
type TenantSecretSyncNotQuiescentError struct {
	TenantID         string
	TenantEpoch      string
	JobID            string
	OutboxID         int64
	ReceiverIOStarts int64
	Reason           string
}

func (e *TenantSecretSyncNotQuiescentError) Error() string {
	if e == nil {
		return "store: tenant secret-sync receiver is not quiescent"
	}
	return fmt.Sprintf(
		"store: tenant %s secret-sync receiver is not quiescent (epoch=%s job=%s outbox=%d starts=%d): %s",
		e.TenantID, e.TenantEpoch, e.JobID, e.OutboxID, e.ReceiverIOStarts, e.Reason,
	)
}

type tenantSecretSyncEffectAuthority struct {
	outboxID         int64
	destination      string
	status           string
	targetOrder      int64
	receiverIOStarts int64
}

// PreflightTenantOffboardTx acquires the exclusive lifecycle fence and tenant
// row, then certificate metadata ordering before other dependency rows. It
// proves every effect_possible receiver is an exact delivered
// command with one and only one receiver generation. Orphaned or malformed
// authority is itself unsafe: deleting it would erase the only warning that an
// external write may still finish.
func (s *Store) PreflightTenantOffboardTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if tenantID == "" {
		return fmt.Errorf("store: tenant offboard preflight requires a tenant id")
	}
	// This is the first callback statement. A direct caller may already hold the
	// backup fence through WithTenant, so blocking behind the privacy operation's
	// exclusive grant would invert the global order and deadlock its cutover.
	var privacyOperationShared bool
	if err := tx.QueryRow(ctx,
		`SELECT pg_try_advisory_xact_lock_shared($1)`,
		HistoryRewriteOperationAdvisoryLockKey).Scan(&privacyOperationShared); err != nil {
		return fmt.Errorf("store: test privacy operation fence before offboard: %w", err)
	}
	if !privacyOperationShared {
		return ErrPrivacyHistoryOperationActive
	}
	// A rewrap gate and this offboard share one tenant transaction lock. A gate
	// armed first keeps its key state and receipt epoch until completion; an
	// offboard admitted first deletes them before a new gate can activate.
	//trstctl:system-query — the cross-tenant system advisory namespace is keyed by tenant_id; this lock call reads no tenant row or payload.
	if _, err := tx.Exec(ctx, `SELECT application_secret_rewrap_gate_lock($1::uuid)`, tenantID); err != nil {
		return err
	}
	var rewrapInProgress bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT rewrap_in_progress
		FROM application_secret_rewrap_gates WHERE tenant_id=$1), false)`, tenantID).Scan(&rewrapInProgress); err != nil {
		return err
	}
	if rewrapInProgress {
		return ErrApplicationSecretRewrapInProgress
	}
	if err := s.TryTenantLifecycleCommitTx(ctx, tx, tenantID); err != nil {
		return err
	}
	if _, err := lockTenantRegistrationForOffboardTx(ctx, tx, tenantID); err != nil {
		return err
	}
	if err := s.RequireTenantAgentWorkQuiescentTx(ctx, tx, tenantID); err != nil {
		return err
	}
	// Revocation also takes lifecycle before certificate metadata. Preserve
	// that order, then fence certificates before deleting their dependencies.
	// This keeps the later certificate emptiness check stable until commit.
	if err := s.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
		return err
	}
	preparationActive, err := hasPrivacySubjectErasurePreparationTx(ctx, tx, tenantID)
	if err != nil {
		return fmt.Errorf("store: inspect privacy erasure preparation before offboard: %w", err)
	}
	if preparationActive {
		return ErrPrivacySubjectErasurePreparationActive
	}
	rows, err := tx.Query(ctx, `
		SELECT id, destination, status, COALESCE(secret_sync_target_order, 0),
		       secret_sync_receiver_io_starts
		  FROM outbox
		 WHERE tenant_id = $1
		   AND secret_sync_receiver_effect_state = 'effect_possible'
		 ORDER BY id
		 FOR UPDATE`, tenantID)
	if err != nil {
		return fmt.Errorf("store: inspect tenant secret-sync receiver authority: %w", err)
	}
	var authorities []tenantSecretSyncEffectAuthority
	for rows.Next() {
		var authority tenantSecretSyncEffectAuthority
		if err := rows.Scan(&authority.outboxID, &authority.destination, &authority.status,
			&authority.targetOrder, &authority.receiverIOStarts); err != nil {
			rows.Close()
			return err
		}
		authorities = append(authorities, authority)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, authority := range authorities {
		var (
			tenantEpoch    string
			jobID          string
			status         SecretSyncJobStatus
			target         string
			jobOutboxID    int64
			jobTargetOrder int64
		)
		// Migration 0153 deliberately revoked UPDATE on secret_sync_jobs from
		// trstctl_app so a request path cannot forge terminal evidence. PostgreSQL
		// also requires UPDATE privilege for SELECT ... FOR UPDATE, so this one
		// owner-backed lifecycle preflight must briefly leave the application role
		// to lock the evidence row. The explicit tenant/outbox predicate remains the
		// AN-1 boundary, and the role is restored before any caller work continues.
		if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
			return fmt.Errorf("store: offboard assume owner for secret-sync receiver preflight: %w", err)
		}
		err := tx.QueryRow(ctx, `
			SELECT tenant_epoch, id, status, target, outbox_id, target_order
			  FROM secret_sync_jobs
			 WHERE tenant_id = $1 AND outbox_id = $2
			 ORDER BY id
			 LIMIT 1
			 FOR UPDATE`, tenantID, authority.outboxID).Scan(
			&tenantEpoch, &jobID, &status, &target, &jobOutboxID, &jobTargetOrder,
		)
		if _, roleErr := tx.Exec(ctx, "SET LOCAL ROLE "+appRole); roleErr != nil {
			return fmt.Errorf("store: offboard restore application role after secret-sync receiver preflight: %w", roleErr)
		}
		reason := ""
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			reason = "effect_possible outbox has no exact projected job"
		case err != nil:
			return fmt.Errorf("store: load tenant secret-sync receiver job: %w", err)
		case jobOutboxID != authority.outboxID || jobTargetOrder != authority.targetOrder ||
			authority.destination != "secret.sync."+target:
			reason = "effect_possible job/outbox identity is malformed"
		case authority.status != "delivered":
			reason = "receiver outbox has no exact delivered terminal receipt"
		case status == SecretSyncJobPending:
			reason = "receiver generation has no terminal event"
		case status != SecretSyncJobDelivered:
			reason = "effect_possible authority is incompatible with terminal job status"
		case authority.receiverIOStarts != 1:
			reason = "multiple receiver generations may complete out of order"
		}
		if reason != "" {
			return &TenantSecretSyncNotQuiescentError{
				TenantID: tenantID, TenantEpoch: tenantEpoch, JobID: jobID,
				OutboxID: authority.outboxID, ReceiverIOStarts: authority.receiverIOStarts,
				Reason: reason,
			}
		}
	}
	return nil
}

// OffboardTenant erases every tenant-scoped row for tenantID and returns a
// deletion attestation (TENANT-002). It is the data-retention / right-to-erasure
// primitive enterprise procurement requires: after it returns Complete, the
// tenant's certificates, sealed secrets, SSH keys, inventory, CA state, audit
// checkpoints, and operational rows are gone from PostgreSQL.
//
// It runs in a single transaction under the tenant's RLS context
// (Store.WithTenant), so every DELETE is confined to this tenant by the same
// FORCE-d USING (tenant_id = GUC) policy that confines a read — it is safe by
// construction and can never delete another tenant's rows (AN-1). After deleting,
// it re-counts each table in the same transaction and FAILS CLOSED (returns an
// error, rolling the whole erase back) if any tenant-scoped row survives, so a
// partial erase is never reported as complete. An empty tenantID is rejected
// (RLS would make the GUC NULL and silently match nothing — a fail-open we
// refuse, mirroring TENANT-003).
//
// AN-2 note: this is the relational erase. The event log is the source of truth;
// the caller emits a `tenant.offboarded` event (projections.EventTenantOffboarded)
// in the same flow so the offboarding is itself event-sourced and reconstructable,
// and the projector replays it through OffboardTenant on a Rebuild so a rebuilt
// read model does not resurrect a deleted tenant. Object-store audit-archive residue
// (cold-storage bundles) is out of band and is documented in docs/limitations.md as
// operator-driven cleanup.
func (s *Store) OffboardTenant(ctx context.Context, tenantID string) (TenantDeletionAttestation, error) {
	att := newTenantDeletionAttestation(tenantID)
	if tenantID == "" {
		// Fail closed: under RLS an empty tenant id makes the policy GUC NULL, so a
		// DELETE would match no rows and silently "succeed" — exactly the fail-open we
		// must not allow for a deletion path (TENANT-003 sibling).
		return att, fmt.Errorf("store: OffboardTenant requires a tenant id (AN-1)")
	}

	err := s.WithRestoreActivity(ctx, tenantID, uuid.NewString(), "maintenance", "tenant-offboard",
		func(restoreCtx context.Context) error {
			return s.WithGlobalKeyStateAdmission(restoreCtx, KeyStateExclusive, func(admitted context.Context) error {
				return s.WithPrivacyRecoveryBarrier(admitted, tenantID, "tenant offboard", func(barrierCtx context.Context) error {
					return s.WithTenant(barrierCtx, tenantID, func(tx pgx.Tx) error {
						owned, err := s.BindKeyStateOwnerTx(barrierCtx, tx, tenantID, KeyStateExclusive)
						if err != nil {
							return err
						}
						att, err = s.OffboardTenantTx(owned, tx, tenantID)
						return err
					})
				})
			})
		})
	return att, err
}

// ProjectTenantOffboard is the replay/tail form used when the caller may already
// own the event-history read barrier. It must not acquire the privacy operation
// lock outside that history grant (the inverse order can deadlock a cutover).
// OffboardTenantTx instead tries the shared operation xact lock before its first
// lifecycle statement and fails fast while a privacy rewrite owns the exclusive
// side; the durable marker check closes the crashed-writer window.
func (s *Store) ProjectTenantOffboard(
	ctx context.Context,
	tenantID string,
) (TenantDeletionAttestation, error) {
	att := newTenantDeletionAttestation(tenantID)
	if tenantID == "" {
		return att, fmt.Errorf("store: ProjectTenantOffboard requires a tenant id (AN-1)")
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		att, err = s.OffboardTenantTx(ctx, tx, tenantID)
		return err
	})
	return att, err
}

func newTenantDeletionAttestation(tenantID string) TenantDeletionAttestation {
	return TenantDeletionAttestation{
		TenantID: tenantID,
		Deleted:  make(map[string]int, len(TenantScopedTables)),
		Residue:  make(map[string]int),
	}
}

// OffboardTenantTx performs the guarded relational erase on the caller's tenant
// transaction. Live event emitters use this form so the preflight, immutable
// event append, and core deletion share one lifecycle fence and one SQL commit.
func (s *Store) OffboardTenantTx(ctx context.Context, tx pgx.Tx, tenantID string) (TenantDeletionAttestation, error) {
	att := newTenantDeletionAttestation(tenantID)
	if tenantID == "" {
		return att, fmt.Errorf("store: OffboardTenantTx requires a tenant id (AN-1)")
	}
	if err := s.RequireKeyStateOwnerTx(ctx, tx, tenantID, KeyStateExclusive); err != nil {
		return att, err
	}
	if err := s.PreflightTenantOffboardTx(ctx, tx, tenantID); err != nil {
		return att, err
	}
	if _, err := RetireCASignerHandleClaimsTx(ctx, tx, tenantID); err != nil {
		return att, err
	}
	for _, table := range TenantScopedTables {
		if table == "ca_signer_handle_claims" {
			// This fixed system partition has no customer-scoped rows to delete.
			// The retirement above removed the only customer ownership fields.
			att.Deleted[table] = 0
			continue
		}
		if table == "oidc_logout_receipts" {
			// The fixed auth partition stores provider/JTI cutoffs shared by
			// customers. This customer's RLS scope can contain no rows here;
			// keep the immutable receipts so a restored late callback remains
			// denied after another customer's offboard.
			att.Deleted[table] = 0
			continue
		}
		if table == "certificates" {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM certificates WHERE tenant_id = $1
			)`, tenantID).Scan(&exists); err != nil {
				return att, fmt.Errorf("store: offboard inspect certificates: %w", err)
			}
			if !exists {
				// Even a zero-row DELETE creates an unknown-write watermark.
				// Under the metadata fence acquired before dependency row locks,
				// omit this unnecessary statement, not its accounting or guard.
				// Existing watermark/receipt residue is still erased below.
				att.Deleted[table] = 0
				continue
			}
		}
		if table == "application_secret_rewrap_gates" ||
			table == "secret_rotation_schedule_tick_rows" ||
			table == "secret_rotation_schedule_ticks" ||
			table == "secret_rotation_schedule_commands" ||
			table == "secret_rotation_schedule_scan_cursors" {
			// Tick/command receivers and fair-scan cursors intentionally survive
			// read-model truncation and trstctl_app cannot DELETE them. Tenant
			// offboarding is the one broad erase path: temporarily return this
			// owner-backed transaction to its session role, delete only the explicit
			// tenant, then immediately restore the RLS application role.
			if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
				return att, fmt.Errorf("store: offboard assume owner for %s: %w", table, err)
			}
			tag, err := tx.Exec(ctx,
				"DELETE FROM "+table+" WHERE tenant_id = $1", tenantID)
			if err != nil {
				return att, fmt.Errorf("store: offboard delete from %s: %w", table, err)
			}
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+appRole); err != nil {
				return att, fmt.Errorf("store: offboard restore application role: %w", err)
			}
			n := int(tag.RowsAffected())
			att.Deleted[table] = n
			att.Total += n
			continue
		}
		// RLS confines this DELETE to tenantID; the redundant explicit predicate is
		// defense-in-depth and documents intent. Identifiers come only from the
		// constant TenantScopedTables list.
		tag, err := tx.Exec(ctx,
			"DELETE FROM "+table+" WHERE tenant_id = $1", tenantID)
		if err != nil {
			return att, fmt.Errorf("store: offboard delete from %s: %w", table, err)
		}
		n := int(tag.RowsAffected())
		att.Deleted[table] = n
		att.Total += n
	}
	// The IdP's logout_token has no customer tenant ID, so its locator is held
	// under a fixed auth RLS partition. Delete this customer's exact locators
	// before attesting erasure, then restore the customer scope for the normal
	// catalog verification pass. Member offboard admission already fences a
	// concurrent login before it can create another browser row/locator pair.
	var priorTenant, priorSearchPath string
	if err := tx.QueryRow(ctx, `SELECT current_setting('trstctl.tenant_id'),
		current_setting('search_path')`).Scan(&priorTenant, &priorSearchPath); err != nil {
		return att, fmt.Errorf("store: capture tenant offboard scope: %w", err)
	}
	if priorTenant != tenantID {
		return att, errors.New("store: tenant offboard transaction scope changed before auth-locator erase")
	}
	if err := setOIDCAuthScopeTx(ctx, tx); err != nil {
		return att, err
	}
	locatorTag, err := tx.Exec(ctx, `DELETE FROM oidc_session_locators
	    WHERE tenant_id = $1 AND browser_tenant_id = $2`, oidcAuthPartition, tenantID)
	if err != nil {
		return att, fmt.Errorf("store: offboard OIDC browser locators: %w", err)
	}
	att.Deleted["oidc_session_locators"] += int(locatorTag.RowsAffected())
	att.Total += int(locatorTag.RowsAffected())
	// Resume the exact caller path. A pooled tenant may enter with PostgreSQL's
	// default "$user", public path; replacing it with just public changes the
	// transaction seen by later lifecycle projections.
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true),
		set_config('search_path',$2,true)`, priorTenant, priorSearchPath); err != nil {
		return att, fmt.Errorf("store: restore tenant offboard scope: %w", err)
	}

	if err := eraseFamilyTablesTx(ctx, tx, tenantID, &att); err != nil {
		return att, err
	}

	// Verification pass: in the same transaction (and same tenant RLS context),
	// confirm nothing tenant-scoped survives. If any row remains, fail closed so
	// the whole erase rolls back rather than being attested as complete.
	for _, table := range TenantScopedTables {
		var remaining int
		if err := tx.QueryRow(ctx,
			"SELECT count(*) FROM "+table+" WHERE tenant_id = $1", tenantID).Scan(&remaining); err != nil {
			return att, fmt.Errorf("store: offboard verify %s: %w", table, err)
		}
		if remaining != 0 {
			att.Residue[table] = remaining
			return att, fmt.Errorf("store: offboard incomplete: %d row(s) remain in %s for tenant %s", remaining, table, tenantID)
		}
	}
	// N0220: the tenant's reference-key salt is deleted above; drop the key
	// this process derived from it.
	privacyref.Forget(tenantID)
	att.Complete = true
	return att, nil
}
