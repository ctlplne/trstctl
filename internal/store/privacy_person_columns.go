// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/privacy"
)

// Erasing a person reaches every column of the store that names them, not only the ones that have
// a selector of their own. The columns are in one registry, in three kinds:
//
//   - a person column holds exactly one account name; the erasure reads the distinct values of
//     the tenant, compares each by its reference and replaces the person's by the placeholder;
//   - a text column holds free text that somebody wrote; the erasure replaces the tokens of the
//     text that are the person, as it does in the history, so the text stays non-empty;
//   - a cleared column holds the free text of the person whose reference is in another column of
//     the row; the erasure clears it.
//
// A rebuild replays events that already carry the placeholder, so it skips the tables that it
// refills. The others are not rebuilt, and the scan runs for them whenever it is replayed.
// privacyReviewedColumns says why each column that looks like a person and is not in the registry
// stays out of it.

type personColumnKind int

const (
	personColumn personColumnKind = iota
	textColumn
	clearedColumn
	// A JSON column holds text that somebody wrote among its values; it is rewritten as a
	// text column is, in its written form.
	jsonColumn
	// A bytes column holds a stored message or answer as readable JSON, which is rewritten in
	// place; one that is sealed or binary is not readable and is left.
	bytesColumn
)

type privacyPersonColumn struct {
	table, column string
	kind          personColumnKind
	// refColumn holds the person's reference in the row of a cleared column.
	refColumn string
	// reasons says that what somebody wrote in a JSON column are its members named
	// "reason", and that one which names the person goes as a whole, as it does from
	// the history.
	reasons bool
}

// privacyReasonColumns hold such reasons.
var privacyReasonColumns = []string{
	// The reason of a person who left a unit out of a run.
	"ordered_rollout_runs.state",
}

// privacyPersonNameColumns hold one account name each.
var privacyPersonNameColumns = []string{
	"pam_recording_holds.subject", "pam_recording_holds.placed_by",
	"access_bundle_activity.actor",
	"access_bundle_activity.principal",
	"access_bundle_grants.principal",
	"access_bundle_runs.principal",
	"ca_upstream_standing_approvals.principal",
	"credential_usage.principal",
	"machine_sessions.principal",
	"misuse_findings.principal",
	"misuse_incidents.principal",
	"access_bundle_grants.granted_by",
	"access_bundle_grants.removed_by",
	"access_bundle_runs.issued_by",
	"access_bundle_runs.revoked_by",
	"access_bundle_standing_approvals.granted_by",
	"access_bundle_standing_approvals.revoked_by",
	"access_bundles.created_by",
	"access_bundles.deleted_by",
	"adcs_enrollment_service_posture.observed_by",
	"adcs_request_decisions.requested_by",
	"adcs_template_posture.observed_by",
	"agent_upgrade_campaigns.created_by",
	"archive_legal_holds.placed_by",
	"breakglass_authority_receipts.subject",
	"breakglass_issue_receipts.subject",
	"broker_agents.updated_by",
	"ca_key_ceremonies.closed_by",
	"ca_upstream_standing_approvals.granted_by",
	"ca_upstream_standing_approvals.revoked_by",
	"certificate_key_vault_disables.requested_by",
	"cloud_machine_changes.requested_by",
	"code_signing_key_certificates.attached_by",
	"code_signing_key_certificates.detached_by",
	"code_signing_key_states.changed_by",
	"code_signing_keys.created_by",
	"code_signing_keys.retired_by",
	"compliance_report_runs.legal_hold_by",
	"crypto_assets.observed_by",
	"deployment_targets.software_key_allowed_by",
	"discovery_finding_secret_moves.moved_by",
	"discovery_segments.last_swept_by",
	"endpoint_recovery_checks.requested_by",
	"factory_batches.created_by",
	"breakglass_offline_receipts.requester",
	"breakglass_offline_receipts.revocation_requested_by",
	"compromise_incidents.closed_by",
	"compromise_incidents.declared_by",
	"incident_closures.closed_by",
	"install_state.claimed_by",
	"installation_checks.requested_by",
	"issuance_requests.decided_by",
	"issuance_requests.issued_by",
	"issuance_requests.requester",
	"issuer_moves.created_by",
	"machine_auth_method_overrides.updated_by",
	"machine_sessions.revoked_by",
	"mdm_check_in_waves.requested_by",
	"mdm_device_check_ins.requested_by",
	"mdm_poll_schedules.configured_by",
	"misuse_incidents.closed_by",
	"misuse_policies.set_by",
	"pam_access_templates.saved_by",
	"pam_account_flags.actioned_by",
	"pam_auto_approval_rules.saved_by",
	"pam_checkouts.ended_by",
	"pam_checkouts.requested_by",
	"pam_emergency_responders.set_by",
	"pam_emergency_responders.subject",
	"pam_folders.saved_by",
	"pam_gateway_pools.saved_by",
	"pam_signin_records.explained_by",
	"pam_targets.disabled_by",
	"pam_targets.registered_by",
	"pqc_migration_campaigns.closed_by",
	"pqc_pilots.requested_by",
	"profile_edit_approvals.requester",
	"provider_access_consents.subject",
	"provider_access_policy.set_by",
	"provider_access_requests.operator_email",
	"provider_billing_companies.mapped_by",
	"provider_breakglass_grants.consented_by",
	"provider_breakglass_grants.consented_by_2_email",
	"provider_breakglass_grants.consented_by_email",
	"provider_breakglass_grants.denied_by",
	"provider_breakglass_grants.operator_email",
	"provider_operator_delegations.granted_by",
	"provider_operator_delegations.revoked_by",
	"provider_operator_grant_episodes.granted_by",
	"provider_operator_grant_episodes.revoked_by",
	"provider_operators.display_name",
	"provider_operators.email",
	"provider_operators.user_name",
	"provider_rmm_devices.action_by",
	"provider_roles.created_by",
	"provider_tenant_quotas.updated_by",
	"provider_tenant_template_bindings.applied_by",
	"provider_tenant_templates.recorded_by",
	"rehearsal_runs.started_by",
	"rehearsal_scenarios.created_by",
	"secret_deliveries.reported_by",
	"secret_migrations.created_by",
	"secret_migrations.cut_over_by",
	"secret_migrations.rolled_back_by",
	"secret_migrations.staged_by",
	"secret_project_members.granted_by",
	"secret_project_members.subject",
	"secret_project_removed_writers.removed_by",
	"secret_project_removed_writers.subject",
	"secret_projects.created_by",
	"secret_scoped_syncs.defined_by",
	"secret_static_rotation_commands.retire_approved_by",
	"secret_store_tombstone_versions.written_by",
	"secret_store_versions.written_by",
	"slack_approval_messages.decided_by",
	"slack_installs.installed_by",
	"slack_one_time_codes.subject",
	"slack_user_links.subject",
	"spiffe_upstream_jwt_keys.published_by",
	"spiffe_upstream_jwt_keys.revoked_by",
	"ssh_certificate_revocations.revoked_by",
	"ssh_trust_fleet_rollouts.requester",
	"switching_import_rows.owner_email",
	"switching_imports.created_by",
	"switching_imports.watch_grant_by",
	"switching_imports.watch_requested_by",
	"switching_waves.created_by",
	"switching_waves.rolled_back_by",
	"tenant_acme_caa_policy.set_by",
	"tenant_control_plane_keygen.set_by",
	"tenant_personal_keys.set_by",
	"tenant_sign_in_checks.set_by",
	"tenant_key_domains.last_transition_actor",
	"tenant_provider_permissions.set_by",
	"tenant_removed_deciders.removed_by",
	"tenant_removed_deciders.subject",
	"tenant_single_operator.set_by",
	"ticket_intake_schedules.configured_by",
	"windows_local_account_scans.queued_by",
	"workload_identities.updated_by",
	"ordered_rollouts.created_by",
}

// privacyFreeTextColumns hold text that somebody wrote.
var privacyFreeTextColumns = []string{
	"breakglass_offline_receipts.reason",
	"breakglass_offline_receipts.revocation_note",
	"breakglass_offline_receipts.subject",
	"compromise_incidents.close_note",
	"compromise_incidents.title",
	"access_bundle_grants.removed_reason",
	"access_bundle_standing_approvals.reason",
	"access_bundle_standing_approvals.revoke_reason",
	"adcs_request_decisions.reason",
	"agent_cert_revocations.reason",
	"api_tokens.revocation_reason",
	"nhi_access_review_campaigns.name",
	"issuance_requests.justification",
	"misuse_incidents.note",
	"operation_approval_decisions.reason",
	"operation_approval_requests.reason",
	"operation_approval_requests.resource_name",
	"agent_job_receipts.reason",
	"agent_upgrade_campaigns.reason",
	"archive_legal_holds.reason",
	"broker_agents.reason",
	"ca_authorities.revocation_reason",
	"ca_key_ceremonies.close_reason",
	"ca_rollover_drafts.not_drafted_reason",
	"ca_rollover_drafts.reason",
	"ca_upstream_standing_approvals.revoke_reason",
	"certificate_key_vault_disables.reason",
	"code_signing_key_states.reason",
	"code_signing_keys.retired_reason",
	"compliance_report_runs.legal_hold_reason",
	"connector_delivery_receipts.reason",
	"deployment_targets.software_key_approved_by",
	"deployment_targets.software_key_reason",
	"discovery_segments.exclusion_reason",
	"dynamic_secret_lease_access.reason",
	"edge_delegations.revoke_reason",
	"edge_issuances.subject",
	"external_ca_checks.reason",
	"honey_tokens.watch_gap_reason",
	"identity_transitions.reason",
	"incident_fleet_reissuance_runs.halted_reason",
	"issuance_requests.decision_reason",
	"issuance_requests.subject",
	"itsm_tickets.reason",
	"kmip_clients.subject",
	"kubernetes_trust_rollout_clusters.reason",
	"lifecycle_rotation_runs.reason",
	"mdm_check_in_waves.reason",
	"mdm_device_check_ins.reason",
	"operation_approval_requests.ended_reason",
	"outbox_reconciliation_conflicts.reason",
	"pam_access_templates.reason",
	"pam_account_flags.action_reason",
	"pam_checkouts.reason",
	"pam_command_actions.reason",
	"pam_emergency_grants.reason",
	"pam_session_recordings.legal_hold_reason",
	"pam_recording_holds.reason",
	"pam_targets.disabled_reason",
	"pqc_migration_campaign_findings.disposition_reason",
	"profile_edit_approvals.restore_reason",
	"provider_access_consents.reason",
	"provider_access_requests.reason",
	"provider_billing_sync_pushes.reason",
	"provider_breakglass_grants.reason",
	"provider_doc_records.reason",
	"provider_psa_tickets.reason",
	"provider_rmm_devices.action_reason",
	"remediation_playbook_runs.terminal_reason",
	"rogue_certificate_revocations.reason",
	"secret_project_members.grant_reason",
	"secret_scoped_syncs.last_reconcile_reason",
	"secret_sync_workload_identity_sources.status_reason",
	"spiffe_upstream_jwt_keys.revoke_reason",
	"ssh_certificate_revocations.reason",
	"ssh_trust_fleet_hosts.skip_reason",
	"switching_import_rows.reason",
	"switching_waves.rollback_reason",
	"tenant_control_plane_keygen.reason",
	"tenant_provider_work_changes.action",
	"tenant_provider_work_changes.path",
	"workload_attester_trust_sources.revoked_reason",
	"workload_identities.reason",
	"ordered_rollouts.held_why",
	"ordered_rollouts.name",
}

// privacyFreeJSONColumns hold such text inside a JSON value.
var privacyFreeJSONColumns = []string{
	"operation_approval_requests.facts",
}

// The agent delegation tables are migrated by their own module, where it is part of the program.
func init() {
	RegisterPersonColumns(nil, []string{"agent_revocation_directives.reason", "agent_revocation_pending.reason"})
}

// privacyStoredMessages are what the queue was asked to send and what a repeated request is
// answered with.
var privacyStoredMessages = []string{
	"idempotency_keys.result",
	"outbox.payload",
}

// privacyReviewedColumns look like a person by their name and are not in the registry.
var privacyReviewedColumns = map[string]string{ // #nosec G101 -- names of columns and the reason for each, no credential (CWE-798)
	"adcs_template_posture.display_name":                      "the name of a certificate template in the directory, not of a person",
	"adcs_template_posture.published_by":                      "directory security principals of a template, read from the directory at each scan, in an array",
	"ca_signer_handle_claims.preparation_event_actor":         "the exact event actor that a CA ceremony recovery replays; the history rewrite changes it with the event",
	"broker_agents.subject":                                   "the workload subject that the binding matches; changing it would change who may use the agent ID",
	"certificates.key_generated_by":                           "the agent or component that generated the key; the certificate trigger admits a write of it only in event order",
	"certificates.observed_by":                                "the agent or component that observed the certificate; the certificate trigger admits a write of it only in event order",
	"deployment_kek_domain.last_transition_actor":             "has no tenant_id: it names the operator of the deployment, not a person of a tenant",
	"compromise_incidents.reason":                             "keyCompromise, cACompromise, aACompromise or empty; the API and the projection admit nothing else",
	"code_signing_keys.replaced_by":                           "the name of the signing key that took over",
	"outbox.refusal_reason":                                   "what a destination answered to a delivery, without what was sent to it; a delivery that succeeds clears it",
	"revocation_endpoint_health.certificate_subject":          "the subject of a CA or responder certificate that was probed, not a person of the tenant",
	"revocation_endpoint_health.issuer_subject":               "the subject of a CA or responder certificate that was probed, not a person of the tenant",
	"revocation_endpoint_health.responder_subject":            "the subject of a CA or responder certificate that was probed, not a person of the tenant",
	"secret_sync_recovery_authority.reason":                   "has no tenant_id; text that the product writes, and a CHECK ties it to the receiver authorization",
	"secret_sync_workload_identity_sources.subject":           "the claim of a workload token that the binding matches; changing it would change what the binding admits",
	"tenant_member_offboard_commands.recovery_blocked_reason": "a closed set of codes, fixed by a CHECK",
	"tenant_member_upsert_commands.recovery_blocked_reason":   "a closed set of codes, fixed by a CHECK",
	"sign_in_answers.subject_ref":                             "a reference; the erasure deletes the person's row",
	"sign_in_tokens.subject_ref":                              "a reference; the row goes with the session, which the erasure ends",
	"certificate_scts.inclusion_reason":                       "the text a certificate transparency log gives for an inclusion",
	"certificate_scts.sct_reason":                             "the text a certificate transparency log gives for a signed timestamp",
}

// PrivacyPersonColumns lists the registry and the extension columns as "table.column", with
// their kind.
func PrivacyPersonColumns() map[string]string {
	out := map[string]string{}
	for _, c := range append(privacyRegistry(), extensionColumns...) {
		out[c.table+"."+c.column] = [...]string{"person", "text", "cleared", "json", "bytes"}[c.kind]
	}
	return out
}

// extensionColumns are the person and text columns of tables that an extension
// migrates itself. They are erased like the Core's, where the table exists.
var extensionColumns []privacyPersonColumn

// RegisterPersonColumns adds an extension's columns, each as "table.column": names
// hold one account name, texts what somebody wrote. It is called from an init.
func RegisterPersonColumns(names, texts []string) {
	for kind, keys := range map[personColumnKind][]string{personColumn: names, textColumn: texts} {
		for _, key := range keys {
			t, c, _ := strings.Cut(key, ".")
			extensionColumns = append(extensionColumns, privacyPersonColumn{table: t, column: c, kind: kind})
		}
	}
}

// privacyRegistryTx is the Core's registry and the extension columns whose table
// this database has.
func privacyRegistryTx(ctx context.Context, tx pgx.Tx) ([]privacyPersonColumn, error) {
	out := privacyRegistry()
	for _, c := range extensionColumns {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, c.table).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			out = append(out, c)
		}
	}
	return out, nil
}

// PrivacyReviewedColumns lists the columns that are not in the registry, with the reason.
func PrivacyReviewedColumns() map[string]string { return privacyReviewedColumns }

func privacyRegistry() []privacyPersonColumn {
	var out []privacyPersonColumn
	split := func(key string) (string, string) { t, c, _ := strings.Cut(key, "."); return t, c }
	for _, key := range privacyPersonNameColumns {
		t, c := split(key)
		out = append(out, privacyPersonColumn{table: t, column: c, kind: personColumn})
	}
	for _, key := range privacyFreeTextColumns {
		t, c := split(key)
		out = append(out, privacyPersonColumn{table: t, column: c, kind: textColumn})
	}
	for _, key := range privacyFreeJSONColumns {
		t, c := split(key)
		out = append(out, privacyPersonColumn{table: t, column: c, kind: jsonColumn})
	}
	for _, key := range privacyReasonColumns {
		t, c := split(key)
		out = append(out, privacyPersonColumn{table: t, column: c, kind: jsonColumn, reasons: true})
	}
	for _, key := range privacyStoredMessages {
		t, c := split(key)
		out = append(out, privacyPersonColumn{table: t, column: c, kind: bytesColumn})
	}
	return append(out, privacyPersonColumn{table: "ownership_role_answers", column: "reason", kind: clearedColumn, refColumn: "person_ref"})
}

// PrivacyMention says how many rows of a table name the person.
type PrivacyMention struct {
	Table string `json:"table"`
	Rows  int    `json:"rows"`
}

// predicate is the condition on a row that names the person; $2 is the subject and $3 its reference.
func (c privacyPersonColumn) predicate() string {
	switch c.kind {
	case personColumn:
		return c.column + " = $2"
	case textColumn:
		return "privacy_subject_text_match(" + c.column + ", $2)"
	case jsonColumn:
		return "privacy_subject_text_match(" + c.column + "::text, $2)"
	}
	return "(" + c.refColumn + " = $3 AND " + c.column + " <> '')"
}

// uncountedTables hold rows that only a named circle may know of. Erasing a
// person reaches them; no count of them is given to anybody.
var uncountedTables = map[string]bool{}

// RegisterUncountedPersonTables keeps the tables of an extension out of every
// count of the rows that name a person, from an init.
func RegisterUncountedPersonTables(tables ...string) {
	for _, t := range tables {
		uncountedTables[t] = true
	}
}

// ownErasureRecords keeps the request to erase a person, and the decisions on it, out of the
// count of what names them. A review would otherwise change by being approved, and the
// approved erasure would be refused as changed. The erasure rewrites these records all the same.
var ownErasureRecords = map[string]string{
	"operation_approval_requests": " AND resource_kind <> 'privacy_subject'",
	"operation_approval_decisions": ` AND request_id NOT IN (SELECT id FROM operation_approval_requests
		WHERE tenant_id = $1 AND resource_kind = 'privacy_subject')`,
}

// countPersonColumns counts, for each table of the registry, the rows that name the subject.
func countPersonColumns(ctx context.Context, tx pgx.Tx, tenantID, subject, subjectRef string) ([]PrivacyMention, error) {
	registry, err := privacyRegistryTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	byTable := map[string][]string{}
	for _, c := range registry {
		// Messages and answers are copies of records that are counted; approving the erasure
		// writes more of them.
		if c.kind != bytesColumn && !uncountedTables[c.table] {
			byTable[c.table] = append(byTable[c.table], c.predicate())
		}
	}
	tables := make([]string, 0, len(byTable))
	for t := range byTable {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	var out []PrivacyMention
	for _, t := range tables {
		var rows int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+t+` WHERE tenant_id = $1 AND $2::text = $2 AND $3::text = $3 AND (`+strings.Join(byTable[t], " OR ")+`)`+ownErasureRecords[t],
			tenantID, subject, subjectRef).Scan(&rows); err != nil {
			return nil, err
		}
		if rows > 0 {
			out = append(out, PrivacyMention{Table: t, Rows: rows})
		}
	}
	return out, nil
}

func totalMentions(mentions []PrivacyMention) int {
	total := 0
	for _, m := range mentions {
		total += m.Rows
	}
	return total
}

type rebuildContextKey struct{}

// WithRebuild marks the context of a replay of the event history into the read model.
func WithRebuild(ctx context.Context) context.Context {
	return context.WithValue(ctx, rebuildContextKey{}, true)
}

func inRebuild(ctx context.Context) bool { return ctx.Value(rebuildContextKey{}) == true }

func rebuiltTables() map[string]bool {
	out := make(map[string]bool, len(ReadModelTables))
	for _, t := range ReadModelTables {
		out[t] = true
	}
	return out
}

// erasePersonColumns applies the erasure to every column of the registry. A rebuild skips the
// tables that it refills.
func erasePersonColumns(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, placeholder string) error {
	refilled := rebuiltTables()
	registry, err := privacyRegistryTx(ctx, tx)
	if err != nil {
		return err
	}
	for _, c := range registry {
		if inRebuild(ctx) && refilled[c.table] {
			continue
		}
		if err := c.erase(ctx, tx, tenantID, subjectRef, placeholder); err != nil {
			return err
		}
	}
	if inRebuild(ctx) && refilled["tenant_provider_permissions"] {
		return nil
	}
	return eraseProviderWorkPeople(ctx, tx, tenantID, subjectRef, placeholder)
}

func (c privacyPersonColumn) distinctSQL() string {
	if c.kind == bytesColumn {
		return `SELECT DISTINCT encode(` + c.column + `, 'hex') FROM ` + c.table + ` WHERE tenant_id = $1 AND ` + c.column + ` IS NOT NULL`
	}
	if c.kind == jsonColumn {
		return `SELECT DISTINCT ` + c.column + `::text FROM ` + c.table + ` WHERE tenant_id = $1 AND ` + c.column + ` IS NOT NULL`
	}
	return `SELECT DISTINCT ` + c.column + ` FROM ` + c.table + ` WHERE tenant_id = $1 AND ` + c.column + ` IS NOT NULL AND ` + c.column + ` <> ''`
}

func (c privacyPersonColumn) updateSQL() string {
	switch c.kind {
	case clearedColumn:
		return `UPDATE ` + c.table + ` SET ` + c.column + ` = '' WHERE tenant_id = $1 AND ` + c.refColumn + ` = $2 AND ` + c.column + ` <> ''`
	case textColumn:
		return `UPDATE ` + c.table + ` SET ` + c.column + ` = $3 WHERE tenant_id = $1 AND ` + c.column + ` = $2`
	case jsonColumn:
		return `UPDATE ` + c.table + ` SET ` + c.column + ` = $3::jsonb WHERE tenant_id = $1 AND ` + c.column + `::text = $2`
	case bytesColumn:
		return `UPDATE ` + c.table + ` SET ` + c.column + ` = decode($3, 'hex') WHERE tenant_id = $1 AND ` + c.column + ` = decode($2, 'hex')`
	}
	return `UPDATE ` + c.table + ` SET ` + c.column + ` = $3 WHERE tenant_id = $1 AND ` + c.column + ` = ANY($2::text[])`
}

func (c privacyPersonColumn) erase(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, placeholder string) error {
	if c.kind == clearedColumn {
		_, err := tx.Exec(ctx, c.updateSQL(), tenantID, subjectRef)
		return err
	}
	values, err := selectStrings(ctx, tx, c.distinctSQL(), tenantID)
	if err != nil {
		return err
	}
	if c.kind == personColumn {
		var erased []string
		for _, v := range values {
			if subjectValueMatches(tenantID, subjectRef, v) {
				erased = append(erased, v)
			}
		}
		if len(erased) == 0 {
			return nil
		}
		if done, err := admitted(ctx, tx, func() error {
			_, err := tx.Exec(ctx, c.updateSQL(), tenantID, erased, placeholder)
			return err
		}); err != nil || done {
			return err
		}
		// A row of the person that would meet the row of their placeholder under a key goes: the
		// placeholder's row stands for the person.
		_, err := admitted(ctx, tx, func() error {
			_, err := tx.Exec(ctx, `DELETE FROM `+c.table+` WHERE tenant_id = $1 AND `+c.column+` = ANY($2::text[])`, tenantID, erased)
			return err
		})
		return err
	}
	if c.kind == bytesColumn {
		return c.eraseMessages(ctx, tx, tenantID, subjectRef, placeholder, values)
	}
	for _, v := range values {
		next := redactSubjectTokens(tenantID, subjectRef, placeholder, v)
		if c.reasons {
			if next, err = clearNamedReasons(v, func(reason string) bool {
				return redactSubjectTokens(tenantID, subjectRef, placeholder, reason) != reason
			}); err != nil {
				return err
			}
		}
		if next == v {
			continue
		}
		// A text that the redaction makes too long for its CHECK becomes the placeholder alone. A
		// column that takes neither holds a closed set of words, and none of them is a person.
		fallback := placeholder
		switch {
		case c.reasons: // the placeholder alone is no such document
			fallback = next
		case c.kind == jsonColumn:
			fallback = `["` + placeholder + `"]`
		}
		for _, text := range []string{next, fallback} {
			done, err := admitted(ctx, tx, func() error {
				_, err := tx.Exec(ctx, c.updateSQL(), tenantID, v, text)
				return err
			})
			if err != nil {
				return err
			}
			if done {
				break
			}
		}
	}
	return nil
}

// clearNamedReasons returns the document without the reasons that names says name the
// person. A document without such a reason comes back as it was.
func clearNamedReasons(document string, names func(string) bool) (string, error) {
	decoder := json.NewDecoder(strings.NewReader(document))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", fmt.Errorf("store: read a document of the privacy registry: %w", err)
	}
	cleared := false
	var walk func(any)
	walk = func(v any) {
		switch typed := v.(type) {
		case map[string]any:
			if reason, ok := typed["reason"].(string); ok && names(reason) {
				delete(typed, "reason")
				cleared = true
			}
			for _, child := range typed {
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(value)
	if !cleared {
		return document, nil
	}
	out, err := json.Marshal(value)
	return string(out), err
}

// eraseMessages rewrites the readable JSON messages among values, given in hexadecimal.
func (c privacyPersonColumn) eraseMessages(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, placeholder string, values []string) error {
	for _, v := range values {
		raw, err := hex.DecodeString(v)
		if err != nil {
			return err
		}
		if !json.Valid(raw) {
			continue
		}
		next := redactSubjectTokens(tenantID, subjectRef, placeholder, string(raw))
		if next == string(raw) {
			continue
		}
		if _, err := tx.Exec(ctx, c.updateSQL(), tenantID, v, hex.EncodeToString([]byte(next))); err != nil {
			return err
		}
	}
	return nil
}

// admitted runs one statement and reports false, with the transaction as it was before, when a
// constraint refuses it. An erasure is an event of the history: a row that it cannot change must
// not stop the history, neither now nor in a rebuild. The preview goes on counting such a row.
func admitted(ctx context.Context, tx pgx.Tx, statement func() error) (bool, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	if err := statement(); err != nil {
		_ = sp.Rollback(ctx)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "23") { // integrity constraint violation
			return false, nil
		}
		return false, err
	}
	return true, sp.Commit(ctx)
}

// CheckPrivacyPersonColumnsTx runs every statement of the registry once, with a value that
// matches no row, so that a table, a column, a type or a trigger that refuses it shows at once.
func (s *Store) CheckPrivacyPersonColumnsTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	registry, err := privacyRegistryTx(ctx, tx)
	if err != nil {
		return err
	}
	for _, c := range registry {
		if _, err := selectStrings(ctx, tx, c.distinctSQL(), tenantID); err != nil {
			return errors.Join(errors.New("store: privacy registry "+c.table+"."+c.column), err)
		}
		args := []any{tenantID, []string{}, "erased:000000000000"}
		switch c.kind {
		case clearedColumn:
			args = []any{tenantID, "no such reference"}
		case textColumn:
			args = []any{tenantID, "no such text", "erased:000000000000"}
		case jsonColumn:
			args = []any{tenantID, "no such text", "[]"}
		case bytesColumn:
			args = []any{tenantID, "00", "00"}
		}
		if _, err := tx.Exec(ctx, c.updateSQL(), args...); err != nil {
			return errors.Join(errors.New("store: privacy registry "+c.table+"."+c.column), err)
		}
	}
	_, err = countPersonColumns(ctx, tx, tenantID, "no such subject", privacy.SubjectRef(tenantID, "no such subject"))
	return err
}
