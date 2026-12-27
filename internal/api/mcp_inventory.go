// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

// A long serial resembles an opaque token. Only the certificate handler can attest that these
// exact digits are a certificate's serial number: trstctl keeps the certificate, or its own
// scan read them from it. Keep that proof inside this request. Never trust a serial solely by
// its shape.
type mcpPublicLeaf struct{ id, fingerprint string }

func recordMCPPublicSerial(r *http.Request, c store.Certificate) {
	review, _ := r.Context().Value(mcpReviewKey{}).(*mcpReview)
	if review == nil || review.tenant != c.TenantID || c.ID == "" || !certificateSerialObserved(c) {
		return
	}
	if review.publicSerials == nil {
		review.publicSerials = make(map[mcpPublicLeaf]string)
	}
	review.publicSerials[mcpPublicLeaf{"certificate:" + c.ID, c.Fingerprint}] = store.DisplaySerial(c.Serial)
}

// certificateSerialObserved says that trstctl read c's serial number from the certificate. A
// scan keeps the certificate itself only where its source asks for that, and an import cannot
// claim to be a scan (validateIngestSource).
func certificateSerialObserved(c store.Certificate) bool {
	if c.Serial == "" || len(c.Serial) > 40 || strings.Trim(c.Serial, "0123456789abcdef") != "" {
		return false
	}
	if len(c.CertificateDER) == 0 {
		return strings.HasPrefix(c.Source, "discovery:")
	}
	if crypto.SHA256Hex(c.CertificateDER) != c.Fingerprint {
		return false
	}
	_, serial, err := crypto.CertificateIssuerAndSerial(c.CertificateDER)
	return err == nil && serial == c.Serial
}

// Restore only a serial that trstctl read itself for this record. Leave the
// general redactor unchanged for all other fields and for metadata-only imports.
func (m *mcpReview) applyPublicSerials(findings []mcpserver.Finding) {
	restore := func(attrs map[string]string, key mcpPublicLeaf, name string) {
		if serial, ok := m.publicSerials[key]; ok && attrs[name] == aimodel.DefaultRedactor(serial) {
			attrs[name] = serial
		}
	}
	for _, f := range findings {
		if f.Kind == "certificate" {
			restore(f.Attributes, mcpPublicLeaf{f.FindingID, f.Attributes["fingerprint"]}, "serial")
			continue
		}
		// A certificate inside another answer, such as deployment evidence.
		restore(f.Attributes, mcpPublicLeaf{"certificate:" + f.Attributes["certificate.id"], f.Attributes["certificate.fingerprint"]}, "certificate.serial")
	}
}

// Each read has one argument contract and one safe response projection. Keep
// REST responsible for permissions, record lookup and tenant isolation.
type mcpInventoryView struct {
	defaultLimit      string
	page              bool
	byID              bool
	pathKey           string
	compoundPath      func(mcpCallRequest) error
	validateBody      func(json.RawMessage) error
	validateSelectors func(mcpCallRequest) error
	scoped            func(string, mcpCallRequest, []byte) (mcpCallResponse, error)
	keys              []string
	usage             string
	project           func(json.RawMessage) (mcpserver.Finding, error)
	detail            func(string, []byte) (mcpCallResponse, error)
	draft             bool
	preview           func(mcpCallRequest, json.RawMessage) (mcpserver.Finding, error)
}

var mcpInventoryViews = map[string]mcpInventoryView{
	mcpPAMTargets: {
		detail: mcpBrokerInventory,
		usage:  "Check up to 200 caller-visible privileged access targets by type and ID. Enabled describes registration. Verify connectivity separately.",
	},
	"rest_get_pam_target": {
		compoundPath: mcpBrokerTargetPath, scoped: mcpBrokerTargetDetail,
		usage: "Set path_params.target_type and path_params.id from the privileged access target list to check one registration. Verify connectivity separately.",
	},
	mcpPAMCheckouts: {
		detail: mcpBrokerInventory,
		usage:  "Check up to 200 recent checkout requests by request ID, recorded state and expiry. Check-in does not establish rotation.",
	},
	mcpPAMEmergency: {
		detail: mcpBrokerInventory,
		usage:  "Check up to 200 recent emergency grants by session ID, expiry and review status. A full history page may omit older grants.",
	},
	mcpPrivacyExportTool: {
		validateBody: mcpPrivacyBody(mcpPrivacyExportTool), scoped: mcpPrivacySummary,
		usage: "Set body.subject for a single subject. This read logs a disclosure and returns only caller-visible category counts. Use the privacy console for the actual records.",
	},
	mcpPrivacyPreviewTool: {
		validateBody: mcpPrivacyBody(mcpPrivacyPreviewTool), scoped: mcpPrivacySummary,
		usage: "Set body.subject and optional body.reason. Review counts, archive evidence and holds. No records are erased and no execution fingerprint is returned.",
	},
	"rest_list_agents": {
		keys: []string{"name", "limit", "cursor"}, defaultLimit: "20", validateSelectors: mcpAgentSelectors, scoped: mcpAgentPage,
		usage: "List agent IDs and server-evaluated presence. Set query.name for one exact agent without a cursor. Otherwise use query.limit (1–100) and pass next_cursor as query.cursor until absent. Online does not prove deployment.",
	},
	"rest_assess_migration": {
		validateBody: mcpAssessmentBody, scoped: mcpMigrationAssessment,
		usage: "Pass body.waves with unique ordinal values and identity UUID members. Set body.require_full_trust or body.min_trust_percent. Optional revoke_predecessors checks a CA switch. Totals cover all members. Up to 199 member rows show missing observations. No migration starts.",
	},
	"rest_preview_switching_import": {
		validateBody: mcpSwitchingBody, preview: mcpImportPreview,
		usage: "Supply body.export and any column_map, or the account order. Read outcome counts only. Compare the digest from POST /api/v1/switching/imports/preview before applying.",
	},
	"rest_get_switching_import": {
		byID: true, scoped: mcpSwitchingPage, validateSelectors: mcpSwitchingTarget,
		usage: "Set path_params.id to an import ID to see intake status and row totals. An import grants no renewal authority.",
	},
	"rest_list_switching_imports": {
		keys: []string{"limit"}, defaultLimit: "20", scoped: mcpSwitchingPage, validateSelectors: mcpSwitchingImportLimit,
		usage: "List recent imports. query.limit is 1–100. A full list can omit older imports. Look up a known ID directly.",
	},
	"rest_list_switching_import_rows": {
		byID: true, keys: []string{"limit", "after", "outcome", "watch_status"}, defaultLimit: "200", validateSelectors: mcpSwitchingRowSelectors, scoped: mcpSwitchingPage,
		usage: "Set path_params.id to the import ID. Filter by query.outcome and query.watch_status. Keep both filters and send next_cursor as query.after. query.limit is 1–1000.",
	},
	"rest_preview_switching_wave": {
		byID: true, validateBody: mcpSwitchingBody, validateSelectors: mcpSwitchingTarget, preview: mcpWavePreview,
		usage: "Set path_params.id to the import ID and supply body.name and body.assignments. Check planned, excluded and approval counts. Inspect the native preview before transferring renewal.",
	},
	"rest_list_switching_waves": {
		byID: true, scoped: mcpSwitchingPage, validateSelectors: mcpSwitchingTarget,
		usage: "Set path_params.id to the import ID. Read up to 100 recent transfer states. Check truncated. Completion alone does not verify an endpoint.",
	},
	"rest_get_switching_wave": {
		byID: true, scoped: mcpSwitchingPage, validateSelectors: mcpSwitchingTarget,
		usage: "Set path_params.id to the wave ID. Inspect transfer status, incomplete preparation, rollback and paused renewals. Confirm endpoint state independently.",
	},

	"rest_list_approval_requests": {
		page: true, keys: []string{"status", "limit", "cursor"}, defaultLimit: "20", validateSelectors: mcpReviewPageSelectors, project: mcpApprovalStatus,
		usage: "List visible review statuses. Use query.status and follow next_cursor with query.cursor. Inspect the exact request in Approvals before voting.",
	},
	"rest_get_access_change_request": {
		byID: true, project: mcpAccessRequestStatus,
		usage: "Set path_params.id to read one access decision. Approval alone cannot confirm effective privileges.",
	},
	"rest_list_access_change_requests": {
		page: true, keys: []string{"limit", "cursor"}, defaultLimit: "20", validateSelectors: mcpReviewPageSelectors, project: mcpAccessRequestStatus,
		usage: "List access requests with approval counts. Follow next_cursor with query.cursor. Verify effective access separately.",
	},
	"rest_get_rehearsal_scenario": {
		byID: true, project: mcpScenarioStatus,
		usage: "Set path_params.id to check a saved scenario revision. Inspect run history to see which revision ran.",
	},
	"rest_list_rehearsal_scenarios": {
		detail: mcpRehearsalHistory,
		usage:  "List visible scenario IDs, failure kinds and revisions. No arguments. Check truncated before assuming complete coverage.",
	},
	"rest_list_rehearsal_runs": {
		byID: true, detail: mcpRehearsalHistory,
		usage: "Set path_params.id to the scenario ID. Compare mode, status, verdict and revision across its recent runs.",
	},
	"rest_get_rehearsal_run": {
		byID: true, project: mcpRunStatus,
		usage: "Set path_params.id to a run ID. A matched mock is evidence about the simulation only.",
	},
	"rest_get_control_plane_keygen": {
		usage:   "Check whether central generation is enabled, whether it was explicitly decided, and how many active certificates depend on it.",
		project: mcpKeyGeneration,
	},
	"rest_get_single_operator": {
		usage:   "Distinguish the configured single-operator mode from effective standing and approval constraints.",
		project: mcpSingleOperator,
	},
	"rest_get_tenant_setup_checklist": {
		usage:   "Check first-run milestones. A completed guide alone does not establish issuance, recovery or access by another administrator.",
		project: mcpTenantSetup,
	},
	"rest_list_cbom_assets": {
		keys: []string{"limit", "cursor"}, validateSelectors: mcpCBOMSelectors, scoped: mcpCBOMResult,
		usage: "Scan observations and certificate inventory use separate evidence. Follow next_cursor with query.cursor. query.limit (1–100) controls the certificate page. Only the first page includes scans.",
	},
	"rest_list_connector_targets": {
		keys: []string{"limit", "cursor"}, defaultLimit: "20", validateSelectors: mcpTargetListSelectors, scoped: mcpTargetPage,
		usage: "List target IDs, connector families and enabled state. Set query.limit (1–100) and follow next_cursor with query.cursor. Restart the list if the last target was removed. Check served certificates separately.",
	},
	"rest_get_connector_target": {
		byID: true, validateSelectors: mcpVerificationTargetSelector, scoped: mcpTargetDetail,
		usage: "Set path_params.id to read a deployment target's enabled state, rollback prerequisites and number of paused renewals. This does not deploy or roll back a certificate.",
	},
	"rest_list_verification_address_suggestions": {
		byID: true, validateSelectors: mcpVerificationTargetSelector, scoped: mcpVerificationTargetResult,
		usage: "Use path_params.id for the deployment target. Read the configured flag and returned suggestion count. Confirm addresses and verify live TLS separately.",
	},
	"rest_list_issuers": {
		page: true, keys: []string{"limit", "cursor"}, defaultLimit: "20", project: mcpIssuerFinding,
		usage: "Page through the issuer directory with query.limit and query.cursor. Public keys and chains are withheld.",
	},
	"rest_get_issuer": {
		byID: true, project: mcpIssuerFinding,
		usage: "Set path_params.id to an issuer ID. Returns directory metadata only.",
	},
	"rest_list_issuance_request_issuers": {
		page: true, project: mcpIssuerChoice,
		usage: "No arguments. Read permitted issuer choices for a request. Use both source and ID. Signing is checked separately.",
	},
	"rest_list_ca_authorities": {
		page: true, project: mcpAuthorityFinding,
		usage: "No arguments. Read authority status and expiry. Certificates, signer handles and ceremony details are withheld.",
	},
	"rest_list_issuer_capabilities": {
		detail: mcpIssuerCapabilities,
		usage:  "No arguments. Compare issuer types supported by this build. This does not list configured accounts.",
	},
	"rest_get_expiry_coverage": {
		usage:   "Check the configured interim responder for unassigned certificates. Requires ownership and notifications read access. Configuration does not prove delivery or acceptance.",
		project: mcpExpiryCoverage,
	},
	"rest_list_static_secret_rotations": {
		page: true, keys: []string{"key", "limit", "cursor"}, defaultLimit: "20", validateSelectors: mcpRotationSelectors,
		usage: "List visible rotation jobs. Optional query.key matches one exact secret name. Continue with query.cursor even after an empty page. Credential validity and application adoption are separate.", project: mcpRotationJob,
	},
	"rest_get_static_secret_rotation": {
		byID: true, validateSelectors: mcpRotationID,
		usage: "Pass path_params.id for one rotation. Check the provider outcome, requested applications and their latest verified versions separately.", project: mcpRotationJob,
	},
	"rest_list_secret_deliveries": {
		keys: []string{"name"}, validateSelectors: mcpDeliverySelector, scoped: mcpRotationDeliveries,
		usage: "Supply query.name for one secret. Compare the stored version with what each reporting application loaded and verified. Unreported applications are unknown.",
	},
	"rest_list_secret_rotation_schedules": {
		page: true, keys: []string{"limit", "cursor"}, defaultLimit: "20",
		usage: "List visible schedules with current state and last recorded run. Continue with query.cursor even after an empty page.", project: mcpRotationSchedule,
	},
	"rest_get_secret_rotation_schedule": {
		byID: true, validateSelectors: mcpRotationID,
		usage: "Pass path_params.id for a rotation schedule. Check status before interpreting the next run.", project: mcpRotationSchedule,
	},
	"rest_preview_secret_promotion": {
		pathKey: "project", validateBody: validateMCPPromotionBody, validateSelectors: validateMCPProject, preview: mcpPromotionPreview,
		usage: "Set path_params.project, body.from, body.to and optional body.folder. Review create, update, unchanged and blocked counts. Check the native plan and its plan_digest before applying.",
	},
	"rest_preview_secret_restore": {
		pathKey: "project", validateBody: validateMCPRestoreBody, validateSelectors: validateMCPProject, preview: mcpRestorePreview,
		usage: "Set path_params.project, body.environment, a past RFC 3339 body.at and optional body.folder. Review restore, retained deletion, unchanged, newer and blocked counts. Check the native plan and its plan_digest before applying.",
	},

	"rest_preview_static_secret_rotation": {
		validateBody: mcpRotationBody, preview: mcpRotationPlan,
		usage: "Check a rotation without running it. Use body.provider, body.key and body.old_ref (a reference, never a password). Include the same consumer and deadline settings as the intended change. Requires secrets:write.",
	},

	"rest_get_secret_project": {
		pathKey: "project", validateSelectors: validateMCPProject, scoped: mcpSecretProjectSummary,
		usage: "Set path_params.project for visible counts and missing owner IDs. Hidden environments remain unknown. Check truncated for the per-environment limit. Names, members, paths and values are withheld.",
	},

	"rest_list_dynamic_secret_providers": {
		usage:  "List configured sources visible to this caller, role names and lifetime limits. No arguments. This does not test a connection.",
		detail: mcpLeaseSources,
	},
	"rest_list_my_dynamic_secret_leases": {
		page: true, keys: []string{"limit", "cursor"}, defaultLimit: "20",
		usage:   "List your temporary access requests for visible sources. Continue with query.cursor and query.limit. Check revocation_status separately from lease_state.",
		project: mcpLeaseHistory,
	},
	"rest_get_dynamic_secret_lease": {
		pathKey: "lease_id",
		usage:   "Use path_params.lease_id for one temporary access record. Compare the lease state, removal method and provider confirmation. No credential is returned.",
		project: mcpLeaseDetail,
	},
	"rest_preview_dynamic_secret_lease": {
		validateBody: mcpLeaseBody,
		usage:        "Pass provider, role and ttl_seconds in body. Requires secrets:write. Checks the configured role and lifetime without contacting the source or granting access.",
		preview:      mcpLeasePlan,
	},
	"rest_get_application_estate": {
		keys: []string{"application_id", "review_id"}, validateSelectors: mcpEstateSelectors, scoped: mcpEstateResult,
		usage: "Set query.application_id and optionally query.review_id. Compare current inventory with the selected review. Unknown coverage has no service total. Use rest_get_identity_application_view for each reviewed backend.",
	},
	"rest_get_identity_application_view": {
		byID:   true,
		usage:  "Use path_params.id for the identity. Compare inventory, a single observation and reviewed servers separately. Missing sections may require additional permissions. Use the alert and approval tools for history.",
		detail: mcpApplicationResult,
	},
	"rest_list_identity_application_alerts": {
		byID: true, page: true, keys: []string{"cursor"},
		usage:   "Use path_params.id for the identity. Requires notifications:read. Pass next_cursor as query.cursor even after an empty page. Check delivery in the notification record.",
		project: mcpApplicationAlert,
	},
	"rest_list_identity_application_approvals": {
		byID: true, page: true, keys: []string{"cursor"},
		usage:   "Use path_params.id for the identity. Requires certs:issue to read certificate decisions. Follow next_cursor in query.cursor to see older decisions. Approval does not prove issuance.",
		project: mcpApplicationApproval,
	},
	"rest_preview_notification_routing": {
		keys:    []string{"severity", "workspace", "asset_ref", "owner_ref"},
		usage:   "Set query.severity (default informational). Optional query.asset_ref, query.owner_ref and query.workspace select the most specific automatic rule. Check delivery receipts separately.",
		preview: mcpEffectiveRoute,
	},
	"rest_preview_notification_routing_policy": {
		draft:   true,
		usage:   "Pass a routing policy in body with name and default_channels or channels_by_severity. Requires notifications:write. Review the normalized plan and unavailable destinations without saving or sending.",
		preview: mcpRouteDraft,
	},
	"rest_list_notification_channels": {
		page:    true,
		usage:   "List supported channels with enabled and configured state. No arguments. Custom destinations use a private reference. Configuration does not confirm delivery.",
		project: mcpNotificationChannel,
	},
	"rest_get_notification_channel": {
		byID:    true,
		usage:   "Set path_params.id to the channel ID, such as webhook. Check workspace overrides and server fallback. Labels, addresses and credential references are withheld.",
		project: mcpNotificationChannel,
	},
	"rest_list_notification_routing_policies": {
		page:    true,
		usage:   "List route IDs, scope, default and severity-specific channels and digest intervals. No arguments. A rule alone does not prove delivery.",
		project: mcpNotificationPolicy,
	},
	"rest_get_notification_routing_policy": {
		byID:    true,
		usage:   "Set path_params.id to the policy UUID. Inspect the configured routes without the private name, contacts or scope reference.",
		project: mcpNotificationPolicy,
	},
	"rest_list_notifications": {
		page: true, keys: []string{"status", "order", "limit", "cursor"}, defaultLimit: "20",
		usage:   "Filter inbox records by query.status. Keep query.order and query.status when paging with query.cursor. Message text and recipient contacts are withheld.",
		project: mcpNotificationFinding,
	},
	"rest_get_notification": {
		byID:    true,
		usage:   "Set path_params.id to the notification ID. Check delivery, read and personal response evidence separately. Contact details and message text are withheld.",
		project: mcpNotificationFinding,
	},
	"rest_list_unowned_identities": {
		page: true, keys: []string{"limit", "cursor"}, defaultLimit: "20",
		usage:   "What has no owner: every certificate in use without one, and the identities with an ownership gap. Page identities with query.limit and query.cursor.",
		project: mcpOwnershipGap,
	},
	"rest_list_ownership_conflicts": {
		page: true, keys: []string{"limit", "cursor"}, defaultLimit: "20",
		usage:   "Check which owner fields disagree and which changes were refused. Page with query.limit and query.cursor. Field values are withheld.",
		project: mcpOwnershipConflict,
	},
	"rest_list_ownership_exceptions": {
		page: true, byID: true, keys: []string{"limit", "cursor"}, defaultLimit: "20",
		usage:   "Set path_params.id to the identity ID. Page through active and past exceptions with query.limit and query.cursor. Notes and actors are withheld.",
		project: mcpOwnershipException,
	},
	"rest_get_cmdb_reconcile_schedule": {
		usage:   "Read configuration state, progress and coverage. No arguments. Endpoint, cursor, credentials, query and error text are withheld.",
		project: mcpCMDBSchedule,
	},
	"rest_list_ownership_attribution": {
		scoped: mcpOwnerAttribution,
		usage:  "No arguments. Requires nhi:read. Returns inventory totals, owner types, metadata matches and unresolved references. Confirm contact readiness separately.",
	},
	"rest_list_owner_remediation_actions": {
		keys: []string{"owner_id"}, validateSelectors: validateMCPOwnerQueue, scoped: mcpOwnerActions,
		usage: "Optional query.owner_id selects one owner by UUID. Requires incidents:read. Returns totals by severity, open and accepted counts. Inspect run and delivery evidence separately.",
	},
	"rest_list_owners": {
		page: true, keys: []string{"limit", "cursor"},
		usage:   "Page through owner records with query.limit and query.cursor. No name filter or contact details.",
		project: mcpOwnerFinding,
	},
	"rest_get_owner": {
		byID:    true,
		usage:   "Use path_params.id for one owner and its attestation status. Expiry readiness depends on your permissions.",
		project: mcpOwnerFinding,
	},
	"rest_list_certificates": {
		page: true, keys: []string{"q", "filter", "limit", "cursor", "order", "expiring_before", "expiring_from"},
		usage:   "What expires next: query.order=expires_asc. Who answers: owner_name and owner_contact. Where installed: narrow to a few with query.q. Search with query.q, page with query.cursor.",
		project: mcpCertificateFinding,
	},
	"rest_search_audit": {
		defaultLimit:      mcpAuditPageSize,
		keys:              []string{"tool", "type", "feature_id", "action", "since", "until", "as_of", "q", "limit", "window", "cursor"},
		validateSelectors: mcpAuditSelectors,
		scoped:            mcpAuditWindow,
		usage:             "Use query.tool, type, feature_id, action, since, until, as_of, q, limit (1–100, default 50), window (latest, the default, or earliest) and cursor. The newest come first; pass next_cursor as query.cursor for older ones. Who changed what, and who read a secret (type secret.read_recorded): each record has time, type, actor and object. Give since and until with your time zone offset. Verify the signed export separately.",
	},
	"rest_ai_query": {
		validateBody: mcpAIBody, scoped: mcpAIAnswer,
		usage: "Pass body.surfaces (owners, certificates, graph, cbom, log) and body.question. Returns the answer text trstctl generated and the records it cites. Check sufficient: a question outside the grammar is answered with scoped evidence and marked insufficient.",
	},
	"rest_ai_rca": {
		validateBody: mcpAIBody, scoped: mcpAIAnswer,
		usage: "Pass body.question and optionally body.subject. Returns the answer text trstctl generated and the records it cites; sufficient is false when the evidence does not state a cause.",
	},
	"rest_get_certificate_health": {
		project: mcpCertificateHealth,
		usage:   "What to do first today, and is the installation healthy: what Home shows, waiting approvals, agents away and core services. Also expiry totals, cumulative.",
	},
	"rest_list_crl_distributions": {
		detail: mcpCRLDistributions,
		usage:  "No arguments. Read the last full CRL number, issuer times and counts for up to 100 CAs. Verify the exact serial and client rejection separately.",
	},
	"rest_get_identity_revocation_report": {
		byID: true, validateSelectors: mcpRevocationSelector, scoped: mcpRevocationEvidence,
		usage: "Set path_params.id to an identity ID. Compare up to 100 revoked leaves across CA status, installed material, new connections and existing sessions. Missing observations remain unknown.",
	},

	"rest_get_certificate": {
		byID: true, keys: []string{"include_public_chain"},
		usage:   "Use path_params.id for certificate metadata. The public chain is excluded.",
		project: mcpCertificateFinding,
	},
	"rest_get_certificate_by_fingerprint": {
		keys:    []string{"sha256"},
		usage:   "Set query.sha256 to the 64 hexadecimal digits of the certificate fingerprint.",
		project: mcpCertificateFinding,
	},
	"query_credentials": {
		page: true, keys: []string{"q", "filter", "kind", "limit", "cursor"},
		usage:   "Filter by query.q or query.kind. Continue with query.cursor.",
		project: mcpIdentityFinding,
	},
	"rest_list_access_roles": {
		page: true, project: mcpRoleFinding,
		usage: "No arguments. What each role may do: every permission of every built-in and custom role.",
	},
	"rest_list_identities": {
		page: true, keys: []string{"q", "filter", "kind", "limit", "cursor", "include_summary"},
		usage:   "Filter by query.q or query.kind. Continue with query.cursor.",
		project: mcpIdentityFinding,
	},
	"rest_get_identity": {
		byID:    true,
		usage:   "Use path_params.id for identity metadata. Values and custom attributes are excluded.",
		project: mcpIdentityFinding,
	},
	"rest_list_issuance_requests": {
		page: true, keys: []string{"status"},
		usage:   "Set query.status to filter the latest 200 matching requests. Check each signing outcome separately from approval.",
		project: mcpRequestFinding,
	},
	"rest_get_issuance_request": {
		byID:    true,
		usage:   "Use path_params.id to see the approval and signing status of one request.",
		project: mcpRequestFinding,
	},
	"rest_get_identity_issuance_result": {
		byID: true, keys: []string{"request_key"},
		usage:   "Set path_params.id and query.request_key for signing and delivery evidence. Issuance alone does not verify deployment.",
		project: mcpIssuanceFinding,
	},
}

// An unknown or conflicting filter must never broaden the requested read.
func (v mcpInventoryView) query(req mcpCallRequest) (map[string]string, error) {
	bad := func(message string) (map[string]string, error) { return nil, errStatus(http.StatusBadRequest, message) }
	if v.validateBody != nil {
		if err := v.validateBody(req.Body); err != nil {
			return nil, err
		}
	} else if v.draft {
		if body := bytes.TrimSpace(req.Body); len(body) == 0 || body[0] != '{' {
			return bad("provide the routing policy draft in body")
		}
	} else if len(req.Body) > 0 {
		return bad("inventory reads do not accept a body")
	}
	if req.IdentityID != "" || req.Reason != "" || req.CSRPem != "" || req.AuthorityID != "" || req.TTLSeconds != 0 || req.PreviousSerial != "" {
		return bad("inventory reads accept only subject, path_params and query")
	}
	pathKey := v.pathKey
	if v.byID {
		pathKey = "id"
	}
	if v.compoundPath != nil {
		if err := v.compoundPath(req); err != nil {
			return nil, err
		}
	} else {
		for k := range req.PathParams {
			if pathKey == "" || k != pathKey {
				return bad("unsupported inventory path parameter")
			}
		}
	}
	query := make(map[string]string, len(req.Query))
	for k, val := range req.Query {
		if !slices.Contains(v.keys, k) {
			return bad("unsupported inventory filter")
		}
		query[k] = strings.TrimSpace(val)
		if v.preview != nil && !validMCPRouteSelector(k, query[k]) {
			return bad("provide severity, a served workspace, owner/<id> or kind/<id> for an asset")
		}
	}
	if _, set := query["limit"]; !set && v.defaultLimit != "" {
		query["limit"] = v.defaultLimit
	}
	// One answer to a model stays at 100 records, also from a list whose own pages are larger.
	if limit, set := query["limit"]; set && v.page {
		if n, err := strconv.Atoi(limit); err != nil || n < 1 || n > 100 {
			return bad("query.limit must be an integer between 1 and 100")
		}
	}
	if chain, ok := query["include_public_chain"]; ok && chain != "false" {
		return bad("MCP returns certificate metadata only. Use the certificate API for a public chain.")
	}
	subject := strings.TrimSpace(req.Subject)
	switch {
	case pathKey != "":
		id := strings.TrimSpace(req.PathParams[pathKey])
		if id != "" && subject != "" && id != subject {
			return bad("subject and path_params." + pathKey + " must agree")
		}
		if id == "" {
			id = subject
		}
		if pathKey == "lease_id" && !validMCPLeaseID(id) {
			return bad("provide a valid lease_id from your request history")
		}
	case slices.Contains(v.keys, "q"):
		for _, k := range []string{"q", "filter"} {
			if value := query[k]; value != "" {
				if subject != "" && subject != value {
					return bad("subject, q and filter must agree when supplied together")
				}
				subject = value
			}
		}
		delete(query, "filter")
		if subject != "" {
			query["q"] = subject
		}
	case subject != "":
		return bad("this inventory read requires a named query filter instead of subject")
	}
	if v.validateSelectors != nil {
		if err := v.validateSelectors(req); err != nil {
			return nil, err
		}
	}
	return query, nil
}

// Only these selected attributes reach MCP. Neither the raw body nor unknown
// fields, private notes, certificate material or arbitrary attributes pass through.
func mcpInventoryResult(tool string, body []byte) (mcpCallResponse, error) {
	view, ok := mcpInventoryViews[tool]
	if view.detail != nil {
		return view.detail(tool, body)
	}
	if !ok || view.project == nil {
		return mcpCallResponse{}, fmt.Errorf("unknown inventory read")
	}
	var page struct {
		Items      []json.RawMessage              `json:"items"`
		NextCursor string                         `json:"next_cursor"`
		Summary    *identityStatusSummaryResponse `json:"summary"`
	}
	if view.page {
		if err := json.Unmarshal(body, &page); err != nil || page.Items == nil {
			return mcpCallResponse{}, fmt.Errorf("invalid inventory page")
		}
	} else {
		page.Items = []json.RawMessage{body}
	}
	// These routes send an unpaged listing. Keep the documented evidence limit
	// and never present a bounded answer as a complete set of authorities.
	const issuerLimit = 200
	issuerTruncated := (tool == "rest_list_ca_authorities" || tool == "rest_list_issuance_request_issuers") && len(page.Items) > issuerLimit
	if issuerTruncated {
		page.Items = page.Items[:issuerLimit]
	}
	findings := make([]mcpserver.Finding, 0, len(page.Items))
	var refs []string
	for _, raw := range page.Items {
		f, err := view.project(raw)
		if err != nil {
			return mcpCallResponse{}, err
		}
		findings = append(findings, f)
		refs = append(refs, f.EvidenceIDs...)
	}
	text := fmt.Sprintf("%d records on this page", len(findings))
	if len(findings) == 1 {
		text = "1 record on this page"
	}
	if !view.page {
		text = findings[0].Summary
	}
	if tool == "rest_list_identities" && page.Summary != nil {
		text += fmt.Sprintf(". The tenant has %d identities before filtering.", page.Summary.Total)
	}
	complete := page.NextCursor == "" && !issuerTruncated
	if issuerTruncated {
		text += ". More authorities are available. Use the full API listing."
	}
	if tool == "rest_list_issuance_requests" && len(page.Items) >= issuanceRequestListLimit {
		complete = false
		text += ". The request list reached its limit. Filter by status or look up a request by ID."
	}
	if tool == "rest_get_identity_issuance_result" && findings[0].Attributes["state"] == "unavailable" {
		complete = false
	}
	result := mcpResult(tool, text, refs, findings)
	result.NextCursor = page.NextCursor
	result.Truncated = page.NextCursor != "" || issuerTruncated
	result.Sufficient = &complete
	return result, nil
}

func mcpInventoryRecord(kind, id, source, summary string, at time.Time, attrs map[string]string) mcpserver.Finding {
	ref := kind + ":" + id
	for k, val := range attrs {
		if val == "" {
			delete(attrs, k)
			continue
		}
		if (k == "fingerprint" || kind == "identity_application" && (k == "observed_fingerprint" || k == "expected_fingerprint") || kind == "application_backend" && k == "observed_fingerprint") && mcpPublicFingerprint(val) {
			continue
		}
		attrs[k] = aimodel.DefaultRedactor(val)
	}
	return mcpserver.Finding{
		FindingID: ref, Kind: kind, Summary: summary, EvidenceIDs: []string{ref},
		Source: source, ObservedAt: mcpserver.At(at), Confidence: mcpserver.ConfidenceRecorded, Attributes: attrs,
	}
}

// Project the same ownership checks as the served directory. Expiry readiness
// only exists on a detail read with the additional route permissions. Never
// forward contact addresses, escalation chains, actors or source references.
func mcpOwnerFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var o ownerResponse
	if err := json.Unmarshal(raw, &o); err != nil || o.ID == "" || o.Kind == "" {
		return mcpserver.Finding{}, fmt.Errorf("invalid owner inventory row")
	}
	attrs := map[string]string{
		"kind":               o.Kind,
		"ownership_complete": strconv.FormatBool(o.OwnershipComplete),
		"ownership_attested": strconv.FormatBool(o.OwnershipAttested),
		"ownership_current":  strconv.FormatBool(o.OwnershipCurrent),
		// Accepted, not_answered, declined, offboarded or not_asked: whether the person named as
		// responsible has accepted. Empty when the read does not carry it.
		"acceptance": o.Acceptance,
	}
	// Some directories put an address in the display name as well.
	if !strings.Contains(o.Name, "@") {
		attrs["name"] = o.Name
	}
	quoteAttributes(attrs, "name")
	if o.OwnershipAttestationDueAt != nil {
		attrs["ownership_attestation_due_at"] = o.OwnershipAttestationDueAt.UTC().Format(time.RFC3339)
	}
	if ready := o.ExpiryReadiness; ready != nil {
		attrs["expiry_readiness"] = ready.Status
		if ready.Status == "checked" {
			attrs["primary_eligible"] = strconv.FormatBool(ready.PrimaryEligible)
			attrs["backup_eligible"] = strconv.FormatBool(ready.BackupEligible)
		}
	}
	return mcpInventoryRecord("owner", o.ID, "owners", "Owner record "+o.ID, o.CreatedAt, attrs), nil
}

func mcpCertificateFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var c certificateResponse
	if err := json.Unmarshal(raw, &c); err != nil || c.ID == "" {
		return mcpserver.Finding{}, fmt.Errorf("invalid certificate inventory row")
	}
	attrs := map[string]string{
		"subject": c.Subject, "issuer": c.Issuer,
		"serial": c.Serial, "fingerprint": c.Fingerprint,
		"status": c.Status, "key_algorithm": c.KeyAlgorithm,
		"source": c.Source, "lifecycle_status": c.LifecycleStatus,
		"revocation_pending": strconv.FormatBool(c.RevocationPending),
	}
	if c.OwnerID != nil {
		attrs["owner_id"] = *c.OwnerID
		attrs["owner_acceptance"] = c.OwnerAcceptance
	}
	if c.NotBefore != nil {
		attrs["not_before"] = c.NotBefore.UTC().Format(time.RFC3339)
	}
	if c.NotAfter != nil {
		attrs["not_after"] = c.NotAfter.UTC().Format(time.RFC3339)
	}
	attrs["deployment_location"] = c.DeploymentLocation
	quoteAttributes(attrs, "subject", "issuer", "deployment_location")
	quoteList(attrs, "dns_names", c.SANs)
	return mcpInventoryRecord("certificate", c.ID, "certificates", "Certificate inventory record "+c.ID, c.CreatedAt, attrs), nil
}

func mcpIdentityFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var id identityResponse
	if err := json.Unmarshal(raw, &id); err != nil || id.ID == "" {
		return mcpserver.Finding{}, fmt.Errorf("invalid credential identity row")
	}
	attrs := map[string]string{
		"name": id.Name, "kind": id.Kind,
		"status": id.Status, "owner_id": id.OwnerID,
		"inventory_state": id.InventoryState, "issuance_failure_code": id.IssuanceFailureCode,
	}
	if id.IssuerID != nil {
		attrs["issuer_id"] = *id.IssuerID
	}
	if id.NotAfter != nil {
		attrs["not_after"] = id.NotAfter.UTC().Format(time.RFC3339)
	}
	quoteAttributes(attrs, "name")
	return mcpInventoryRecord("identity", id.ID, "identities", "Credential identity "+id.ID, id.CreatedAt, attrs), nil
}

func mcpRequestFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var r issuanceRequestResponse
	if err := json.Unmarshal(raw, &r); err != nil || r.ID == "" || !validIssuanceState(r.Status) {
		return mcpserver.Finding{}, fmt.Errorf("invalid issuance request")
	}
	attrs := map[string]string{
		"subject": r.Subject, "owner_id": r.OwnerID,
		"identity_id": r.IdentityID, "status": r.Status,
		"issuance_status": r.IssuanceStatus, "issuance_failure_code": r.IssuanceFailureCode,
		"profile": r.Profile, "created_at": r.CreatedAt,
		"decided_at": r.DecidedAt, "issued_at": r.IssuedAt,
		"expires_at": r.ExpiresAt,
	}
	if r.Issuer != nil {
		attrs["issuer_id"] = r.Issuer.ID
		attrs["issuer_source"] = r.Issuer.Source
	}
	quoteAttributes(attrs, "subject")
	at, _ := time.Parse(time.RFC3339, r.CreatedAt)
	return mcpInventoryRecord("issuance_request", r.ID, "issuance_requests", "Issuance request "+r.ID+" is "+r.Status, at, attrs), nil
}

func mcpIssuanceFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var r identityIssuanceResultResponse
	if err := json.Unmarshal(raw, &r); err != nil || r.IdentityID == "" || r.RequestKey == "" {
		return mcpserver.Finding{}, fmt.Errorf("invalid issuance result")
	}
	if !slices.Contains([]string{"pending", "failed", "issued", "cancelled", "unavailable"}, r.State) ||
		(r.State == "issued") != (r.Certificate != nil) {
		return mcpserver.Finding{}, fmt.Errorf("invalid issuance result")
	}
	attrs := map[string]string{"identity_id": r.IdentityID, "state": r.State, "issuance_failure_code": r.IssuanceFailureCode}
	if d := r.Delivery; d != nil {
		attrs["delivery_status"] = d.Status
		attrs["attempts"] = strconv.Itoa(d.Attempts)
	}
	if r.Retry != nil {
		attrs["retry_allowed"] = strconv.FormatBool(r.Retry.Allowed)
	}
	var at time.Time
	if c := r.Certificate; c != nil {
		if c.ID == "" {
			return mcpserver.Finding{}, fmt.Errorf("missing issued certificate ID")
		}
		attrs["certificate_id"] = c.ID
		attrs["certificate_status"] = c.Status
		attrs["fingerprint"] = c.Fingerprint
		at = c.CreatedAt
	}
	f := mcpInventoryRecord("issuance_result", r.IdentityID, "identity_issuance_results", "Issuance result for identity "+r.IdentityID+" is "+r.State, at, attrs)
	// Distinguish separate requests for the same identity without returning the caller's key.
	f.FindingID += ":" + crypto.SHA256Hex([]byte(r.RequestKey))
	f.EvidenceIDs = []string{"identity:" + r.IdentityID}
	if r.Certificate != nil {
		f.EvidenceIDs = append(f.EvidenceIDs, "certificate:"+r.Certificate.ID)
	}
	return f, nil
}

// mcpRoleFinding lists a role with all of its permissions: a part of them answers
// "what may this role do" wrongly.
func mcpRoleFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var role roleResponse
	if err := json.Unmarshal(raw, &role); err != nil || role.Name == "" {
		return mcpserver.Finding{}, fmt.Errorf("invalid role row")
	}
	permissions, err := json.Marshal(role.Permissions)
	if err != nil {
		return mcpserver.Finding{}, err
	}
	name := mcpQuoted(role.Name)
	attrs := map[string]string{"name": name, "custom": strconv.FormatBool(role.Custom),
		"permissions": string(permissions), "permission_count": strconv.Itoa(len(role.Permissions))}
	listQuoted(attrs, []string{"name", "permissions"})
	finding := mcpInventoryRecord("role", crypto.SHA256Hex([]byte(role.Name))[:16], "access_roles", "One role and what it may do", time.Time{}, attrs)
	finding.Attributes["permissions"] = string(permissions)
	return finding, nil
}
