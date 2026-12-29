// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/issuancerequest"
)

// The ownership data-quality routes (I1/I2), kept apart from the owners CRUD.
//
// These five answer one question the rest of the owners CRUD does not — is the ownership we hold actually TRUE — and they share a single
// rule: an external source may fill in what nobody recorded and may never
// overwrite what a human attested.
//
// Ownership reconciliation remains structurally read-only. The separate
// certificate CI export routes require their own operator-owned write binding;
// neither ownership readers nor ticket writers acquire that authority.
func (a *API) ownershipDataQualityRoutes() []route {
	return append(a.cmdbCertificateExportRoutes(), []route{
		{method: "GET", path: "/api/v1/owners/{id}/responsibility", opID: "getOwnerResponsibility", summary: "Read who an owner record asks to accept responsibility, each person's answer, and why anybody cannot be asked", handler: a.getOwnerResponsibility, pathParams: []param{pathUUID("id")}, resSchema: "OwnerResponsibility", successCode: "200", perm: authz.OwnersRead},
		{method: "POST", path: "/api/v1/owners/{id}/responsibility/answer", opID: "answerOwnerRole", summary: "Accept or decline the role an owner record gives you; only the person it names can answer", handler: a.answerOwnerRole, pathParams: []param{pathUUID("id")}, reqSchema: "OwnerRoleAnswerRequest", resSchema: "OwnerRoleAnswerResult", successCode: "200", mutation: true, perm: authz.NotificationsWrite},
		{method: "POST", path: "/api/v1/ownership/responsibility/ask", opID: "askOwnerRoles", summary: "Ask everybody an owner record names who has not answered, for one owner record or for all", handler: a.askOwnerRoles, reqSchema: "OwnerRoleAskRequest", reqOptional: true, resSchema: "OwnerRoleAskResult", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "GET", path: "/api/v1/ownership/responsibility/requests", opID: "listOwnerRoleRequests", summary: "List what you were asked to accept and have not answered", handler: a.listOwnerRoleRequests, resSchema: "OwnerRoleRequestList", successCode: "200", perm: authz.NotificationsRead},
		{method: "GET", path: "/api/v1/ownership/expiry-coverage", opID: "getExpiryCoverage", summary: "Read interim expiry responsibility for unassigned certificates with ownership and notification read access", handler: a.getExpiryCoverage, resSchema: "ExpiryCoverage", successCode: "200", perm: authz.OwnersRead, alsoRequires: additionalTenantPermissions(authz.OwnersRead, expiryCoveragePermissions(false))},
		{method: "PUT", path: "/api/v1/ownership/expiry-coverage", opID: "changeExpiryCoverage", summary: "Set or clear interim expiry responsibility with ownership and notification read and write access", handler: a.changeExpiryCoverage, reqSchema: "ExpiryCoverageChange", resSchema: "ExpiryCoverage", successCode: "200", mutation: true, perm: authz.OwnersWrite, alsoRequires: additionalTenantPermissions(authz.OwnersWrite, expiryCoveragePermissions(true))},
		{method: "POST", path: "/api/v1/owners/import", opID: "importOwnership", summary: "Import ownership from CSV: fills in what is unrecorded, refuses to overwrite what a human attested", handler: a.importOwnership, reqSchema: "OwnershipCSV", reqContentType: "text/csv", resSchema: "OwnershipImportResult", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "POST", path: "/api/v1/owners/ownership-conflicts/{id}/resolve", opID: "resolveOwnershipConflict", summary: "Close an ownership disagreement with the reason it was decided", handler: a.resolveOwnershipConflict, pathParams: []param{pathUUID("id")}, reqSchema: "OwnershipResolveInput", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "GET", path: "/api/v1/owners/ownership-conflicts", opID: "listOwnershipConflicts", summary: "List unresolved ownership disagreements between recorded owners and an external source", handler: a.listOwnershipConflicts, query: ownershipPageParams("Rows per page, 1-500, default 100. Refused counts cover this page."), resSchema: "OwnershipConflictList", successCode: "200", perm: authz.OwnersRead},
		{method: "PUT", path: "/api/v1/owners/cmdb-schedule", opID: "putCMDBReconcileSchedule", summary: "Configure scheduled read-only reconciliation of ownership against a ServiceNow CMDB", handler: a.putCMDBSchedule, reqSchema: "CMDBReconcileScheduleInput", resSchema: "CMDBReconcileSchedule", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "POST", path: "/api/v1/owners/cmdb-schedule/run", opID: "runCMDBReconcileNow", summary: "Start a CMDB ownership sweep now, as the scheduler's own durable relay job, without waiting for the interval", handler: a.runCMDBScheduleNow, resSchema: "CMDBReconcileRunNow", successCode: "202", mutation: true, perm: authz.OwnersWrite},
		{method: "GET", path: "/api/v1/owners/cmdb-schedule", opID: "getCMDBReconcileSchedule", summary: "Read the CMDB schedule, bounded-page coverage, retained cursor, terminal run, and last failure", handler: a.getCMDBSchedule, resSchema: "CMDBReconcileSchedule", successCode: "200", perm: authz.OwnersRead},
		{method: "GET", path: "/api/v1/owners/unowned", opID: "listUnownedIdentities", summary: "List managed identities whose ownership cannot answer an incident question", handler: a.listUnownedIdentities, query: ownershipPageParams("Rows per page, 1-500, default 200. Counts and total cover this page."), resSchema: "UnownedQueue", successCode: "200", perm: authz.OwnersRead},
	}...)
}

// The I3 issuance-request lifecycle.
//
// Permissions reuse the EXISTING certs:request / certs:issue split, whose own
// doc comment says a requester cannot self-issue. Inventing a parallel
// certs:approve would give this surface a second separation-of-duties rule that
// could drift out of agreement with the one guarding direct issuance. Approve, deny, and cancel share one
// handler constructor so the transition and separation-of-duties rules cannot
// be enforced on one verb and forgotten on another.
func (a *API) issuanceRequestRoutes() []route {
	idPath := []param{pathUUID("id")}
	return []route{
		{method: "POST", path: "/api/v1/issuance-requests", opID: "openIssuanceRequest", summary: "Open a first-class issuance request with a real lifecycle", handler: a.createIssuanceRequest, reqSchema: "IssuanceRequestInput", resSchema: "IssuanceRequest", successCode: "201", mutation: true, perm: authz.CertsRequest, scope: scopeIssuanceRequestIssuer},
		{method: "POST", path: "/api/v1/issuance-requests/preview", opID: "previewIssuanceRequest", summary: "Validate and normalize an exact issuance request without writing state or contacting a certificate authority", handler: a.previewIssuanceRequest, reqSchema: "IssuanceRequestInput", resSchema: "IssuanceRequestPreview", successCode: "200", perm: authz.CertsRequest, scope: scopeIssuanceRequestIssuer},
		{method: "GET", path: "/api/v1/issuance-requests/issuers", opID: "listIssuanceRequestIssuers", summary: "List issuer choices visible to a certificate requester without disclosing issuer configuration", handler: a.listIssuanceRequestIssuers, resSchema: "IssuanceRequestIssuerList", successCode: "200", perm: authz.CertsRequest},
		{method: "GET", path: "/api/v1/issuance-requests", opID: "listIssuanceRequests", summary: "List issuance requests, including the denied and expired ones an audit needs", handler: a.listIssuanceRequests, resSchema: "IssuanceRequestList", successCode: "200", perm: authz.CertsRead},
		{method: "PUT", path: "/api/v1/issuance-requests/intake-schedule", opID: "putTicketIntakeSchedule", summary: "Configure bounded ServiceNow or Jira ticket intake with durable relay paging", handler: a.putTicketIntakeSchedule, reqSchema: "TicketIntakeInput", resSchema: "TicketIntakeSchedule", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "GET", path: "/api/v1/issuance-requests/intake-schedule", opID: "getTicketIntakeSchedule", summary: "Read one provider's durable ticket-intake cursor, coverage, terminal run, and last failure", handler: a.getTicketIntakeSchedule, query: []param{{name: "system", typ: "string", desc: "provider: servicenow (default) or jira"}, {name: "name", typ: "string", desc: "schedule name (default when omitted)"}}, resSchema: "TicketIntakeSchedule", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/issuance-requests/intake-schedules", opID: "listTicketIntakeSchedules", summary: "List this tenant's named ServiceNow and Jira intake schedules", handler: a.listTicketIntakeSchedules, resSchema: "TicketIntakeScheduleList", successCode: "200", perm: authz.CertsRead},
		{method: "DELETE", path: "/api/v1/issuance-requests/intake-schedule", opID: "deleteTicketIntakeSchedule", summary: "Remove one named intake schedule after its sweep completes", handler: a.deleteTicketIntakeSchedule, query: []param{{name: "system", typ: "string", desc: "provider: servicenow (default) or jira"}, {name: "name", typ: "string", desc: "schedule name (default when omitted)"}}, successCode: "204", mutation: true, perm: authz.CertsWrite},
		{method: "GET", path: "/api/v1/issuance-requests/{id}", opID: "getIssuanceRequest", summary: "Read one exact issuance request and its independent decision after it leaves the recent list", handler: a.getIssuanceRequest, pathParams: idPath, resSchema: "IssuanceRequest", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/issuance-requests/{id}/approve", opID: "approveIssuanceRequest", summary: "Approve a request; the requester can never approve their own", handler: a.decideIssuanceRequest(issuancerequest.StateApproved), pathParams: idPath, reqSchema: "IssuanceDecisionInput", reqOptional: true, resSchema: "IssuanceRequest", successCode: "200", mutation: true, approval: true, perm: authz.CertsIssue},
		{method: "POST", path: "/api/v1/issuance-requests/{id}/deny", opID: "denyIssuanceRequest", summary: "Deny a request with a reason the requester can act on", handler: a.decideIssuanceRequest(issuancerequest.StateDenied), pathParams: idPath, reqSchema: "IssuanceDecisionInput", resSchema: "IssuanceRequest", successCode: "200", mutation: true, approval: true, perm: authz.CertsIssue},
		{method: "POST", path: "/api/v1/issuance-requests/{id}/cancel", opID: "cancelIssuanceRequest", summary: "Withdraw your own request; only the requester may", handler: a.decideIssuanceRequest(issuancerequest.StateCancelled), pathParams: idPath, resSchema: "IssuanceRequest", successCode: "200", mutation: true, perm: authz.CertsRequest},
		{method: "POST", path: "/api/v1/issuance-requests/{id}/prepare", opID: "prepareIssuanceRequest", summary: "Create or recover the exact requested identity and return its public CSR for guarded issuance", handler: a.prepareIssuanceRequest, pathParams: idPath, resSchema: "IssuanceRequestPreparation", successCode: "200", mutation: true, sensitiveResponse: true, perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/issuance-requests/{id}/complete", opID: "completeIssuanceRequest", summary: "Mark a request issued only after its matching signer-backed certificate exists", handler: a.completeIssuanceRequest, pathParams: idPath, resSchema: "IssuanceRequest", successCode: "200", mutation: true, perm: authz.CertsIssue},
	}
}

// The I5 MDM device-correlation surface. READ ONLY, and deliberately so: there
// is no write route here, and internal/mdm has no request builder that can emit
// anything but a GET. A bad write to an MDM does not corrupt a record — it
// pushes a profile to real laptops.
func (a *API) mdmDeviceRoutes() []route {
	// The MDM's own device id is NOT a uuid — it is whatever Intune or Jamf
	// assigns, and that is precisely the identifier an admin can paste from
	// their console. Typing it as a uuid would reject every real Jamf id.
	devicePath := []param{
		pathString("mdm", "intune or jamf"),
		pathString("id", "the MDM's own device id, as shown in its console"),
	}
	return []route{
		{method: "GET", path: "/api/v1/mdm/devices", opID: "listMDMDevices", summary: "List MDM devices correlated to SCEP transactions, with unobserved counted apart from failed", handler: a.listMDMDevices, resSchema: "MDMDeviceList", successCode: "200", perm: authz.CertsRead},
		{method: "PUT", path: "/api/v1/mdm/poll-schedule", opID: "putMDMPollSchedule", summary: "Configure the per-MDM read schedule; relay execution requires a secret:// token reference", handler: a.putMDMPollSchedule, reqSchema: "MDMPollScheduleInput", resSchema: "MDMPollSchedule", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "GET", path: "/api/v1/mdm/poll-schedule", opID: "listMDMPollSchedules", summary: "The configured MDM read schedules with their last outcome", handler: a.listMDMPollSchedules, resSchema: "MDMPollScheduleList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/mdm/{mdm}/devices/{id}/trace", opID: "getMDMDeviceTrace", summary: "Per-device enrollment trace showing which step an enrollment broke at", handler: a.getMDMDeviceTrace, pathParams: devicePath, resSchema: "MDMDeviceTrace", successCode: "200", perm: authz.CertsRead},
	}
}

// The A5 staged agent-upgrade surface. Pause and resume share one handler
// constructor so the state rules cannot be enforced on one verb and forgotten
// on the other.
func (a *API) agentUpgradeRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/agents/upgrade-campaign", opID: "getAgentUpgradeCampaign", summary: "Campaign state with the fleet's ring assignment and version histogram", handler: a.getUpgradeCampaign, query: []param{{name: "holding_state", typ: "string", desc: "list only machines in this state: queued, upgrading, off, held, newer, failed or silent"}, {name: "holding_offset", typ: "integer", desc: "how many machines of the list to skip"}, {name: "holding_limit", typ: "integer", desc: "how many machines to list, up to 200 (the default)"}}, resSchema: "AgentUpgradeCampaign", successCode: "200", perm: authz.AgentsRead},
		{method: "POST", path: "/api/v1/agents/upgrade-campaign", opID: "openAgentUpgradeCampaign", summary: "Start a staged rollout that halts automatically when a ring fails", handler: a.openUpgradeCampaign, reqSchema: "AgentUpgradeCampaignInput", resSchema: "AgentUpgradeCampaign", successCode: "201", mutation: true, perm: authz.AgentsGrantRelay},
		{method: "POST", path: "/api/v1/agents/upgrade-campaign/pause", opID: "pauseAgentUpgradeCampaign", summary: "Pause a rollout; this gates dispatch, not just the button", handler: a.campaignControl("pause"), query: []param{{name: "expected_revision", typ: "string", desc: "Exact review_revision from the active campaign GET. Required with a browser session. A changed campaign returns 409 before applying the decision."}}, resSchema: "AgentUpgradeCampaign", successCode: "200", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/upgrade-campaign/resume", opID: "resumeAgentUpgradeCampaign", summary: "Resume at the ring that halted, never past it", handler: a.campaignControl("resume"), query: []param{{name: "expected_revision", typ: "string", desc: "Exact review_revision from the active campaign GET. Required with a browser session or when resuming a campaign paused before its first ring. A changed campaign returns 409 before applying the decision."}}, resSchema: "AgentUpgradeCampaign", successCode: "200", mutation: true, perm: authz.AgentsGrantRelay},
		{method: "POST", path: "/api/v1/agents/upgrade-campaign/cancel", opID: "cancelAgentUpgradeCampaign", summary: "End a rollout that has installed nothing, so that another can be opened", handler: a.campaignControl("cancel"), query: []param{{name: "expected_revision", typ: "string", desc: "Exact review_revision from the active campaign GET. Required with a browser session. A changed campaign returns 409 before applying the decision."}}, resSchema: "AgentUpgradeCampaign", successCode: "200", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/upgrade-ring", opID: "assignAgentUpgradeRing", summary: "Place an agent in a rollout ring; empty unassigns and is never read as broad", handler: a.assignAgentRing, reqSchema: "AgentRingInput", successCode: "200", mutation: true, perm: authz.AgentsGrantRelay},
		{method: "POST", path: "/api/v1/agents/upgrade-rings/auto-assign", opID: "autoAssignAgentUpgradeRings", summary: "Place every unassigned agent in a rollout ring deterministically: fresh, longest-enrolled agents become the canary; assigned agents are never moved", handler: a.autoAssignAgentRings, reqSchema: "AgentRingAutoAssignInput", resSchema: "AgentRingAutoAssignment", successCode: "200", mutation: true, perm: authz.AgentsGrantRelay},
	}
}

// The white-label brand route (AUD-14). Unauthenticated by design: the brand
// decides what the LOGIN page looks like, and a surface requiring a session
// could never brand the one screen a customer sees before they have one. It
// carries presentation only.
func (a *API) brandingRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/brand", opID: "getBrand", summary: "Resolve the white-label brand for this host; presentation only, unauthenticated so the login screen can be branded", // perm is deliberately empty: "" means public on this table.
			handler: a.getBrand, resSchema: "Brand", successCode: "200"},
	}
}

// extractedRouteGroups is every route group split out of api.go, in one call so
// the main table's append block stays a single line as more groups arrive.
func (a *API) extractedRouteGroups() []route {
	var out []route
	out = append(out, a.ownershipDataQualityRoutes()...)
	out = append(out, a.homeRoutes()...)
	out = append(out, a.issuanceRequestRoutes()...)
	out = append(out, a.mdmDeviceRoutes()...)
	out = append(out, a.agentUpgradeRoutes()...)
	out = append(out, a.brandingRoutes()...)
	out = append(out, a.outboxRecoveryRoutes()...)
	out = append(out, a.distrustRemovalRoutes()...)     // see distrust_removal.go
	out = append(out, a.oauthProviderActionRoutes()...) // see oauth_provider_action.go
	out = append(out, a.cloudKeyActionRoutes()...)      // see cloud_key_action.go
	out = append(out, a.scanAnnotationRoutes()...)      // see scan_annotation.go
	out = append(out, a.cbomCycloneDXRoutes()...)       // see cbom_cyclonedx.go
	out = append(out, a.graphAccessRoutes()...)         // see graph_access.go
	out = append(out, a.decoySecretRoutes()...)         // see decoy_secrets.go
	out = append(out, a.databaseDecoyRoutes()...)       // see decoy_databases.go
	out = append(out, a.decoyFileRoutes()...)           // see decoy_files.go
	out = append(out, a.kubernetesDecoyRoutes()...)     // see decoy_kubernetes.go
	out = append(out, a.brokerRevokeRoutes()...)        // see broker_revoke.go
	out = append(out, a.workloadIdentityRoutes()...)    // see workload_identities.go
	out = append(out, a.brokerAgentRoutes()...)         // see broker_agents.go
	out = append(out, a.controlPlaneKeygenRoutes()...)  // see control_plane_keygen.go
	out = append(out, a.acmeCAAPolicyRoutes()...)       // see acme_caa_policy.go (M0084)
	out = append(out, a.tenantSetupRoutes()...)
	out = append(out, a.singleOperatorRoutes()...)      // see single_operator.go
	out = append(out, a.localPassphraseRoutes()...)     // see local_passphrase.go
	out = append(out, a.providerPermissionsRoutes()...) // see provider_permissions.go
	out = append(out, a.dnsNameRoutes()...)             // see dns_names.go
	out = append(out, a.signInRoutes()...)              // see organization_signin.go
	out = append(out, a.uncertainDeliveriesRoutes()...) // see uncertain_deliveries.go
	out = append(out, a.revocationHealthRoutes()...)    // see revocation_health.go
	out = append(out, a.verificationSuggestionRoutes()...)
	out = append(out, a.certificateDERRecoveryRoutes()...)
	out = append(out, a.nhiReviewGenerateRoutes()...)
	out = append(out, a.cbomImportRoutes()...)
	out = append(out, a.secretPromotionRoutes()...)    // see secret_promotion.go
	out = append(out, a.secretRestoreRoutes()...)      // see secret_restore.go
	out = append(out, a.deletedSecretRoutes()...)      // see secrets_deleted.go
	out = append(out, a.secretScopedSyncRoutes()...)   // see secret_scoped_sync.go
	out = append(out, a.cloudFootprintRoutes()...)     // see cloud_footprint.go
	out = append(out, a.secretDeliveryRoutes()...)     // see secret_deliveries.go
	out = append(out, a.secretMigrationRoutes()...)    // see secret_migrations.go
	out = append(out, a.changeImpactRoutes()...)       // see approval_destination.go
	out = append(out, identityApplicationRoutes(a)...) // see identity_application.go
	out = append(out, operationLedgerRoutes(a)...)     // see operations_ledger.go
	out = append(out, revocationReportRoutes(a)...)    // see revocation_report.go
	out = append(out, operationsDashboardRoutes(a)...) // see operations_dashboard.go
	out = append(out, rehearsalRoutes(a)...)           // see rehearsals.go
	out = append(out, changeSetRoutes(a)...)           // see change_sets.go
	return out
}
