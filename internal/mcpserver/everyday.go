// SPDX-License-Identifier: BUSL-1.1

package mcpserver

import "slices"

// everydayTools are the tools that answer what a certificate team asks every
// day. The list is reviewed by hand: a model sees these first, and finds every
// other tool through a search. Keep it at or below MaxEverydayTools.
var everydayTools = []string{
	// Inventory and search of certificates, identities, owners, agents,
	// issuers and certificate authorities.
	"rest_list_certificates",
	"rest_get_certificate",
	"query_credentials",
	"rest_get_identity",
	"rest_list_owners",
	"rest_get_owner",
	"rest_list_unowned_identities",
	"rest_list_agents",
	"rest_list_issuers",
	"rest_get_issuer",
	"rest_list_ca_authorities",

	// Expiry, health and the renewal plan.
	"rest_get_certificate_health",
	"rest_get_expiry_coverage",
	"rest_get_lifecycle_automation_plan",

	// One identity's application view, with its alerts and waiting approvals.
	"rest_get_identity_application_view",
	"rest_list_identity_application_alerts",
	"rest_list_identity_application_approvals",

	// Approvals waiting, alerts and channels.
	"rest_list_approval_requests",
	"rest_list_notifications",
	"rest_list_notification_channels",

	// Discovery findings, audit events and risk.
	"rest_list_discovery_findings",
	"rest_search_audit",
	"rest_list_risk_scores",

	// Revocation health.
	"rest_list_revocation_health",
	"rest_list_crl_distributions",
	"rest_get_identity_revocation_report",
	"revocation_status",

	// What a role may do, and what runs or waits.
	"rest_list_access_roles",
	"rest_list_operation_ledger",

	// Secrets metadata.
	"rest_list_secrets",
	"rest_list_secret_projects",

	// The native evidence and question tools.
	"posture_findings",
	"weak_key_exposure",
	"distrust_exposure",
	"assurance_record",
	"crypto_inventory",
	"get_blast_radius",
	"explain_incident",
	"compliance_status",

	// The two certificate write tools. They are listed only when the control
	// plane enables them and the token may call them.
	"issue_certificate",
	"rotate_certificate",
}

// MaxEverydayTools bounds the everyday set so that it fits the tool limit of
// common clients together with the bridge's own tools.
const MaxEverydayTools = 45

// EverydayTools returns a copy of the everyday tool names, in review order.
func EverydayTools() []string { return slices.Clone(everydayTools) }

// IsEveryday reports whether name belongs to the everyday set.
func IsEveryday(name string) bool { return slices.Contains(everydayTools, name) }
