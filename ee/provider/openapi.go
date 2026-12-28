// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"net/http"
	"strings"
)

// providerOperation describes the separately authenticated Provider namespace.
// Keep it beside the handler, rather than adding Provider routes to the core
// tenant API: a Community build must not advertise an unattached authority.
type providerOperation struct {
	method, path, id, summary, success, request, response string
	public, saml, scim                                    bool
}

var providerOperations = []providerOperation{
	{"GET", "/provider/v1/auth/methods", "getProviderAuthMethods", "List configured Provider sign-in methods", "200", "", "ProviderAuthMethods", true, false, false},
	{"GET", "/provider/v1/auth/session", "getProviderSession", "Read the authenticated Provider operator and current authority", "200", "", "ProviderSession", false, false, false},
	{"GET", "/provider/v1/auth/saml/login", "startProviderSAMLLogin", "Redirect to the configured Provider SAML identity provider", "302", "", "", true, true, false},
	{"POST", "/provider/v1/auth/saml/acs", "completeProviderSAMLLogin", "Consume a signed Provider SAML assertion and establish a session", "302", "SAMLResponse", "", true, true, false},
	{"GET", "/provider/v1/auth/saml/metadata", "getProviderSAMLMetadata", "Read Provider SAML service-provider metadata", "200", "", "SAMLMetadata", true, true, false},
	{"POST", "/provider/v1/auth/oidc/back-channel-logout", "backChannelLogoutProvider", "Take the identity provider's signed word that an operator signed out, and end their sessions", "200", "ProviderLogoutToken", "", true, false, false},
	{"POST", "/provider/v1/auth/logout", "logoutProviderSession", "End the Provider browser session", "204", "", "", false, false, false},
	{"POST", "/provider/v1/tenants", "provisionProviderTenant", "Provision one delegated customer", "201", "ProviderProvisionRequest", "ProviderTenant", false, false, false},
	{"GET", "/provider/v1/tenants", "listProviderTenants", "List only delegated customers", "200", "", "ProviderTenantList", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/dns-names", "listProviderTenantDNSNames", "List the DNS names the built-in issuing CA may certify for a customer, and the names it asked for", "200", "", "ProviderDNSNames", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/dns-names", "permitProviderTenantDNSName", "Permit one DNS name, and the names below it, for a customer", "200", "ProviderDNSNameRequest", "ProviderDNSNames", false, false, false},
	{"DELETE", "/provider/v1/tenants/{id}/dns-names/{name}", "withdrawProviderTenantDNSName", "Take a DNS name away, or decline a request for it; nothing is revoked, and the certificates that hold it are listed", "200", "", "ProviderDNSNameWithdrawal", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/dns-names/{name}/check", "checkProviderTenantDNSName", "Look up the TXT record that shows a customer controls a domain, now", "200", "", "ProviderDNSNames", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/sign-in", "getProviderTenantSignIn", "Read how a customer's people sign in: the settings file, the recorded sign-in and a draft that waits for its test", "200", "", "ProviderCustomerSignIn", false, false, false},
	{"PUT", "/provider/v1/tenants/{id}/sign-in", "putProviderTenantSignIn", "Save a draft sign-in for a customer: its own identity provider, or a group of yours", "200", "ProviderSignInSettings", "ProviderCustomerSignIn", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/sign-in/switch-on", "switchOnProviderTenantSignIn", "Switch on a customer's draft sign-in after its test sign-in", "200", "", "ProviderCustomerSignIn", false, false, false},
	{"DELETE", "/provider/v1/tenants/{id}/sign-in", "switchOffProviderTenantSignIn", "Switch off a customer's recorded sign-in; people who are signed in stay signed in", "200", "", "ProviderCustomerSignIn", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/administrator-invitation", "getProviderTenantAdministrator", "Say whether a customer has its administrator, and what became of the newest link for one", "200", "", "ProviderFirstAdministrator", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/administrator-invitation", "inviteProviderTenantAdministrator", "Make the one-time link for the first administrator of a customer that never had one; it is shown once and lasts 72 hours", "201", "ProviderAdministratorInvitationRequest", "ProviderAdministratorLink", false, false, false},
	{"DELETE", "/provider/v1/tenants/{id}/administrator-invitation/{invitation}", "withdrawProviderTenantAdministratorInvitation", "Withdraw an unused link for a customer's first administrator", "200", "", "ProviderFirstAdministrator", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/work-sessions", "openProviderWorkSession", "Open a limited work session in a customer's workspace, with a role the customer allows", "201", "ProviderWorkRequest", "ProviderWorkSession", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/work-sessions/{work}/enter", "enterProviderWorkSession", "Sign this browser into the customer's console for an open work session", "204", "", "", false, false, false},
	{"GET", "/provider/v1/directory/readiness", "getProviderDirectoryReadiness", "List who holds grants without a matching directory account", "200", "", "ProviderDirectoryReadiness", false, false, false},
	{"POST", "/provider/v1/operators/{id}/leave", "endProviderOperatorAccess", "Close every way in for an operator who left, in all customers", "200", "ProviderLeaveRequest", "ProviderLeaveResult", false, false, false},
	{"GET", "/provider/v1/overview", "getProviderOverview", "Read what is wrong in every customer that the operator may read, worst first", "200", "", "ProviderOverview", false, false, false},
	{"GET", "/provider/v1/activity", "listProviderActivity", "Read recent Provider authority and customer activity", "200", "", "ProviderActivityList", false, false, false},
	{"GET", "/provider/v1/operators", "listProviderOperators", "Read workforce lifecycle and grant episodes", "200", "", "ProviderOperatorList", false, false, false},
	{"GET", "/provider/v1/access/customers", "listProviderAccessCustomers", "List customers available to Provider access administration", "200", "", "ProviderTenantList", false, false, false},
	{"GET", "/provider/v1/evidence/verification-keys", "getProviderEvidenceVerificationKeys", "Read public invoice verification keys", "200", "", "JWKS", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/erasure-receipt", "getProviderErasureReceipt", "Read the signed record of what an offboarding erased, counts by kind, also after the customer is gone", "200", "", "ProviderErasureReceipt", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/health", "getProviderTenantHealth", "Read a delegated customer's narrow health snapshot", "200", "", "ProviderTenantHealth", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/isolation", "getProviderTenantIsolation", "Read a delegated customer's isolation targets and audit stream as the deployment serves them", "200", "", "ProviderCustomerIsolation", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/breakglass", "listProviderBreakGlassGrants", "List a delegated customer's bounded emergency access queue", "200", "", "ProviderBreakGlassGrantPage", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/usage-evidence", "getProviderUsageEvidence", "Read signed or explicitly incomplete customer usage evidence", "200", "", "ProviderUsageEvidence", false, false, false},
	{"POST", "/provider/v1/operators/{id}/delegations", "grantProviderDelegation", "Grant exact customer operations to a Provider operator", "201", "ProviderDelegationRequest", "ProviderOperatorAccess", false, false, false},
	{"POST", "/provider/v1/operators/{id}/revocations", "revokeProviderDelegation", "Revoke exact customer operations", "200", "ProviderDelegationRequest", "ProviderOperatorAccess", false, false, false},
	{"POST", "/provider/v1/operators/{id}/role", "setProviderOperatorRole", "Set one Provider operator's maximum role: admin, operator, or a defined custom role", "200", "ProviderRoleRequest", "ProviderOperatorAccess", false, false, false},
	{"GET", "/provider/v1/roles", "listProviderRoles", "List built-in and custom Provider roles with the permission vocabulary", "200", "", "ProviderRoleCatalog", false, false, false},
	{"PUT", "/provider/v1/roles/{id}", "putProviderRole", "Define or replace a custom Provider role as a subset of the permission vocabulary", "200", "ProviderRoleDefinition", "ProviderRole", false, false, false},
	{"DELETE", "/provider/v1/roles/{id}", "deleteProviderRole", "Delete a custom Provider role nobody holds", "204", "", "", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/suspend", "suspendProviderTenant", "Suspend a delegated customer", "204", "", "", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/resume", "resumeProviderTenant", "Resume a delegated customer", "204", "", "", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/offboard", "offboardProviderTenant", "Begin durable customer offboarding", "204", "ProviderOffboardRequest", "", false, false, false},
	{"PUT", "/provider/v1/tenants/{id}/quota", "setProviderTenantQuota", "Set a customer quota", "204", "ProviderQuotaRequest", "", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/quota", "getProviderTenantQuota", "Read a customer quota", "200", "", "ProviderQuota", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/billing-companies", "listProviderTenantBillingCompanies", "Read a customer's company in each configured billing system", "200", "", "ProviderBillingCompanies", false, false, false},
	{"PUT", "/provider/v1/tenants/{id}/billing-companies/{target}", "setProviderTenantBillingCompany", "Map a customer to its company in a configured billing system", "204", "ProviderBillingCompanyRequest", "", false, false, false},
	{"DELETE", "/provider/v1/tenants/{id}/billing-companies/{target}", "clearProviderTenantBillingCompany", "Remove a customer's company mapping in a billing system", "204", "", "", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/billing-sync", "listProviderTenantBillingSyncPushes", "Read a customer's usage pushes to its billing systems", "200", "", "ProviderBillingSyncPushes", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/psa-tickets", "listProviderTenantPSATickets", "Read the PSA tickets a customer's alerts opened", "200", "", "ProviderPSATickets", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/rmm-devices", "listProviderTenantRMMDevices", "Read a customer's RMM devices and the agents they map to", "200", "", "ProviderRMMDevices", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/doc-records", "listProviderTenantDocRecords", "Read a customer's certificate records in documentation systems", "200", "", "ProviderDocRecords", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/rmm-devices/{target}/{device}/actions", "requestProviderTenantRMMAction", "Install, upgrade or remove the agent on a customer's device through its RMM", "202", "ProviderRMMActionRequest", "ProviderRMMAction", false, false, false},
	{"PUT", "/provider/v1/tenants/{id}/brand", "setProviderTenantBrand", "Replace a customer brand using its current ETag", "204", "ProviderBrandRequest", "", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/brand", "getProviderTenantBrand", "Read saved customer brand and revision ETag", "200", "", "ProviderBrand", false, false, false},
	{"POST", "/provider/v1/templates", "recordProviderTemplate", "Record a tenant template version: profiles, lifecycle policy, CA bindings, connector targets, notification channels and report schedules; customer workforce changes are refused", "200", "ProviderTemplateRequest", "ProviderTemplate", false, false, false},
	{"GET", "/provider/v1/templates", "listProviderTemplates", "List the latest version of every tenant template", "200", "", "ProviderTemplateList", false, false, false},
	{"GET", "/provider/v1/templates/{id}", "getProviderTemplate", "Read a tenant template's versions and the delegated customers bound to it", "200", "", "ProviderTemplateDetail", false, false, false},
	{"POST", "/provider/v1/templates/{id}/rollout/preview", "previewProviderTemplateRollout", "Preview what applying a template version changes in each customer, writing nothing", "200", "ProviderTemplateRolloutRequest", "ProviderTemplateRolloutPreview", false, false, false},
	{"POST", "/provider/v1/templates/{id}/rollout", "rolloutProviderTemplate", "Apply a template version across customers exactly as previewed", "200", "ProviderTemplateRolloutRequest", "ProviderTemplateRolloutResult", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/template", "applyProviderTemplate", "Onboard a delegated customer from a template version, registering its tenant when needed", "200", "ProviderTemplateApplyRequest", "ProviderTemplateApplication", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/template-drift", "getProviderTenantTemplateDrift", "Read a delegated customer's drift from the template version it was last applied", "200", "", "ProviderTemplateDrift", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/assurance-reports", "listProviderAssuranceReports", "List a delegated customer's signed assurance report runs, newest first, with the key that signs them", "200", "", "ProviderAssuranceReports", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/assurance-reports/{run_id}", "getProviderAssuranceReport", "Download one signed assurance report run exactly as archived, verified before it is returned", "200", "", "ProviderSignedReport", false, false, false},
	{"GET", "/provider/v1/tenants/{id}/uncertain-deliveries", "listProviderTenantUncertainDeliveries", "List a customer's deliveries whose outcome is unknown, when the customer allows the release class", "200", "", "ProviderUncertainDeliveries", false, false, false},
	{"POST", "/provider/v1/tenants/{id}/uncertain-deliveries/{ref}/release", "requestProviderTenantUncertainRelease", "Open or complete the customer's governed release of one uncertain delivery; the customer's approval rule decides", "200", "ProviderUncertainReleaseRequest", "ProviderUncertainRelease", false, false, false},
	{"POST", "/provider/v1/isolation-drill", "runProviderIsolationDrill", "Run the customer isolation drill", "200", "", "ProviderIsolationDrill", false, false, false},
	{"POST", "/provider/v1/breakglass", "requestProviderBreakGlass", "Request time-bounded emergency customer access", "201", "ProviderBreakGlassRequest", "ProviderBreakGlassGrant", false, false, false},
	{"POST", "/provider/v1/breakglass/{id}/consent", "consentProviderBreakGlass", "Record one distinct custodian decision", "200", "ProviderBreakGlassConsent", "ProviderBreakGlassGrant", false, false, false},
	{"POST", "/provider/v1/breakglass/{id}/results", "readProviderBreakGlassResults", "Read an active two-custodian emergency snapshot", "200", "", "ProviderTenantHealth", false, false, false},
	{"GET", "/provider/scim/v2/ServiceProviderConfig", "getProviderSCIMConfig", "Read Provider SCIM capabilities", "200", "", "ProviderSCIMConfig", false, false, true},
	{"POST", "/provider/scim/v2/Bulk", "bulkProviderSCIM", "Apply several Provider SCIM User operations in one request", "200", "ProviderSCIMBulkRequest", "ProviderSCIMBulkResponse", false, false, true},
	{"POST", "/provider/scim/v2/Users", "createProviderSCIMUser", "Provision a Provider operator identity", "201", "ProviderSCIMUser", "ProviderSCIMUser", false, false, true},
	{"GET", "/provider/scim/v2/Users", "listProviderSCIMUsers", "List Provider operator identities", "200", "", "ProviderSCIMList", false, false, true},
	{"GET", "/provider/scim/v2/Users/{id}", "getProviderSCIMUser", "Read a Provider operator identity", "200", "", "ProviderSCIMUser", false, false, true},
	{"PUT", "/provider/scim/v2/Users/{id}", "replaceProviderSCIMUser", "Replace a Provider operator identity", "200", "ProviderSCIMUser", "ProviderSCIMUser", false, false, true},
	{"PATCH", "/provider/scim/v2/Users/{id}", "patchProviderSCIMUser", "Patch or deactivate a Provider operator identity", "200", "ProviderSCIMPatch", "ProviderSCIMUser", false, false, true},
	{"DELETE", "/provider/scim/v2/Users/{id}", "deactivateProviderSCIMUser", "Deactivate a Provider operator and revoke its authority", "204", "", "", false, false, true},
	{"GET", "/provider/scim/v2/Groups", "listProviderSCIMGroups", "List Provider role groups", "200", "", "ProviderSCIMList", false, false, true},
	{"GET", "/provider/scim/v2/Groups/{id}", "getProviderSCIMGroup", "Read a Provider role group", "200", "", "ProviderSCIMGroup", false, false, true},
	{"PUT", "/provider/scim/v2/Groups/{id}", "replaceProviderSCIMGroup", "Replace a Provider role group's members; a member left out loses the role", "200", "ProviderSCIMGroup", "ProviderSCIMGroup", false, false, true},
	{"PATCH", "/provider/scim/v2/Groups/{id}", "patchProviderSCIMGroup", "Add, remove or replace Provider role group members; a removed member loses the role", "200", "ProviderSCIMPatch", "ProviderSCIMGroup", false, false, true},
}

// providerOpenAPIDocument is built from the attached Provider capabilities.
// The spec is intentionally independent of /api/v1/openapi.json: Provider
// operators and tenant principals use different credentials and permissions.
func providerOpenAPIDocument(saml, scim bool) map[string]any {
	paths := map[string]map[string]any{}
	for _, route := range providerOperations {
		if route.saml && !saml || route.scim && !scim {
			continue
		}
		method := strings.ToLower(route.method)
		op := map[string]any{
			"operationId": route.id, "summary": route.summary,
			"tags":      []string{map[bool]string{true: "Provider SCIM", false: "Provider"}[route.scim]},
			"responses": providerOpenAPIResponses(route),
		}
		params := []map[string]any{}
		if strings.Contains(route.path, "{id}") {
			params = append(params, map[string]any{"name": "id", "in": "path", "required": true,
				"description": "Exact customer, operator, grant, or SCIM resource identifier from this path.", "schema": map[string]any{"type": "string"}})
		}
		if strings.Contains(route.path, "{work}") {
			params = append(params, map[string]any{"name": "work", "in": "path", "required": true,
				"description": "The ID of the work session.", "schema": map[string]any{"type": "string", "format": "uuid"}})
		}
		if strings.Contains(route.path, "{invitation}") {
			params = append(params, map[string]any{"name": "invitation", "in": "path", "required": true,
				"description": "The ID of the link.", "schema": map[string]any{"type": "string", "format": "uuid"}})
		}
		if strings.Contains(route.path, "{name}") {
			params = append(params, map[string]any{"name": "name", "in": "path", "required": true,
				"description": "The DNS name.", "schema": map[string]any{"type": "string"}})
		}
		if strings.Contains(route.path, "{ref}") {
			params = append(params, map[string]any{"name": "ref", "in": "path", "required": true,
				"description": "The customer's reference for the delivery, as listed.", "schema": map[string]any{"type": "integer"}})
		}
		if strings.Contains(route.path, "{run_id}") {
			params = append(params, map[string]any{"name": "run_id", "in": "path", "required": true,
				"description": "A completed report run of that customer.", "schema": map[string]any{"type": "string", "format": "uuid"}})
		}
		if !route.scim && route.method != http.MethodGet && !route.public {
			params = append(params, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true,
				"description": "Caller-chosen key bound to the exact operator, method, path, and body. Reuse returns the first outcome.", "schema": map[string]any{"type": "string"}})
			params = append(params, map[string]any{"name": providerCSRFHeader, "in": "header", "required": false,
				"description": "Required with a Provider SAML browser session; must match the double-submit CSRF cookie.", "schema": map[string]any{"type": "string"}})
		}
		if route.id == "setProviderTenantBrand" {
			params = append(params, map[string]any{"name": "If-Match", "in": "header", "required": true,
				"description": "Strong ETag returned by the exact customer's preceding GET /brand.", "schema": map[string]any{"type": "string"}})
		}
		if route.id == "getProviderOverview" {
			for _, name := range []string{"q", "state", "sort", "format"} {
				params = append(params, map[string]any{"name": name, "in": "query", "required": false, "schema": map[string]any{"type": "string"}})
			}
		}
		if route.id == "listProviderActivity" {
			params = append(params, map[string]any{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1}},
				map[string]any{"name": "cursor", "in": "query", "required": false, "description": "The next_cursor of the preceding page.", "schema": map[string]any{"type": "string"}})
		}
		if route.id == "listProviderBreakGlassGrants" {
			params = append(params,
				map[string]any{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 25}},
				map[string]any{"name": "before", "in": "query", "required": false, "description": "Last grant ID returned on the preceding page; bound to this exact customer.", "schema": map[string]any{"type": "string"}})
		}
		if route.id == "getProviderUsageEvidence" {
			for _, name := range []string{"period_start", "period_end", "format"} {
				params = append(params, map[string]any{"name": name, "in": "query", "required": name != "format", "schema": map[string]any{"type": "string"}})
			}
		}
		if len(params) != 0 {
			op["parameters"] = params
		}
		if route.request != "" {
			contentType := "application/json"
			if route.scim {
				contentType = "application/scim+json"
			}
			if route.public {
				contentType = "application/x-www-form-urlencoded"
			}
			op["requestBody"] = map[string]any{"required": route.id != "offboardProviderTenant", "content": map[string]any{contentType: map[string]any{"schema": providerSchemaRef(route.request)}}}
		}
		if route.scim {
			op["security"] = []map[string][]string{{"ProviderSCIMBearer": {}}}
		} else if !route.public {
			op["security"] = []map[string][]string{{"ProviderBearer": {}}, {"ProviderSession": {}}, {"ProviderDevelopmentSession": {}}}
		}
		if route.method == http.MethodGet {
			op["x-trstctl-read-only"] = true
		}
		if paths[route.path] == nil {
			paths[route.path] = map[string]any{}
		}
		paths[route.path][method] = op
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "trstctl Provider API", "version": "v1", "description": "Licensed, separately authenticated Provider and optional SCIM operations. Customer tenant credentials cannot authorize these routes."},
		"paths":   paths,
		"components": map[string]any{"schemas": providerOpenAPISchemas(), "securitySchemes": map[string]any{
			"ProviderBearer":             map[string]any{"type": "http", "scheme": "bearer", "description": "Provider IdP bearer with verified role and MFA claims."},
			"ProviderSession":            map[string]any{"type": "apiKey", "in": "cookie", "name": providerSessionCookie, "description": "Separate HTTPS Provider SAML session; mutations also require CSRF."},
			"ProviderDevelopmentSession": map[string]any{"type": "apiKey", "in": "cookie", "name": providerDevSessionCookie, "description": "Explicit loopback development-mode Provider SAML session."},
			"ProviderSCIMBearer":         map[string]any{"type": "http", "scheme": "bearer", "description": "Dedicated Provider SCIM token from a 0600 file, separate from operator sign-in."},
		}},
	}
}

func providerOpenAPIResponses(route providerOperation) map[string]any {
	contentType := "application/json"
	if route.scim {
		contentType = "application/scim+json"
	} else if route.response == "JWKS" {
		contentType = "application/jwk-set+json"
	} else if route.response == "SAMLMetadata" {
		contentType = "application/samlmetadata+xml"
	}
	success := map[string]any{"description": "Success"}
	if route.response != "" {
		success["content"] = map[string]any{contentType: map[string]any{"schema": providerSchemaRef(route.response)}}
	}
	if route.id == "getProviderUsageEvidence" || route.id == "getProviderOverview" {
		success["content"] = map[string]any{
			"application/json": map[string]any{"schema": providerSchemaRef(route.response)},
			"text/csv":         map[string]any{"schema": map[string]any{"type": "string"}},
		}
	}
	return map[string]any{route.success: success,
		"4XX": map[string]any{"description": "Authentication, authorization, precondition, validation, or conflict refusal"},
		"5XX": map[string]any{"description": "Server or configured dependency failure"}}
}

func providerSchemaRef(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

func providerOpenAPISchemas() map[string]any {
	str := map[string]any{"type": "string"}
	integer := map[string]any{"type": "integer"}
	// MTR-D1: the certificate cap counts the customer's current certificates.
	certificateCap := map[string]any{"type": "integer", "description": "caps the customer's current certificates (certificates_current: active and unexpired), so the predecessors renewals leave behind never use it up; the name is kept for the quotas recorded under it"}
	boolean := map[string]any{"type": "boolean"}
	time := map[string]any{"type": "string", "format": "date-time"}
	object := func(properties map[string]any, required ...string) map[string]any {
		out := map[string]any{"type": "object", "properties": properties}
		if len(required) > 0 {
			out["required"] = required
		}
		return out
	}
	array := func(item map[string]any) map[string]any { return map[string]any{"type": "array", "items": item} }
	dnsName := object(map[string]any{"name": str, "state": map[string]any{"type": "string", "enum": []string{"held", "requested"}}, "set_at": time,
		"proven": boolean, "proof_since": time, "unproven_reason": str,
		"proof_record": map[string]any{"type": "string", "description": "The TXT record that shows the customer controls the domain."},
		"proof_value":  str}, "name", "state", "set_at", "proven", "proof_record", "proof_value")
	signInGroups := array(object(map[string]any{"group": str, "roles": array(str)}, "group", "roles"))
	signInSettings := object(map[string]any{
		"kind":              map[string]any{"type": "string", "enum": []string{"own", "group"}, "description": "own: the customer's identity provider; group: a group of the installation's shared one."},
		"issuer":            str,
		"client_id":         str,
		"client_secret_ref": map[string]any{"type": "string", "description": "secret://sign-in/<host of the issuer>, a secret in the customer's organization."},
		"groups_claim":      str, "scopes": array(str), "groups": signInGroups,
	}, "kind", "groups")
	customerSignIn := object(map[string]any{
		"fixed_mappings": array(object(map[string]any{"subject": str, "claim": str, "group": str, "tenant_id": str, "roles": array(str)}, "tenant_id")),
		"live":           signInSettings, "draft": signInSettings, "draft_version": integer, "tested": boolean, "used": boolean,
		"sign_in_path": str, "test_path": str}, "fixed_mappings", "draft_version", "tested", "used", "sign_in_path", "test_path")
	firstAdministrator := object(map[string]any{"has_administrator": boolean,
		"invitation": object(map[string]any{"id": str, "issued_at": time, "expires_at": time, "accepted_at": time}, "id", "issued_at", "expires_at")}, "has_administrator")
	dnsFields := func() map[string]any {
		return map[string]any{"fixed_names": array(str), "names": array(dnsName), "requested": array(dnsName)}
	}
	dnsNames := object(dnsFields(), "fixed_names", "names", "requested")
	withdrawn := dnsFields()
	withdrawn["certificates"] = array(object(map[string]any{"id": str, "subject": str, "dns_names": array(str), "not_after": time}, "id", "subject", "dns_names", "not_after"))
	dnsWithdrawal := object(withdrawn, "fixed_names", "names", "requested", "certificates")
	brand := object(map[string]any{
		"tenant_id": str, "product_name": str, "logo_data_uri": str, "login_message": str,
		"email_from_name": str, "email_footer": str, "custom_domain": str,
		"token_overrides": map[string]any{"type": "object", "additionalProperties": str}, "revision": str,
	})
	brandRequest := object(map[string]any{
		"product_name": str, "logo_data_uri": str, "login_message": str,
		"email_from_name": str, "email_footer": str, "custom_domain": str,
		"token_overrides": map[string]any{"type": "object", "additionalProperties": str},
	})
	// MSP-1: a brand write names only these fields, and none of them turns off
	// "Powered by trstctl".
	brandRequest["additionalProperties"] = false
	brandRequest["description"] = "A customer's white-label brand. A field not listed here is refused. " +
		"\"Powered by trstctl\" shows beside every white-label brand and is not a brand setting."
	baselineObject := map[string]any{"type": "object", "description": "A Provider tenant baseline: profiles, policy, issuers (CA bindings), deployment_targets (connector defaults), notification_channels and report_schedules. The members and custom_roles sections are refused; customer workforce authority is managed in the tenant access API."}
	baselineState := object(map[string]any{"kind": str, "key": str, "object_id": str,
		"status":          map[string]any{"type": "string", "enum": []string{"in_sync", "drifted", "missing"}},
		"expected_digest": str, "actual_digest": str, "detail": str}, "kind", "key", "status", "expected_digest")
	baselineResult := object(map[string]any{"kind": str, "key": str, "object_id": str,
		"status":          map[string]any{"type": "string", "enum": []string{"in_sync", "drifted", "missing"}},
		"expected_digest": str, "actual_digest": str, "detail": str,
		"outcome":             map[string]any{"type": "string", "enum": []string{"unchanged", "created", "updated", "pending_approval", "failed"}},
		"approval_request_id": str, "error": str}, "kind", "key", "status", "outcome")
	template := object(map[string]any{"id": str, "version": integer, "name": str, "baseline": baselineObject, "digest": str, "recorded_by": str, "recorded_at": time},
		"id", "version", "name", "baseline", "digest")
	application := object(map[string]any{"tenant_id": str, "template_id": str, "version": integer, "digest": str, "complete": boolean,
		"results": array(baselineResult), "applied_by": str, "applied_at": time}, "tenant_id", "template_id", "version", "complete", "results")
	return map[string]any{
		"ProviderTemplateRequest":        object(map[string]any{"id": str, "name": str, "baseline": baselineObject}, "id", "name", "baseline"),
		"ProviderTemplate":               template,
		"ProviderTemplateList":           array(providerSchemaRef("ProviderTemplate")),
		"ProviderTemplateDetail":         object(map[string]any{"latest": providerSchemaRef("ProviderTemplate"), "versions": array(providerSchemaRef("ProviderTemplate")), "tenants": array(providerSchemaRef("ProviderTemplateApplication"))}, "latest", "versions", "tenants"),
		"ProviderTemplateApplyRequest":   object(map[string]any{"template_id": str, "version": map[string]any{"type": "integer", "description": "0 or absent applies the latest version."}}, "template_id"),
		"ProviderTemplateApplication":    application,
		"ProviderTemplateDrift":          object(map[string]any{"binding": providerSchemaRef("ProviderTemplateApplication"), "latest_version": integer, "report": object(map[string]any{"tenant_id": str, "baseline_digest": str, "in_sync": boolean, "objects": array(baselineState)}, "tenant_id", "in_sync", "objects")}, "binding", "latest_version", "report"),
		"ProviderTemplateRolloutRequest": object(map[string]any{"version": integer, "tenant_ids": array(str), "preview_fingerprint": map[string]any{"type": "string", "description": "Required by the rollout: the fingerprint of the preview being applied."}}),
		"ProviderTemplateRolloutPreview": object(map[string]any{"template_id": str, "version": integer, "digest": str, "fingerprint": str, "tenants": array(object(map[string]any{"tenant_id": str, "current_version": integer, "in_sync": boolean, "changes": array(baselineState)}, "tenant_id", "in_sync", "changes"))}, "template_id", "version", "fingerprint", "tenants"),
		"ProviderTemplateRolloutResult":  object(map[string]any{"template_id": str, "version": integer, "applications": array(providerSchemaRef("ProviderTemplateApplication"))}, "template_id", "version", "applications"),
		"ProviderAssuranceReports": object(map[string]any{"tenant_id": str,
			"signing_key": object(map[string]any{"public_key_pem": str, "public_key_der": map[string]any{"type": "string", "format": "byte"},
				"sha256": map[string]any{"type": "string", "description": "SHA-256 of the DER public key, for the customer to compare over a channel of its own."}}, "public_key_pem", "public_key_der", "sha256"),
			"runs": array(object(map[string]any{"run_id": str, "schedule_id": str, "due_at": time, "completed_at": time, "artifact_sha256": str},
				"run_id", "schedule_id", "due_at", "artifact_sha256"))}, "tenant_id", "signing_key", "runs"),
		"ProviderSignedReport": object(map[string]any{
			"manifest":       map[string]any{"type": "object", "description": "The signed run binding (tenant, schedule, run, due edge, report type) and the report itself as payload."},
			"signature":      map[string]any{"type": "string", "format": "byte"},
			"public_key_der": map[string]any{"type": "string", "format": "byte", "description": "Informational; a verifier uses the key it pinned."}},
			"manifest", "signature", "public_key_der"),
		"ProviderAuthMethods":       object(map[string]any{"methods": array(str)}, "methods"),
		"ProviderSession":           object(map[string]any{"id": str, "email": str, "role": str, "mfa": boolean, "authority": providerSchemaRef("ProviderAuthority")}, "id", "role", "mfa", "authority"),
		"ProviderAuthority":         object(map[string]any{"available": boolean, "access_read": boolean, "access_write": boolean, "access_remove": boolean, "provision": boolean, "isolation_drill": boolean, "roles_write": boolean, "customers": map[string]any{"type": "object", "additionalProperties": providerSchemaRef("ProviderCustomerAuthority")}}),
		"ProviderCustomerAuthority": object(map[string]any{"read_quota": boolean, "write_quota": boolean, "write_brand": boolean, "suspend": boolean, "resume": boolean, "offboard": boolean, "break_glass": boolean, "break_glass_write": boolean}),
		"ProviderProvisionRequest":  object(map[string]any{"slug": str, "name": str}, "slug", "name"),
		"ProviderTenant":            object(map[string]any{"id": str, "slug": str, "name": str, "status": str, "created_at": time, "updated_at": time}, "id", "slug", "name", "status"),
		"ProviderTenantList":        object(map[string]any{"tenants": array(providerSchemaRef("ProviderTenant"))}, "tenants"),
		"ProviderActivityList":      object(map[string]any{"items": array(providerSchemaRef("ProviderActivity")), "next_cursor": map[string]any{"type": "string", "description": "pass as cursor to read the older activity; empty when there is none"}}, "items"),
		"ProviderActivity":          object(map[string]any{"sequence": integer, "event_id": str, "type": str, "tenant_id": str, "operator_id": str, "operator_email": str, "grant_id": str, "subject": str, "reason": str, "at": time, "request_event_id": str, "offboard_state": str, "can_continue_offboard": boolean}, "sequence", "event_id", "type", "at"),
		"ProviderOperatorList":      object(map[string]any{"operators": array(providerSchemaRef("ProviderOperatorAccess"))}, "operators"),
		"ProviderOperatorAccess":    object(map[string]any{"identity": providerSchemaRef("ProviderOperatorIdentity"), "delegations": array(providerSchemaRef("ProviderDelegation"))}, "identity", "delegations"),
		"ProviderOperatorIdentity":  object(map[string]any{"id": str, "external_id": str, "user_name": str, "email": str, "display_name": str, "role": map[string]any{"type": "string", "description": "Stored maximum Provider role. The effective role is the lower of this value and the signed IdP role."}, "active": boolean, "source": str, "created_at": time, "updated_at": time, "deprovisioned_at": time}, "id", "role", "active"),
		"ProviderDelegation":        object(map[string]any{"grant_event_id": str, "operator_id": str, "customer_id": str, "operation": str, "source": map[string]any{"type": "string", "description": "Grant entry point, distinct from the operator identity source. provider_api covers both console and direct HTTP clients; historical console values do not distinguish them."}, "granted_by": str, "granted_at": time, "expires_at": time, "last_used_at": time, "revoked_at": time, "revoked_by": str}, "grant_event_id", "operator_id", "customer_id", "operation", "granted_at"),
		"ProviderWorkRequest":       object(map[string]any{"role": str, "reason": str, "minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 480}}, "role", "reason"),
		"ProviderWorkSession": object(map[string]any{"id": str, "operator_id": str, "operator": str, "role": str, "reason": str,
			"opened_at": str, "expires_at": str}, "id", "operator_id", "operator", "role", "reason", "opened_at", "expires_at"),
		"ProviderDirectoryReadiness": object(map[string]any{"directory_connected": map[string]any{"type": "boolean"},
			"without_account": array(object(map[string]any{"operator_id": str, "customers": map[string]any{"type": "integer"}}, "operator_id", "customers"))}, "directory_connected", "without_account"),
		"ProviderLeaveRequest": object(map[string]any{"reason": str}, "reason"),
		"ProviderLeaveResult": object(map[string]any{"operator_id": str, "customers": array(object(map[string]any{
			"customer_id": str, "customer_name": str, "grants_revoked": array(str), "work_sessions_ended": map[string]any{"type": "integer"},
			"tokens_revoked":   array(object(map[string]any{"id": str, "subject": str, "made_by": str, "matched_by": str}, "id", "subject")),
			"host_tokens_kept": array(object(map[string]any{"id": str, "subject": str, "made_by": str}, "id", "subject")),
		}, "customer_id", "customer_name", "grants_revoked", "work_sessions_ended", "tokens_revoked", "host_tokens_kept"))}, "operator_id", "customers"),
		"ProviderOverview":          object(map[string]any{"customers": array(providerSchemaRef("ProviderCustomerOverview"))}, "customers"),
		"ProviderCustomerOverview":  object(map[string]any{"tenant_id": str, "slug": str, "name": str, "status": str, "state": str, "condition": providerSchemaRef("ProviderCustomerCondition"), "names_requested": integer, "waiting_step": str}, "tenant_id", "slug", "name", "status", "state"),
		"ProviderCustomerCondition": object(map[string]any{"certificates": integer, "certificates_ended": integer, "ending_7_days": integer, "ending_30_days": integer, "ending_7_days_renewing": integer, "ending_30_days_renewing": integer, "sites_serving_ended": integer, "renewals_failed": integer, "renewals_waiting": integer, "revocation_lists_failed": integer, "agents_off": integer, "approvals_waiting": integer, "last_contact": time}),
		"ProviderErasureReceipt":    object(map[string]any{"receipt": object(map[string]any{"tenant_id": str, "request_event_id": str, "requested_by": str, "requested_at": time, "erased_at": time, "records_by_kind": map[string]any{"type": "object", "additionalProperties": integer}, "total": integer}, "tenant_id", "erased_at", "records_by_kind", "total"), "signature": object(map[string]any{"alg": str, "key_id": str, "jws": str}, "alg", "key_id", "jws")}, "receipt", "signature"),
		"ProviderTenantHealth":      object(map[string]any{"tenant_id": str, "health": str, "active_certificates": integer, "workspace_initialized": boolean}, "tenant_id", "health", "active_certificates"),
		"ProviderCustomerIsolation": object(map[string]any{"tenant_id": str, "model": str, "postgres_schema": str, "jetstream_subject_lane": str, "object_key_prefix": str, "audit_stream": object(map[string]any{"name": str, "exists": boolean, "messages": integer}, "exists", "messages"), "note": str}, "tenant_id", "model", "audit_stream"),
		"ProviderUsageEvidence":     object(map[string]any{"customer_id": str, "period_start": str, "period_end": str, "lines": array(providerSchemaRef("ProviderUsageLine")), "signable": boolean, "reason": str, "observed_from": str, "observed_to": str, "reconciliation": array(map[string]any{"type": "object"}), "digest": str, "signature": object(map[string]any{"alg": str, "key_id": str, "jws": str}), "guidance": str}, "customer_id", "period_start", "period_end", "signable", "reason", "digest"),
		"ProviderUsageLine":         object(map[string]any{"meter": str, "kind": str, "value": integer}, "meter", "kind", "value"),
		"ProviderDelegationRequest": object(map[string]any{"customer_id": str, "operations": array(str), "expires_at": time, "reason": str}, "customer_id", "operations"),
		"ProviderRoleRequest":       object(map[string]any{"role": map[string]any{"type": "string", "description": "Maximum Provider role to store: admin, operator, or a defined custom role. The effective permissions remain the lower of this role and what the signed IdP role allows."}}, "role"),
		"ProviderRole":              object(map[string]any{"name": str, "description": str, "permissions": array(str), "built_in": boolean, "created_by": str, "created_at": time, "updated_at": time}, "name", "permissions", "built_in"),
		"ProviderRoleDefinition":    object(map[string]any{"description": str, "permissions": array(str)}, "permissions"),
		"ProviderPermission":        object(map[string]any{"name": str, "description": str}, "name", "description"),
		"ProviderRoleCatalog":       object(map[string]any{"roles": array(providerSchemaRef("ProviderRole")), "permissions": array(providerSchemaRef("ProviderPermission"))}, "roles", "permissions"),
		"ProviderOffboardRequest":   object(map[string]any{"request_event_id": str}),
		"ProviderQuota":             object(map[string]any{"tenant_id": str, "max_agents": integer, "max_certificates_stored": certificateCap, "max_secrets_stored": integer, "updated_by": str}),
		"ProviderQuotaRequest":      object(map[string]any{"max_agents": integer, "max_certificates_stored": certificateCap, "max_secrets_stored": integer}),
		"ProviderBillingTarget":     object(map[string]any{"id": str, "name": str, "type": str, "cadence": str, "tickets": boolean, "rmm": boolean, "documentation": boolean}, "id", "type", "cadence"),
		"ProviderBillingCompany":    object(map[string]any{"tenant_id": str, "target_id": str, "external_company_id": str, "mapped_by": str, "mapped_at": time}, "tenant_id", "target_id", "external_company_id"),
		"ProviderBillingCompanies": object(map[string]any{
			"targets":   map[string]any{"type": "array", "items": providerSchemaRef("ProviderBillingTarget")},
			"companies": map[string]any{"type": "array", "items": providerSchemaRef("ProviderBillingCompany")},
		}, "targets", "companies"),
		"ProviderBillingCompanyRequest": object(map[string]any{"external_company_id": str}, "external_company_id"),
		"ProviderDocRecord": object(map[string]any{"target_id": str, "org_id": str, "record_id": str, "certificates": integer,
			"next_expiry": time, "status": map[string]any{"type": "string", "enum": []string{"synced", "failed"}}, "reason": str,
			"synced_at": time, "updated_at": time}, "target_id", "certificates", "status", "updated_at"),
		"ProviderDocRecords": object(map[string]any{
			"records": map[string]any{"type": "array", "items": providerSchemaRef("ProviderDocRecord")},
		}, "records"),
		"ProviderUncertainDeliveries":     object(map[string]any{"items": array(map[string]any{"type": "object"}), "next_cursor": str}, "items"),
		"ProviderUncertainReleaseRequest": object(map[string]any{"reason": str, "acknowledge": str, "approval_request_id": str}, "reason", "acknowledge"),
		"ProviderUncertainRelease":        object(map[string]any{"state": str, "approval_request_id": str, "approval_status": str, "ref": integer, "released_markers": integer, "next": str}, "state", "approval_request_id", "ref"),
		"ProviderRMMActionRequest": object(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"install", "upgrade", "remove"}},
		}, "action"),
		"ProviderRMMAction": object(map[string]any{"request_event_id": str, "action": str,
			"status": map[string]any{"type": "string", "enum": []string{"requested"}}}, "request_event_id", "action", "status"),
		"ProviderBillingSyncPush": object(map[string]any{"target_id": str, "period_start": time, "period_end": time,
			"status":              map[string]any{"type": "string", "enum": []string{"queued", "held", "delivered", "failed"}},
			"external_company_id": str, "evidence_digest": str, "reason": str, "response_status": integer, "updated_at": time},
			"target_id", "period_start", "period_end", "status", "updated_at"),
		"ProviderBillingSyncPushes": object(map[string]any{
			"pushes": map[string]any{"type": "array", "items": providerSchemaRef("ProviderBillingSyncPush")},
		}, "pushes"),
		"ProviderPSATicket": object(map[string]any{"target_id": str, "alert_kind": str, "subject": str, "generation": integer,
			"status":              map[string]any{"type": "string", "enum": []string{"opening", "open", "closing", "closed", "failed"}},
			"external_company_id": str, "external_ticket_id": str, "summary": str, "notes": integer, "reason": str,
			"opened_at": time, "closed_at": time, "updated_at": time},
			"target_id", "alert_kind", "subject", "generation", "status", "external_company_id", "notes", "updated_at"),
		"ProviderRMMDevice": object(map[string]any{"target_id": str, "device_id": str, "device_name": str, "org_id": str, "present": boolean,
			"agent_id":      str,
			"agent_match":   map[string]any{"type": "string", "enum": []string{"installed", "hostname"}},
			"health":        str,
			"action":        map[string]any{"type": "string", "enum": []string{"install", "upgrade", "remove"}},
			"action_status": map[string]any{"type": "string", "enum": []string{"requested", "done", "failed"}},
			"action_reason": str, "action_by": str, "updated_at": time},
			"target_id", "device_id", "present", "updated_at"),
		"ProviderRMMDevices": object(map[string]any{
			"devices": map[string]any{"type": "array", "items": providerSchemaRef("ProviderRMMDevice")},
		}, "devices"),
		"ProviderPSATickets": object(map[string]any{
			"tickets": map[string]any{"type": "array", "items": providerSchemaRef("ProviderPSATicket")},
		}, "tickets"),
		"ProviderDNSNames":                       dnsNames,
		"ProviderDNSNameWithdrawal":              dnsWithdrawal,
		"ProviderDNSNameRequest":                 object(map[string]any{"name": str, "reason_without_proof": map[string]any{"type": "string", "description": "Permits the name without the TXT record; it is recorded."}}, "name"),
		"ProviderSignInSettings":                 signInSettings,
		"ProviderCustomerSignIn":                 customerSignIn,
		"ProviderFirstAdministrator":             firstAdministrator,
		"ProviderAdministratorInvitationRequest": object(map[string]any{"username": str}, "username"),
		"ProviderAdministratorLink": object(map[string]any{"invitation_id": str, "username": str,
			"link": map[string]any{"type": "string", "description": "Shown once. Give it to the person by a way that only they read."}, "expires_at": time},
			"invitation_id", "username", "link", "expires_at"),
		"ProviderBrand":               brand,
		"ProviderBrandRequest":        brandRequest,
		"ProviderIsolationDrill":      object(map[string]any{"passed": boolean, "ran_at": time, "checks": array(providerSchemaRef("ProviderIsolationCheck"))}, "passed", "checks", "ran_at"),
		"ProviderIsolationCheck":      object(map[string]any{"name": str, "passed": boolean, "detail": str}, "name", "passed", "detail"),
		"ProviderBreakGlassRequest":   object(map[string]any{"tenant_id": str, "reason": str, "ttl": map[string]any{"type": "string", "description": "Go duration such as 30m; maximum 2h."}}, "tenant_id", "reason"),
		"ProviderBreakGlassConsent":   object(map[string]any{"tenant_id": str, "approve": boolean}, "tenant_id"),
		"ProviderBreakGlassGrant":     object(map[string]any{"id": str, "tenant_id": str, "operator_id": str, "operator_email": str, "reason": str, "requested_at": time, "expires_at": time, "consented_at": time, "consented_by": str, "second_consented_at": time, "second_consented_by": str, "denied_at": time, "denied_by": str, "revoked_at": time, "use_count": integer}, "id", "tenant_id", "operator_id", "requested_at", "expires_at"),
		"ProviderBreakGlassGrantView": object(map[string]any{"id": str, "tenant_id": str, "operator_id": str, "operator_email": str, "reason": str, "requested_at": time, "expires_at": time, "consented_at": time, "consented_by": str, "second_consented_at": time, "second_consented_by": str, "denied_at": time, "denied_by": str, "revoked_at": time, "use_count": integer, "state": map[string]any{"type": "string", "enum": []string{"pending", "awaiting_co_consent", "active", "denied", "withdrawn", "revoked", "expired"}}}, "id", "tenant_id", "operator_id", "requested_at", "expires_at", "state"),
		"ProviderBreakGlassGrantPage": object(map[string]any{"items": array(providerSchemaRef("ProviderBreakGlassGrantView")), "next_cursor": str}, "items"),
		"JWKS":                        object(map[string]any{"keys": array(map[string]any{"type": "object"})}, "keys"),
		"SAMLResponse":                object(map[string]any{"SAMLResponse": str, "RelayState": str}, "SAMLResponse"),
		"ProviderLogoutToken":         object(map[string]any{"logout_token": str}, "logout_token"),
		"SAMLMetadata":                map[string]any{"type": "string", "description": "SAML service-provider XML metadata."},
		"ProviderSCIMConfig":          object(map[string]any{"schemas": array(str), "patch": map[string]any{"type": "object"}, "bulk": map[string]any{"type": "object"}, "filter": map[string]any{"type": "object"}, "changePassword": map[string]any{"type": "object"}, "sort": map[string]any{"type": "object"}, "etag": map[string]any{"type": "object"}, "authenticationSchemes": array(map[string]any{"type": "object"})}, "schemas"),
		"ProviderSCIMUser":            object(map[string]any{"schemas": array(str), "id": str, "externalId": str, "userName": str, "active": boolean, "displayName": str, "name": map[string]any{"type": "object"}, "emails": array(map[string]any{"type": "object"}), "roles": array(map[string]any{"type": "object"}), "meta": map[string]any{"type": "object"}}, "schemas", "userName"),
		"ProviderSCIMGroup":           object(map[string]any{"schemas": array(str), "id": str, "externalId": str, "displayName": str, "members": array(map[string]any{"type": "object"}), "meta": map[string]any{"type": "object"}}, "schemas", "id", "displayName"),
		"ProviderSCIMPatch":           object(map[string]any{"schemas": array(str), "Operations": array(map[string]any{"type": "object"})}, "schemas", "Operations"),
		"ProviderSCIMBulkRequest":     object(map[string]any{"schemas": array(str), "failOnErrors": map[string]any{"type": "integer"}, "Operations": array(object(map[string]any{"method": str, "path": str, "bulkId": str, "data": map[string]any{"type": "object"}}, "method", "path"))}, "schemas", "Operations"),
		"ProviderSCIMBulkResponse":    object(map[string]any{"schemas": array(str), "Operations": array(object(map[string]any{"method": str, "bulkId": str, "location": str, "status": str, "response": map[string]any{"type": "object"}}, "method", "status"))}, "schemas", "Operations"),
		"ProviderSCIMList":            object(map[string]any{"schemas": array(str), "totalResults": integer, "Resources": array(map[string]any{"type": "object"})}, "schemas", "totalResults", "Resources"),
	}
}
