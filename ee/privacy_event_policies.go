// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee

import (
	"fmt"
	"sort"
	"time"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/ee/adcsforests"
	"trstctl.com/trstctl/ee/appliancehsm"
	"trstctl.com/trstctl/ee/billing"
	"trstctl.com/trstctl/ee/cmdbsync"
	"trstctl.com/trstctl/ee/estate"
	"trstctl.com/trstctl/ee/governance/misuse"
	"trstctl.com/trstctl/ee/pamcases"
	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/silo"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
)

type licensedPrivacyEventPolicy struct {
	events.ProductionPrivacyEventSchema
	Policy events.PrivacyEventPolicy
}

type providerTenantAuthorityPayload struct {
	Tenant         *provider.Tenant    `json:"tenant,omitempty"`
	EffectiveAt    time.Time           `json:"effective_at,omitempty"`
	RequestBinding string              `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent `json:"audit"`
}

// Erasure requests have their own closed wire shape. They never existed as
// legacy audit-only events and retain the original actor for crash recovery.
type providerTenantErasurePayload struct {
	Tenant         *provider.Tenant               `json:"tenant,omitempty"`
	Erasure        *provider.TenantErasureRequest `json:"erasure,omitempty"`
	EffectiveAt    time.Time                      `json:"effective_at,omitempty"`
	RequestBinding string                         `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent            `json:"audit"`
}

type providerDelegationAuthorityPayload struct {
	Delegation     *provider.DelegationMutation  `json:"delegation,omitempty"`
	Delegations    []provider.DelegationMutation `json:"delegations,omitempty"`
	EffectiveAt    time.Time                     `json:"effective_at,omitempty"`
	RequestBinding string                        `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent           `json:"audit"`
}

type providerOperatorAuthorityPayload struct {
	Operator            *provider.OperatorIdentity `json:"operator,omitempty"`
	EffectiveAt         time.Time                  `json:"effective_at,omitempty"`
	RequestBinding      string                     `json:"request_binding,omitempty"`
	SCIMRequestBaseKey  string                     `json:"scim_request_base_key,omitempty"`
	SCIMRequestRevision string                     `json:"scim_request_revision,omitempty"`
	Audit               provider.AuditEvent        `json:"audit"`
}

// A recorded DNS name is a domain; the audit block names who changed it.
type providerDNSNameAuthorityPayload struct {
	DNSName        *provider.DNSNameChange `json:"dns_name,omitempty"`
	EffectiveAt    time.Time               `json:"effective_at,omitempty"`
	RequestBinding string                  `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent     `json:"audit"`
}

// A recorded sign-in names an identity provider and groups, no person.
type providerSignInAuthorityPayload struct {
	SignIn         *provider.SignInChange `json:"sign_in,omitempty"`
	EffectiveAt    time.Time              `json:"effective_at,omitempty"`
	RequestBinding string                 `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent    `json:"audit"`
}

func providerSignInPolicy() events.PrivacyEventPolicy {
	var rules []events.PrivacyFieldRule
	for _, field := range []string{"kind", "issuer", "client_id", "client_secret_ref", "groups_claim", "scopes/*", "groups/*/group", "groups/*/roles/*"} {
		rules = append(rules, licensedPrivacyRule("/sign_in/settings/"+field, events.PrivacyFieldOpaqueExact))
	}
	return providerPolicy[providerSignInAuthorityPayload](rules...)
}

type providerRoleAuthorityPayload struct {
	Role           *provider.ProviderRole `json:"role,omitempty"`
	EffectiveAt    time.Time              `json:"effective_at,omitempty"`
	RequestBinding string                 `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent    `json:"audit"`
}

type providerTemplateAuthorityPayload struct {
	Template       *provider.TenantTemplate `json:"template,omitempty"`
	EffectiveAt    time.Time                `json:"effective_at,omitempty"`
	RequestBinding string                   `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent      `json:"audit"`
}

type providerTemplateApplicationAuthorityPayload struct {
	TemplateApplication *provider.TemplateApplication `json:"template_application,omitempty"`
	EffectiveAt         time.Time                     `json:"effective_at,omitempty"`
	RequestBinding      string                        `json:"request_binding,omitempty"`
	Audit               provider.AuditEvent           `json:"audit"`
}

type providerBillingCompanyAuthorityPayload struct {
	BillingCompany *provider.BillingCompany `json:"billing_company,omitempty"`
	EffectiveAt    time.Time                `json:"effective_at,omitempty"`
	RequestBinding string                   `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent      `json:"audit"`
}

type providerQuotaAuthorityPayload struct {
	Quota          *billing.Quota      `json:"quota,omitempty"`
	EffectiveAt    time.Time           `json:"effective_at,omitempty"`
	RequestBinding string              `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent `json:"audit"`
}

type providerBrandAuthorityPayload struct {
	Brand                 *provider.TenantBrand `json:"brand,omitempty"`
	BrandTokenOverrides   map[string]string     `json:"brand_token_overrides,omitempty"`
	BrandExpectedRevision *string               `json:"brand_expected_revision,omitempty"`
	EffectiveAt           time.Time             `json:"effective_at,omitempty"`
	RequestBinding        string                `json:"request_binding,omitempty"`
	Audit                 provider.AuditEvent   `json:"audit"`
}

type providerBreakGlassAuthorityPayload struct {
	Grant          *provider.BreakGlassGrant `json:"break_glass_grant,omitempty"`
	EffectiveAt    time.Time                 `json:"effective_at,omitempty"`
	RequestBinding string                    `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent       `json:"audit"`
}

type providerBreakGlassAccessAuthorityPayload struct {
	Grant          *provider.BreakGlassGrant `json:"break_glass_grant,omitempty"`
	Snapshot       *provider.TenantSnapshot  `json:"tenant_snapshot,omitempty"`
	EffectiveAt    time.Time                 `json:"effective_at,omitempty"`
	RequestBinding string                    `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent       `json:"audit"`
}

type providerIsolationDrillAuthorityPayload struct {
	Drill          *provider.IsolationDrillReport `json:"isolation_drill,omitempty"`
	EffectiveAt    time.Time                      `json:"effective_at,omitempty"`
	RequestBinding string                         `json:"request_binding,omitempty"`
	Audit          provider.AuditEvent            `json:"audit"`
}

type licensedSiloLaneProbe struct {
	Drill  string `json:"drill"`
	Tenant string `json:"tenant"`
}

func licensedPrivacyRule(path string, mode events.PrivacyFieldMode) events.PrivacyFieldRule {
	return events.PrivacyFieldRule{Path: path, Mode: mode}
}

func typedLicensedPrivacyPolicy[T any](rules ...events.PrivacyFieldRule) events.PrivacyEventPolicy {
	return events.PrivacyEventPolicy{
		Rules:        rules,
		PayloadShape: events.PrivacyPayloadShapeOf[T](),
	}
}

func rejectingTypedLicensedPrivacyPolicy[T any](rules ...events.PrivacyFieldRule) events.PrivacyEventPolicy {
	return events.PrivacyEventPolicy{
		Rules:             rules,
		PayloadShape:      events.PrivacyPayloadShapeOf[T](),
		RejectSubjectData: true,
	}
}

func providerAuditPrivacyRules() []events.PrivacyFieldRule {
	return []events.PrivacyFieldRule{
		licensedPrivacyRule("/audit/operator_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/audit/operator_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/audit/subject", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/audit/reason", events.PrivacyFieldFreeTextClear),
	}
}

func legacyProviderAuditPrivacyRules() []events.PrivacyFieldRule {
	return []events.PrivacyFieldRule{
		licensedPrivacyRule("/operator_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/operator_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/subject", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
	}
}

func providerPolicy[T any](rules ...events.PrivacyFieldRule) events.PrivacyEventPolicy {
	rules = append(rules, providerAuditPrivacyRules()...)
	rules = append(rules, legacyProviderAuditPrivacyRules()...)
	return events.PrivacyEventPolicy{
		Rules: rules,
		PayloadShape: events.PrivacyPayloadShapeOneOf(
			events.PrivacyPayloadShapeOf[T](),
			events.PrivacyPayloadShapeOf[provider.AuditEvent](),
		),
	}
}

var licensedProductionPrivacyEventCatalog = func() []licensedPrivacyEventPolicy {
	entry := func(eventType string, version int, policy events.PrivacyEventPolicy) licensedPrivacyEventPolicy {
		return licensedPrivacyEventPolicy{
			ProductionPrivacyEventSchema: events.ProductionPrivacyEventSchema{
				EventType: eventType, SchemaVersion: version,
			},
			Policy: policy,
		}
	}
	tenantPolicy := providerPolicy[providerTenantAuthorityPayload](
		licensedPrivacyRule("/tenant/slug", events.PrivacyFieldSubjectToken),
		licensedPrivacyRule("/tenant/name", events.PrivacyFieldSubjectToken),
	)
	erasureRules := []events.PrivacyFieldRule{
		licensedPrivacyRule("/tenant/slug", events.PrivacyFieldSubjectToken),
		licensedPrivacyRule("/tenant/name", events.PrivacyFieldSubjectToken),
		licensedPrivacyRule("/erasure/actor/subject", events.PrivacyFieldIdentityExact),
	}
	erasureRules = append(erasureRules, providerAuditPrivacyRules()...)
	erasurePolicy := typedLicensedPrivacyPolicy[providerTenantErasurePayload](erasureRules...)
	delegationPolicy := providerPolicy[providerDelegationAuthorityPayload](
		licensedPrivacyRule("/delegation/operator_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/delegation/granted_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/delegations/*/operator_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/delegations/*/granted_by", events.PrivacyFieldIdentityExact),
	)
	operatorRules := []events.PrivacyFieldRule{
		licensedPrivacyRule("/operator/id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/operator/external_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/operator/user_name", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/operator/email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/operator/display_name", events.PrivacyFieldFreeTextClear),
		licensedPrivacyRule("/operator/source", events.PrivacyFieldSubjectToken),
	}
	operatorRules = append(operatorRules, providerAuditPrivacyRules()...)
	operatorPolicy := typedLicensedPrivacyPolicy[providerOperatorAuthorityPayload](operatorRules...)
	breakGlassPolicy := providerPolicy[providerBreakGlassAuthorityPayload](
		licensedPrivacyRule("/break_glass_grant/operator_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/operator_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/reason", events.PrivacyFieldFreeTextClear),
		licensedPrivacyRule("/break_glass_grant/consented_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/second_consented_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/consented_by_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/second_consented_by_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/denied_by", events.PrivacyFieldIdentityExact),
	)
	breakGlassAccessPolicy := providerPolicy[providerBreakGlassAccessAuthorityPayload](
		licensedPrivacyRule("/break_glass_grant/operator_id", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/operator_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/reason", events.PrivacyFieldFreeTextClear),
		licensedPrivacyRule("/break_glass_grant/consented_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/second_consented_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/consented_by_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/second_consented_by_email", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/break_glass_grant/denied_by", events.PrivacyFieldIdentityExact),
	)
	// A90: a role definition names its author; the name and permissions are
	// the operator's own vocabulary, the description free text.
	rolePolicy := providerPolicy[providerRoleAuthorityPayload](
		licensedPrivacyRule("/role/name", events.PrivacyFieldSubjectToken),
		licensedPrivacyRule("/role/description", events.PrivacyFieldFreeTextClear),
		licensedPrivacyRule("/role/permissions/*", events.PrivacyFieldOpaqueExact),
		licensedPrivacyRule("/role/built_in", events.PrivacyFieldOpaqueExact),
		licensedPrivacyRule("/role/created_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/role/created_at", events.PrivacyFieldOpaqueExact),
		licensedPrivacyRule("/role/updated_at", events.PrivacyFieldOpaqueExact),
	)
	// Tenant templates: a member grant names a person (subject, display name,
	// email) exactly as core's own member events do; the rest is the Provider's
	// configuration vocabulary.
	opaque := func(paths ...string) []events.PrivacyFieldRule {
		out := make([]events.PrivacyFieldRule, 0, len(paths))
		for _, path := range paths {
			out = append(out, licensedPrivacyRule(path, events.PrivacyFieldOpaqueExact))
		}
		return out
	}
	templateRules := append(opaque(
		"/template/id", "/template/version", "/template/name", "/template/digest", "/template/recorded_at",
		"/template/baseline/profiles/*/name", "/template/baseline/profiles/*/spec",
		"/template/baseline/policy/module",
		"/template/baseline/issuers/*/key", "/template/baseline/issuers/*/name", "/template/baseline/issuers/*/kind",
		"/template/baseline/issuers/*/chain/*", "/template/baseline/issuers/*/public_key", "/template/baseline/issuers/*/internal",
		"/template/baseline/deployment_targets/*/key", "/template/baseline/deployment_targets/*/name",
		"/template/baseline/deployment_targets/*/connector", "/template/baseline/deployment_targets/*/config",
		"/template/baseline/deployment_targets/*/enabled",
		"/template/baseline/notification_channels/*/channel_type", "/template/baseline/notification_channels/*/label",
		"/template/baseline/notification_channels/*/endpoint_url", "/template/baseline/notification_channels/*/credential_ref",
		"/template/baseline/notification_channels/*/enabled",
		"/template/baseline/members/*/roles/*",
		"/template/baseline/report_schedules/*/key", "/template/baseline/report_schedules/*/name",
		"/template/baseline/report_schedules/*/framework", "/template/baseline/report_schedules/*/report_type",
		"/template/baseline/report_schedules/*/interval_seconds", "/template/baseline/report_schedules/*/enabled",
	),
		licensedPrivacyRule("/template/recorded_by", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/template/baseline/policy/description", events.PrivacyFieldFreeTextClear),
		licensedPrivacyRule("/template/baseline/members/*/subject", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/template/baseline/members/*/display_name", events.PrivacyFieldSubjectToken),
		licensedPrivacyRule("/template/baseline/members/*/email", events.PrivacyFieldIdentityExact),
	)
	applicationRules := append(opaque(
		"/template_application/tenant_id", "/template_application/template_id", "/template_application/version",
		"/template_application/digest", "/template_application/complete", "/template_application/applied_at",
		"/template_application/results/*/kind", "/template_application/results/*/object_id",
		"/template_application/results/*/status", "/template_application/results/*/expected_digest",
		"/template_application/results/*/actual_digest", "/template_application/results/*/outcome",
		"/template_application/results/*/approval_request_id",
	),
		licensedPrivacyRule("/template_application/applied_by", events.PrivacyFieldIdentityExact),
		// A member object's key is the member's subject.
		licensedPrivacyRule("/template_application/results/*/key", events.PrivacyFieldIdentityExact),
		licensedPrivacyRule("/template_application/results/*/detail", events.PrivacyFieldFreeTextClear),
		licensedPrivacyRule("/template_application/results/*/error", events.PrivacyFieldFreeTextClear),
	)
	catalog := []licensedPrivacyEventPolicy{
		entry(provider.EventTemplateRecorded, 1, providerPolicy[providerTemplateAuthorityPayload](templateRules...)),
		entry(provider.EventTenantTemplateApplied, 1, providerPolicy[providerTemplateApplicationAuthorityPayload](applicationRules...)),
		entry(provider.AuditTenantProvisioned, 1, tenantPolicy),
		entry(provider.AuditTenantSuspended, 1, tenantPolicy),
		entry(provider.AuditTenantResumed, 1, tenantPolicy),
		entry(provider.AuditTenantOffboarded, 1, tenantPolicy),
		entry(provider.AuditTenantErasureRequested, 1, erasurePolicy),
		entry(provider.AuditUnregisteredTenantOffboarded, 1, erasurePolicy),
		entry(provider.AuditTenantErasureFailed, 1, erasurePolicy),
		entry(provider.AuditTenantErasureCompleted, 1, erasurePolicy),
		entry(provider.AuditTenantErasureCompleted, 2, rejectingTypedLicensedPrivacyPolicy[eventprivacy.OffboardConfirmation]()),
		entry(provider.EventDelegationGranted, 1, delegationPolicy),
		entry(provider.EventDelegationRevoked, 1, delegationPolicy),
		entry(provider.EventOperatorUpserted, 1, operatorPolicy),
		entry(provider.EventOperatorOffboarded, 1, operatorPolicy),
		entry(provider.EventOperatorRoleRevoked, 1, operatorPolicy),
		entry(provider.EventRoleUpserted, 1, rolePolicy),
		entry(provider.EventRoleDeleted, 1, rolePolicy),
		entry(provider.EventTenantQuotaSet, 1, providerPolicy[providerQuotaAuthorityPayload](
			licensedPrivacyRule("/quota/updated_by", events.PrivacyFieldIdentityExact),
		)),
		entry(provider.EventTenantBrandSet, 1, providerPolicy[providerBrandAuthorityPayload](
			licensedPrivacyRule("/brand_expected_revision", events.PrivacyFieldOpaqueExact),
			licensedPrivacyRule("/brand/TenantID", events.PrivacyFieldOpaqueExact),
			licensedPrivacyRule("/brand/ProductName", events.PrivacyFieldSubjectToken),
			licensedPrivacyRule("/brand/LogoDataURI", events.PrivacyFieldOpaqueExact),
			licensedPrivacyRule("/brand/LoginMessage", events.PrivacyFieldFreeTextClear),
			licensedPrivacyRule("/brand/EmailFromName", events.PrivacyFieldSubjectToken),
			licensedPrivacyRule("/brand/EmailFooter", events.PrivacyFieldFreeTextClear),
			licensedPrivacyRule("/brand/CustomDomain", events.PrivacyFieldSubjectToken),
			// Brand token overrides are free-form display strings a tenant
			// substitutes into emails and UI chrome, exactly like the sibling
			// /brand/LoginMessage and /brand/EmailFooter fields. They are not
			// cataloged schemaless identity maps, so JSONIdentityValues (which
			// rewrites only a value that is EXACTLY the subject, and hard-errors
			// on any other occurrence) was the wrong contract: an override such
			// as "Contact ops@acme.test" made the whole erasure fail closed
			// rather than erase. FreeTextClear clears any override containing
			// the subject, which removes the identity and lets the token fall
			// back to its default.
			licensedPrivacyRule("/brand_token_overrides", events.PrivacyFieldFreeTextClear),
		)),
		// MSP-2: the operator who mapped a customer is an identity; the
		// company identifier names the customer's account in the operator's
		// own billing system and is kept exactly.
		entry(provider.EventTenantBillingCompanySet, 1, providerPolicy[providerBillingCompanyAuthorityPayload](
			licensedPrivacyRule("/billing_company/mapped_by", events.PrivacyFieldIdentityExact),
			licensedPrivacyRule("/billing_company/external_company_id", events.PrivacyFieldOpaqueExact),
		)),
		entry(provider.EventTenantBillingCompanyCleared, 1, providerPolicy[providerBillingCompanyAuthorityPayload](
			licensedPrivacyRule("/billing_company/mapped_by", events.PrivacyFieldIdentityExact),
		)),
		// The customer-visible record of a refused provider action and of a
		// provider read: an audit block only, naming the operator.
		entry(provider.AuditProviderActionRefused, 1, providerPolicy[providerTenantAuthorityPayload]()),
		entry(provider.AuditProviderTenantRead, 1, providerPolicy[providerTenantAuthorityPayload]()),
		entry(provider.AuditProviderWorkOpened, 1, providerPolicy[providerTenantAuthorityPayload]()),
		entry(provider.EventDNSNamePermitted, 1, providerPolicy[providerDNSNameAuthorityPayload](licensedPrivacyRule("/dns_name/name", events.PrivacyFieldOpaqueExact), licensedPrivacyRule("/dns_name/reason", events.PrivacyFieldFreeTextClear))),
		entry(provider.EventDNSNameRequested, 1, providerPolicy[providerDNSNameAuthorityPayload](licensedPrivacyRule("/dns_name/name", events.PrivacyFieldOpaqueExact), licensedPrivacyRule("/dns_name/reason", events.PrivacyFieldFreeTextClear))),
		entry(provider.EventDNSNameWithdrawn, 1, providerPolicy[providerDNSNameAuthorityPayload](licensedPrivacyRule("/dns_name/name", events.PrivacyFieldOpaqueExact), licensedPrivacyRule("/dns_name/reason", events.PrivacyFieldFreeTextClear))),
		entry(provider.EventDNSNameProofChecked, 1, providerPolicy[providerDNSNameAuthorityPayload](licensedPrivacyRule("/dns_name/name", events.PrivacyFieldOpaqueExact), licensedPrivacyRule("/dns_name/reason", events.PrivacyFieldFreeTextClear))),
		entry(provider.EventSignInSaved, 1, providerSignInPolicy()),
		entry(provider.EventSignInTested, 1, providerSignInPolicy()),
		entry(provider.EventSignInSwitchedOn, 1, providerSignInPolicy()),
		entry(provider.EventSignInSwitchedOff, 1, providerSignInPolicy()),
		entry(provider.EventSignInUsed, 1, providerSignInPolicy()),
		entry(provider.AuditBreakGlassEnded, 1, providerPolicy[providerTenantAuthorityPayload]()),
		entry(provider.AuditBreakGlassRequested, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassConsented, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassDenied, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassWithdrawn, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassAccessed, 1, breakGlassAccessPolicy),
		entry("provider.isolation.drill", 1, providerPolicy[providerIsolationDrillAuthorityPayload](
			licensedPrivacyRule("/isolation_drill/checks/*/detail", events.PrivacyFieldFreeTextClear),
		)),

		// KMIP event policies register in internal/kmip (KMIP is free core).

		entry(silo.LaneProbeEventType, 1,
			rejectingTypedLicensedPrivacyPolicy[licensedSiloLaneProbe]()),

		entry(misuse.EventFindingDetected, 1,
			typedLicensedPrivacyPolicy[misuse.FindingDetected](
				licensedPrivacyRule("/principal", events.PrivacyFieldIdentityExact),
			)),
		// M2-L2: a tenant's misuse detection thresholds; numbers only.
		entry(misuse.EventPolicySet, 1,
			rejectingTypedLicensedPrivacyPolicy[misuse.Policy]()),
		// M2-L3: the incident a finding opens, and its close.
		entry(misuse.EventIncidentOpened, 1,
			typedLicensedPrivacyPolicy[misuse.IncidentOpened](
				licensedPrivacyRule("/principal", events.PrivacyFieldIdentityExact),
			)),
		entry(misuse.EventIncidentClosed, 1,
			typedLicensedPrivacyPolicy[misuse.IncidentClosed](
				licensedPrivacyRule("/note", events.PrivacyFieldFreeTextClear),
			)),

		// ServiceNow sync: the settings name the integration user; a record holds
		// what a certificate and ServiceNow say, and why a person decided.
		entry(cmdbsync.EventInstanceSaved, 1,
			typedLicensedPrivacyPolicy[cmdbsync.InstanceSaved](
				licensedPrivacyRule("/settings/username", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/settings/name", events.PrivacyFieldSubjectToken),
			)),
		entry(cmdbsync.EventInstancePreviewed, 1, rejectingTypedLicensedPrivacyPolicy[cmdbsync.InstanceRef]()),
		entry(cmdbsync.EventInstanceEnabled, 1, rejectingTypedLicensedPrivacyPolicy[cmdbsync.InstanceRef]()),
		entry(cmdbsync.EventInstanceDisabled, 1, rejectingTypedLicensedPrivacyPolicy[cmdbsync.InstanceRef]()),
		entry(cmdbsync.EventInstanceRemoved, 1, rejectingTypedLicensedPrivacyPolicy[cmdbsync.InstanceRef]()),
		entry(cmdbsync.EventInstanceState, 1,
			typedLicensedPrivacyPolicy[cmdbsync.InstanceStateRecorded](
				licensedPrivacyRule("/last_error", events.PrivacyFieldFreeTextClear),
			)),
		entry(cmdbsync.EventItemRecorded, 1,
			typedLicensedPrivacyPolicy[cmdbsync.Item](
				licensedPrivacyRule("/name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/written/*", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/kept/*", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/conflicts/*/ours", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/conflicts/*/theirs", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/error", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/decision/reason", events.PrivacyFieldFreeTextClear),
			)),
		// Keys in appliance HSMs: who set a destination up and who removed a
		// remaining key are people; object, unit and agent names may name one.
		entry(appliancehsm.EventDestinationSet, 1,
			typedLicensedPrivacyPolicy[appliancehsm.DestinationSet](
				licensedPrivacyRule("/set_up_by", events.PrivacyFieldIdentityExact),
			)),
		entry(appliancehsm.EventJobPlanned, 1, rejectingTypedLicensedPrivacyPolicy[appliancehsm.JobPlanned]()),
		entry(appliancehsm.EventJobReported, 1,
			typedLicensedPrivacyPolicy[appliancehsm.JobReported](
				licensedPrivacyRule("/agent", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/unit", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/commands/*", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/refusal", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/report/made/key", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/made/cert", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/made/chain", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/made/partition", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/made/why", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/report/previous/key", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/previous/cert", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/previous/chain", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/previous/partition", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/previous/why", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/report/restored/key", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/restored/cert", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/restored/chain", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/restored/partition", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/restored/why", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/report/removed/*/key", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/removed/*/cert", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/removed/*/chain", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/removed/*/partition", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/removed/*/why", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/report/remained/*/key", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/remained/*/cert", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/remained/*/chain", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/remained/*/partition", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/remained/*/why", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/report/kept/*/key", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/kept/*/cert", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/kept/*/chain", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/kept/*/partition", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/kept/*/why", events.PrivacyFieldFreeTextClear),
			)),
		entry(appliancehsm.EventRemovalQueued, 1, rejectingTypedLicensedPrivacyPolicy[appliancehsm.RemovalQueued]()),
		entry(appliancehsm.EventRemovalMarked, 1,
			typedLicensedPrivacyPolicy[appliancehsm.RemovalMarked](
				licensedPrivacyRule("/marked_by", events.PrivacyFieldIdentityExact),
			)),

		// Migration across forests. Accounts that asked for certificates, planners,
		// approvers and what they write are people.
		entry(adcsforests.EventForestSaved, 1,
			typedLicensedPrivacyPolicy[adcsforests.ForestSaved](
				licensedPrivacyRule("/name", events.PrivacyFieldSubjectToken),
			)),
		entry(adcsforests.EventForestRemoved, 1, rejectingTypedLicensedPrivacyPolicy[adcsforests.ForestRef]()),
		entry(adcsforests.EventReadQueued, 1, rejectingTypedLicensedPrivacyPolicy[adcsforests.ReadQueued]()),
		entry(adcsforests.EventReadPage, 1,
			typedLicensedPrivacyPolicy[adcsforests.ReadPage](
				licensedPrivacyRule("/report/certificates/*/requester", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/report/certificates/*/common_name", events.PrivacyFieldSubjectToken),
			)),
		entry(adcsforests.EventProgramSaved, 1,
			typedLicensedPrivacyPolicy[adcsforests.ProgramSaved](
				licensedPrivacyRule("/name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/plan/groups/*/name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/plan/groups/*/approver", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/plan/writers/*/*", events.PrivacyFieldIdentityExact),
			)),
		entry(adcsforests.EventProgramRemoved, 1, rejectingTypedLicensedPrivacyPolicy[adcsforests.ProgramRef]()),
		entry(adcsforests.EventGroupDecided, 1,
			typedLicensedPrivacyPolicy[adcsforests.GroupDecided](
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(adcsforests.EventGroupStarting, 1, rejectingTypedLicensedPrivacyPolicy[adcsforests.GroupStarting]()),
		entry(adcsforests.EventGroupOutcome, 1,
			typedLicensedPrivacyPolicy[adcsforests.GroupOutcome](
				licensedPrivacyRule("/detail", events.PrivacyFieldFreeTextClear),
			)),
		entry(adcsforests.EventExceptionAccepted, 1,
			typedLicensedPrivacyPolicy[adcsforests.ExceptionAccepted](
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(adcsforests.EventAuthorityRetired, 1,
			typedLicensedPrivacyPolicy[adcsforests.AuthorityRetired](
				licensedPrivacyRule("/criteria/*/detail", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/criteria/*/step", events.PrivacyFieldFreeTextClear),
			)),

		// One CBOM across installations. A reader is a person; an owner name may
		// be one, and so may what a certificate names or a person typed.
		entry(estate.EventShareAllowed, 1,
			typedLicensedPrivacyPolicy[estate.ShareAllowed](
				licensedPrivacyRule("/reader", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/center", events.PrivacyFieldSubjectToken),
			)),
		entry(estate.EventShareFetched, 1,
			typedLicensedPrivacyPolicy[estate.ShareFetched](
				licensedPrivacyRule("/reader", events.PrivacyFieldIdentityExact),
			)),
		entry(estate.EventShareConfirmed, 1, rejectingTypedLicensedPrivacyPolicy[estate.ShareConfirmed]()),
		entry(estate.EventShareEnded, 1, rejectingTypedLicensedPrivacyPolicy[estate.ShareEnded]()),
		entry(estate.EventInstallationRegistered, 1,
			typedLicensedPrivacyPolicy[estate.InstallationRegistered](
				licensedPrivacyRule("/name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/center", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/url", events.PrivacyFieldSubjectToken),
			)),
		entry(estate.EventInstallationRemoved, 1, rejectingTypedLicensedPrivacyPolicy[estate.InstallationRef]()),
		entry(estate.EventCollectRequested, 1, rejectingTypedLicensedPrivacyPolicy[estate.InstallationRef]()),
		entry(estate.EventCollectFailed, 1, rejectingTypedLicensedPrivacyPolicy[estate.CollectFailed]()),
		entry(estate.EventImportStarted, 1, rejectingTypedLicensedPrivacyPolicy[estate.ImportStarted]()),
		entry(estate.EventImportChunk, 1,
			typedLicensedPrivacyPolicy[estate.ImportChunk](
				licensedPrivacyRule("/facts/*/owner", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/facts/*/name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/facts/*/subject", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/facts/*/locations/*", events.PrivacyFieldSubjectToken),
			)),
		entry(estate.EventImportCompleted, 1, rejectingTypedLicensedPrivacyPolicy[estate.ImportCompleted]()),
		entry(estate.EventConflictDecided, 1,
			typedLicensedPrivacyPolicy[estate.ConflictDecided](
				licensedPrivacyRule("/value", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/considered/*", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(estate.EventViewerSet, 1,
			typedLicensedPrivacyPolicy[estate.ViewerSet](
				licensedPrivacyRule("/subject", events.PrivacyFieldIdentityExact),
			)),

		// Cases for privileged access. Who acts and who a case names are people;
		// what somebody wrote may name one.
		entry(pamcases.EventOpened, 1,
			typedLicensedPrivacyPolicy[pamcases.Opened](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/title", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/lead", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/investigators/*", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/subjects/*", events.PrivacyFieldIdentityExact),
			)),
		entry(pamcases.EventPersonSet, 1,
			typedLicensedPrivacyPolicy[pamcases.PersonSet](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/person", events.PrivacyFieldIdentityExact),
			)),
		entry(pamcases.EventSessionLinked, 1,
			typedLicensedPrivacyPolicy[pamcases.SessionLinked](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/holder", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/requester", events.PrivacyFieldIdentityExact),
			)),
		entry(pamcases.EventSessionUnlinked, 1,
			typedLicensedPrivacyPolicy[pamcases.SessionUnlinked](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
			)),
		entry(pamcases.EventEvidenceAdded, 1,
			typedLicensedPrivacyPolicy[pamcases.EvidenceAdded](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/installation", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/lines/*/text", events.PrivacyFieldFreeTextClear),
			)),
		entry(pamcases.EventLineAdded, 1,
			typedLicensedPrivacyPolicy[pamcases.LineAdded](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/text", events.PrivacyFieldFreeTextClear),
			)),
		entry(pamcases.EventNoteAdded, 1,
			typedLicensedPrivacyPolicy[pamcases.NoteAdded](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/body", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/readers/*", events.PrivacyFieldIdentityExact),
			)),
		entry(pamcases.EventHoldSet, 1,
			typedLicensedPrivacyPolicy[pamcases.HoldSet](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
			)),
		entry(pamcases.EventSubmitted, 1,
			typedLicensedPrivacyPolicy[pamcases.Submitted](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/finding", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/done", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/open_items", events.PrivacyFieldFreeTextClear),
			)),
		entry(pamcases.EventReviewed, 1,
			typedLicensedPrivacyPolicy[pamcases.Reviewed](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/comment", events.PrivacyFieldFreeTextClear),
			)),
		entry(pamcases.EventReopened, 1,
			typedLicensedPrivacyPolicy[pamcases.Reopened](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(pamcases.EventLooked, 1,
			typedLicensedPrivacyPolicy[pamcases.Looked](
				licensedPrivacyRule("/by", events.PrivacyFieldIdentityExact),
			)),

		// Recurring access reviews. People are reviewed, review, decide and answer
		// for exceptions; what a row says and what somebody typed may name them.
		entry(accessreviews.EventCampaignDefined, 1,
			typedLicensedPrivacyPolicy[accessreviews.CampaignDefined](
				licensedPrivacyRule("/requested_by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/definition/escalate_to", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/definition/reviewers/*/subjects/*", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/definition/name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/definition/scope/value", events.PrivacyFieldSubjectToken),
			)),
		entry(accessreviews.EventCampaignStopped, 1, rejectingTypedLicensedPrivacyPolicy[accessreviews.CampaignRef]()),
		entry(accessreviews.EventRoundStarted, 1, rejectingTypedLicensedPrivacyPolicy[accessreviews.RoundStarted]()),
		entry(accessreviews.EventItemsAdded, 1,
			typedLicensedPrivacyPolicy[accessreviews.ItemsAdded](
				licensedPrivacyRule("/items/*/holder", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/items/*/reviewer", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/items/*/concerned/*", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/items/*/access_ref", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/items/*/display_name", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/items/*/resource", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/items/*/entitlement", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/items/*/facts/*", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/items/*/reviewer_rule", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/items/*/previous_decision", events.PrivacyFieldFreeTextClear),
			)),
		entry(accessreviews.EventRoundOpened, 1,
			typedLicensedPrivacyPolicy[accessreviews.RoundOpened](
				licensedPrivacyRule("/problems/*", events.PrivacyFieldSubjectToken),
			)),
		entry(accessreviews.EventItemsDecided, 1,
			typedLicensedPrivacyPolicy[accessreviews.ItemsDecided](
				licensedPrivacyRule("/decisions/*/decided_by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/decisions/*/on_behalf_of", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/decisions/*/exception/accountable", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/decisions/*/reason", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/decisions/*/exception/control", events.PrivacyFieldFreeTextClear),
			)),
		entry(accessreviews.EventItemsReassigned, 1,
			typedLicensedPrivacyPolicy[accessreviews.ItemsReassigned](
				licensedPrivacyRule("/reviewer", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reviewer_rule", events.PrivacyFieldSubjectToken),
			)),
		entry(accessreviews.EventWithdrawalChecked, 1,
			typedLicensedPrivacyPolicy[accessreviews.WithdrawalChecked](
				licensedPrivacyRule("/carried_by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/detail", events.PrivacyFieldSubjectToken),
			)),
		entry(accessreviews.EventNoticeSent, 1, rejectingTypedLicensedPrivacyPolicy[accessreviews.NoticeSent]()),
		entry(accessreviews.EventRoundClosed, 1,
			typedLicensedPrivacyPolicy[accessreviews.RoundClosed](
				licensedPrivacyRule("/closed_by", events.PrivacyFieldIdentityExact),
			)),
		entry(accessreviews.EventDelegationSet, 1,
			typedLicensedPrivacyPolicy[accessreviews.DelegationSet](
				licensedPrivacyRule("/reviewer", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/delegate", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/created_by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(accessreviews.EventDelegationEnded, 1, rejectingTypedLicensedPrivacyPolicy[accessreviews.DelegationRef]()),
		entry(accessreviews.EventExceptionAsked, 1, rejectingTypedLicensedPrivacyPolicy[accessreviews.ExceptionRef]()),
		entry(accessreviews.EventExceptionRenewed, 1,
			typedLicensedPrivacyPolicy[accessreviews.ExceptionRenewed](
				licensedPrivacyRule("/accountable", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/granted_by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/control", events.PrivacyFieldFreeTextClear),
			)),
		entry(accessreviews.EventExceptionEnded, 1,
			typedLicensedPrivacyPolicy[accessreviews.ExceptionRef](
				licensedPrivacyRule("/ended_by", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),

		// The PCAS succession vocabulary registers its own policies next to its
		// event definitions (internal/succession/orchestrator/privacy_event_policies.go).
	}
	catalog = append(catalog, policyFleetPrivacyEvents(entry)...)
	sort.Slice(catalog, func(i, j int) bool {
		if catalog[i].EventType == catalog[j].EventType {
			return catalog[i].SchemaVersion < catalog[j].SchemaVersion
		}
		return catalog[i].EventType < catalog[j].EventType
	})
	return catalog
}()

// LicensedProductionPrivacyEventSchemas returns a defensive, deterministic
// copy of the full-binary-only event vocabulary.
func LicensedProductionPrivacyEventSchemas() []events.ProductionPrivacyEventSchema {
	out := make([]events.ProductionPrivacyEventSchema, len(licensedProductionPrivacyEventCatalog))
	for i, entry := range licensedProductionPrivacyEventCatalog {
		out[i] = entry.ProductionPrivacyEventSchema
	}
	return out
}

func init() {
	seen := make(map[events.ProductionPrivacyEventSchema]struct{}, len(licensedProductionPrivacyEventCatalog))
	for _, entry := range licensedProductionPrivacyEventCatalog {
		if _, duplicate := seen[entry.ProductionPrivacyEventSchema]; duplicate {
			panic(fmt.Sprintf("ee: duplicate licensed privacy catalog entry for %s v%d", entry.EventType, entry.SchemaVersion))
		}
		seen[entry.ProductionPrivacyEventSchema] = struct{}{}
		if err := events.RegisterPrivacyEventPolicy(entry.EventType, entry.SchemaVersion, entry.Policy); err != nil {
			panic(fmt.Sprintf("ee: register licensed privacy catalog entry %s v%d: %v", entry.EventType, entry.SchemaVersion, err))
		}
	}
}
