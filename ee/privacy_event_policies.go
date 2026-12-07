// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"trstctl.com/trstctl/ee/billing"
	"trstctl.com/trstctl/ee/governance/misuse"
	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/silo"
	"trstctl.com/trstctl/internal/agentid/delegation"
	agidrevoke "trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/decommission/reprotect"
	"trstctl.com/trstctl/internal/decommission/retirement"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/pqcmigration"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/reconcile/witness"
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

// These payloads mirror package-private wire structs at the edition catalog
// boundary. They intentionally duplicate only JSON field names and kinds: the
// owning packages retain behavior and validation, while the root EE package can
// close every full-binary event shape without exporting implementation details.
type licensedPQCTLSRollbackIntent struct {
	TargetID       string          `json:"target_id"`
	AssetIDs       []string        `json:"asset_ids"`
	IdempotencyKey string          `json:"idempotency_key"`
	Payload        json.RawMessage `json:"payload"`
}

type licensedPQCTLSRollbackRequested struct {
	RunID   string                         `json:"run_id"`
	Intents []licensedPQCTLSRollbackIntent `json:"intents"`
}

// Schema v2 binds a host rollback to its assigned agent. Keep the v1 shape
// closed for retained control-plane rollback events that predate this field.
type licensedPQCHostTLSRollbackIntent struct {
	TargetID        string          `json:"target_id"`
	AssetIDs        []string        `json:"asset_ids"`
	IdempotencyKey  string          `json:"idempotency_key"`
	Payload         json.RawMessage `json:"payload"`
	RequiredAgentID string          `json:"required_agent_id,omitempty"`
}

type licensedPQCHostTLSRollbackRequested struct {
	RunID   string                             `json:"run_id"`
	Intents []licensedPQCHostTLSRollbackIntent `json:"intents"`
}

// Schema v3 adds the pinned agent's role, so a remote Envoy's rollback returns
// to the network relay that recorded its predecessor (A104). Keep the v2 shape
// closed for retained host rollback events.
type licensedPQCAgentTLSRollbackIntent struct {
	TargetID          string          `json:"target_id"`
	AssetIDs          []string        `json:"asset_ids"`
	IdempotencyKey    string          `json:"idempotency_key"`
	Payload           json.RawMessage `json:"payload"`
	RequiredAgentID   string          `json:"required_agent_id,omitempty"`
	RequiredAgentRole string          `json:"required_agent_role,omitempty"`
}

type licensedPQCAgentTLSRollbackRequested struct {
	RunID   string                              `json:"run_id"`
	Intents []licensedPQCAgentTLSRollbackIntent `json:"intents"`
}

type licensedAgentRevocationTerminal struct {
	DirectiveID string                       `json:"directive_id"`
	Aggregate   agidrevoke.AggregateEvidence `json:"aggregate"`
}

type licensedKMIPStateEvent struct {
	ID          string `json:"id"`
	Owner       string `json:"owner,omitempty"`
	Algorithm   string `json:"algorithm,omitempty"`
	State       string `json:"state,omitempty"`
	Version     int    `json:"version,omitempty"`
	SealedKey   []byte `json:"sealed_key,omitempty"`
	ObjectType  string `json:"object_type,omitempty"`
	Length      int    `json:"length,omitempty"`
	UsageMask   int32  `json:"usage_mask,omitempty"`
	Link        string `json:"link,omitempty"`
	PublicKey   []byte `json:"public_key,omitempty"`
	Extractable *bool  `json:"extractable,omitempty"`
}

// licensedKMIPAttributesEvent is the set of attributes a KMIP client gave an
// object: names, contact information and x- custom values are client text,
// which erasure clears.
type licensedKMIPAttributesEvent struct {
	ID          string                        `json:"id"`
	Names       []string                      `json:"names,omitempty"`
	Contact     string                        `json:"contact_information,omitempty"`
	Custom      []licensedKMIPCustomAttribute `json:"custom,omitempty"`
	Extractable *bool                         `json:"extractable,omitempty"`
}

type licensedKMIPCustomAttribute struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type licensedKMIPUnauthenticated struct {
	Operation string `json:"op"`
}

// The kmip.object.* audit payloads name the acting client (C0136). Events
// recorded before that carry no client.
type licensedKMIPObjectCreated struct {
	ID        string `json:"id"`
	Algorithm string `json:"alg"`
	Client    string `json:"client,omitempty"`
}

type licensedKMIPObjectRekeyed struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Client  string `json:"client,omitempty"`
}

type licensedKMIPObjectTransitioned struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Client string `json:"client,omitempty"`
}

type licensedKMIPObjectDestroyed struct {
	ID     string `json:"id"`
	Client string `json:"client,omitempty"`
}

// A key or signature that left the server, and a refused operation (N0039).
type licensedKMIPObjectReleased struct {
	ID        string `json:"id"`
	Algorithm string `json:"alg"`
	Version   int    `json:"version,omitempty"`
	Type      string `json:"type,omitempty"`
	Hash      string `json:"hash,omitempty"`
	Client    string `json:"client,omitempty"`
}

type licensedKMIPObjectDenied struct {
	Operation string `json:"op"`
	ID        string `json:"id"`
	Reason    string `json:"reason"`
	Client    string `json:"client,omitempty"`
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
		entry(provider.AuditBreakGlassRequested, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassConsented, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassDenied, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassWithdrawn, 1, breakGlassPolicy),
		entry(provider.AuditBreakGlassAccessed, 1, breakGlassAccessPolicy),
		entry("provider.isolation.drill", 1, providerPolicy[providerIsolationDrillAuthorityPayload](
			licensedPrivacyRule("/isolation_drill/checks/*/detail", events.PrivacyFieldFreeTextClear),
		)),

		// Full-binary PQC migration events. TargetConfig and sealed outbox bytes
		// are deliberately opaque; the surrounding typed shape still rejects an
		// added field or container change under schema v1.
		entry(pqcmigration.EventTLSFindingPrepared, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.TLSFindingPrepared]()),
		entry(pqcmigration.EventTLSFindingCompleted, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.TLSFindingCompleted](
				licensedPrivacyRule("/intent/target_config", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/intent/sealed_outbox_payload", events.PrivacyFieldOpaqueExact),
			)),
		entry(pqcmigration.EventTLSFindingRollbackCompleted, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.TLSFindingRollbackCompleted]()),
		entry(pqcmigration.EventTLSFindingFailed, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.TLSFindingFailure]()),
		entry(pqcmigration.EventCertificateFindingApplied, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.CertificateFindingApplied]()),
		entry(pqcmigration.EventCertificateFindingRenewed, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.CertificateFindingRenewed]()),
		entry(pqcmigration.EventCertificateFindingRolledBack, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.CertificateFindingRolledBack]()),
		entry(pqcmigration.EventCertificateRollbackRequested, 1,
			rejectingTypedLicensedPrivacyPolicy[pqcmigration.HostCertificateRollbackRequested](
				licensedPrivacyRule("/intents/*/payload", events.PrivacyFieldOpaqueExact),
			)),
		entry("licensed_crypto.migration.tls_posture.rollback_requested", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedPQCTLSRollbackRequested](
				licensedPrivacyRule("/intents/*/payload", events.PrivacyFieldOpaqueExact),
			)),
		entry("licensed_crypto.migration.tls_posture.rollback_requested", 2,
			rejectingTypedLicensedPrivacyPolicy[licensedPQCHostTLSRollbackRequested](
				licensedPrivacyRule("/intents/*/payload", events.PrivacyFieldOpaqueExact),
			)),
		entry("licensed_crypto.migration.tls_posture.rollback_requested", 3,
			rejectingTypedLicensedPrivacyPolicy[licensedPQCAgentTLSRollbackRequested](
				licensedPrivacyRule("/intents/*/payload", events.PrivacyFieldOpaqueExact),
			)),

		// Agent revocation adds three schemas beyond the closed delegation event
		// set. The interval event is unsigned and can pseudonymize its subject;
		// effect and terminal artifacts are signed evidence and refuse mutation.
		entry(agidrevoke.TypeRevocationEffectRecorded, agidrevoke.RevocationEffectSchemaV1,
			rejectingTypedLicensedPrivacyPolicy[agidrevoke.CompletionEvidence]()),
		entry(agidrevoke.TypeRevocationIntervalExceeded, agidrevoke.RevocationIntervalExceededSchemaV1,
			typedLicensedPrivacyPolicy[agidrevoke.IntervalExceededPayload](
				licensedPrivacyRule("/subject_id", events.PrivacyFieldIdentityExact),
			)),
		entry(agidrevoke.TypeRevocationTerminal, agidrevoke.RevocationTerminalSchemaV1,
			rejectingTypedLicensedPrivacyPolicy[licensedAgentRevocationTerminal]()),

		// XREC's signed witness/completion artifacts refuse subject-bearing
		// mutation. Unsigned containment explanations have their exact text fields
		// classified so erasure can clear them without changing state semantics.
		entry(rounds.EventTypeRoundInitiated, 1,
			rejectingTypedLicensedPrivacyPolicy[rounds.RoundInitiated]()),
		entry(rounds.EventTypeRoundAgreement, 1,
			rejectingTypedLicensedPrivacyPolicy[rounds.RoundAgreement]()),
		entry(rounds.EventTypeRoundStaleness, 1,
			rejectingTypedLicensedPrivacyPolicy[rounds.StalenessDivergence]()),
		entry(rounds.EventTypeRoundWitnessFailed, 1,
			rejectingTypedLicensedPrivacyPolicy[rounds.WitnessFailure]()),
		entry(rounds.EventTypeRoundPlaneFailed, 1,
			rejectingTypedLicensedPrivacyPolicy[rounds.PlaneFailure]()),
		entry(witness.EventTypeWitnessRecorded, 1,
			rejectingTypedLicensedPrivacyPolicy[witness.WitnessRecorded]()),
		entry(witness.EventTypeWitnessCountersigned, 1,
			rejectingTypedLicensedPrivacyPolicy[witness.WitnessCountersigned]()),
		entry(witness.EventTypeWitnessDisputed, 1,
			rejectingTypedLicensedPrivacyPolicy[witness.WitnessDisputed]()),
		entry(quarantine.EventTypeEntered, 1,
			typedLicensedPrivacyPolicy[quarantine.Entered](
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(quarantine.EventTypeRefused, 1,
			typedLicensedPrivacyPolicy[quarantine.Refused](
				licensedPrivacyRule("/identity_id", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(quarantine.EventTypeCompleted, 1,
			rejectingTypedLicensedPrivacyPolicy[quarantine.Completed]()),
		entry(quarantine.EventTypeReleased, 1,
			typedLicensedPrivacyPolicy[quarantine.Released](
				licensedPrivacyRule("/justification_ref", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/release_reason_text", events.PrivacyFieldFreeTextClear),
			)),

		// VDEC dependency and completion events are not signed artifacts. Stable
		// object identifiers can carry an erased identity token, while free-form
		// release reasons are cleared as one field.
		entry(depstate.TypeDependencyRegistered, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[depstate.DependencyRegisteredV1](
				licensedPrivacyRule("/key_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/dependent/id", events.PrivacyFieldSubjectToken),
			)),
		entry(depstate.TypeDependencyReleased, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[depstate.DependencyReleasedV1](
				licensedPrivacyRule("/key_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/dependent/id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),
		entry(depstate.TypeDependencyErasureDesignated, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[depstate.DependencyErasureDesignatedV1](
				licensedPrivacyRule("/key_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/dependent/id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/designation_ref", events.PrivacyFieldSubjectToken),
			)),
		entry(depstate.TypeReprotectionCompleted, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[depstate.ReprotectionCompletedV1](
				licensedPrivacyRule("/key_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/dependent/id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/successor_key_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/credential_supersession/old_credential_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/credential_supersession/new_credential_id", events.PrivacyFieldSubjectToken),
			)),
		entry(depstate.TypeRevocationCompleted, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[depstate.RevocationCompletedV1](
				licensedPrivacyRule("/key_id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/dependent/id", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/destination", events.PrivacyFieldSubjectToken),
			)),
		entry(reprotect.TypeCredentialSupersession, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[reprotect.CredentialSupersession](
				licensedPrivacyRule("/OldCredentialID", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/NewCredentialID", events.PrivacyFieldSubjectToken),
				licensedPrivacyRule("/SuccessorKeyID", events.PrivacyFieldSubjectToken),
			)),
		entry(reprotect.TypeCredentialPlan, depstate.SchemaV1,
			typedLicensedPrivacyPolicy[reprotect.CredentialPlan](
				licensedPrivacyRule("/job/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/job/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/job/dependent/id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/successor_authority_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/target_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/required_agent_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/verify_address", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/verify_server_name", events.PrivacyFieldOpaqueExact),
			)),
		entry(retirement.TypeRetirementRequested, retirement.SchemaV1,
			typedLicensedPrivacyPolicy[retirement.RequestedV1](
				licensedPrivacyRule("/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/signer_handle", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/required_set", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/required_set_digest", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/audit_chain_head", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/completion_events_digest", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/revocation_completion_digest", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_class", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/approvals/*", events.PrivacyFieldIdentityExact),
			)),
		// Schema 2 names the frozen prefix by the tenant's own event ordinal.
		entry(retirement.TypeRetirementRequested, retirement.SchemaV2,
			typedLicensedPrivacyPolicy[retirement.RequestedV1](
				licensedPrivacyRule("/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/signer_handle", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/required_set", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/required_set_digest", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/audit_chain_head", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/completion_events_digest", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/revocation_completion_digest", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_class", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/approvals/*", events.PrivacyFieldIdentityExact),
			)),
		entry(retirement.TypeRetirementRetryRequested, retirement.SchemaV1,
			typedLicensedPrivacyPolicy[retirement.RetryRequestedV1](
				licensedPrivacyRule("/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/command_event_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/payload_sha256", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/request_key", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/actor", events.PrivacyFieldIdentityExact),
			)),
		entry(retirement.TypeRetirementRefused, retirement.SchemaV1,
			typedLicensedPrivacyPolicy[retirement.RefusedV1](
				licensedPrivacyRule("/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/command_event_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/refusal_record", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/signer_evidence", events.PrivacyFieldOpaqueExact),
			)),
		// Schema 2 names the frozen prefix by the tenant's own event ordinal.
		entry(retirement.TypeRetirementRefused, retirement.SchemaV2,
			typedLicensedPrivacyPolicy[retirement.RefusedV1](
				licensedPrivacyRule("/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/command_event_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/refusal_record", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/signer_evidence", events.PrivacyFieldOpaqueExact),
			)),
		entry(retirement.TypeDestructionRecorded, retirement.SchemaV1,
			typedLicensedPrivacyPolicy[retirement.RecordedV1](
				licensedPrivacyRule("/tenant_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/key_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/command_event_id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/record", events.PrivacyFieldOpaqueExact),
			)),

		// The BYOK/KMIP server owns both replay state and audit-shaped payloads.
		entry("kmip.state.object.created", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPStateEvent]()),
		entry("kmip.state.object.registered", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPStateEvent]()),
		entry("kmip.state.object.rekeyed", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPStateEvent]()),
		entry("kmip.state.object.revoked", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPStateEvent]()),
		entry("kmip.state.object.destroyed", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPStateEvent]()),
		entry("kmip.state.object.activated", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPStateEvent]()),
		entry("kmip.state.object.attributes", 1,
			typedLicensedPrivacyPolicy[licensedKMIPAttributesEvent](
				licensedPrivacyRule("/id", events.PrivacyFieldOpaqueExact),
				licensedPrivacyRule("/names/*", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/contact_information", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/custom/*/name", events.PrivacyFieldFreeTextClear),
				licensedPrivacyRule("/custom/*/value", events.PrivacyFieldFreeTextClear),
			)),
		entry("kmip.unauthenticated", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPUnauthenticated]()),
		entry("kmip.object.created", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectCreated]()),
		entry("kmip.object.registered", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectCreated]()),
		entry("kmip.object.rekeyed", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectRekeyed]()),
		entry("kmip.object.revoke", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectTransitioned]()),
		entry("kmip.object.destroyed", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectDestroyed]()),
		entry("kmip.object.activated", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectTransitioned]()),
		entry("kmip.object.attributes_changed", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectDestroyed]()),
		entry("kmip.object.get", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectReleased]()),
		entry("kmip.object.signed", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectReleased]()),
		entry("kmip.object.denied", 1,
			rejectingTypedLicensedPrivacyPolicy[licensedKMIPObjectDenied]()),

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

		entry(delegation.TypeDelegationRecorded, delegation.DelegationRecordedSchemaV1,
			rejectingTypedLicensedPrivacyPolicy[delegation.DelegationRecordedV1]()),
		entry(delegation.TypeIssuanceRecorded, delegation.IssuanceRecordedSchemaV1,
			rejectingTypedLicensedPrivacyPolicy[delegation.IssuanceRecordedV1]()),
		entry(delegation.TypeIssuanceReserved, delegation.IssuanceReservedSchemaV1,
			rejectingTypedLicensedPrivacyPolicy[delegation.IssuanceReservedV1]()),
		entry(delegation.TypeRefusalRecorded, delegation.RefusalRecordedSchemaV1,
			rejectingTypedLicensedPrivacyPolicy[delegation.RefusalRecordedV1]()),
		entry(delegation.TypeRevocationDirective, delegation.RevocationDirectiveSchemaV1,
			typedLicensedPrivacyPolicy[delegation.RevocationDirectiveV1](
				licensedPrivacyRule("/subject_id", events.PrivacyFieldIdentityExact),
				licensedPrivacyRule("/reason", events.PrivacyFieldFreeTextClear),
			)),

		// The PCAS succession vocabulary registers its own policies next to its
		// event definitions (internal/succession/orchestrator/privacy_event_policies.go).
	}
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
