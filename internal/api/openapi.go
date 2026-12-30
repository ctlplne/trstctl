// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/cbom/coverage"
	"trstctl.com/trstctl/internal/discovery/sourcecatalog"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// The minimal subset of OpenAPI 3.1 the platform needs to describe its REST
// surface. The document is built by buildSpec from the route registry, so it is
// always consistent with what is served.

// Document is an OpenAPI 3.1 document.
type Document struct {
	OpenAPI    string              `json:"openapi"`
	Info       Info                `json:"info"`
	Paths      map[string]PathItem `json:"paths"`
	Components Components          `json:"components"`
}

// Info is the document's metadata.
type Info struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

// PathItem maps a lowercase HTTP method to its operation.
type PathItem map[string]*Operation

// Operation describes one endpoint.
type Operation struct {
	OperationID string                `json:"operationId"`
	Summary     string                `json:"summary,omitempty"`
	Deprecated  bool                  `json:"deprecated,omitempty"`
	Parameters  []Parameter           `json:"parameters,omitempty"`
	RequestBody *RequestBody          `json:"requestBody,omitempty"`
	Responses   map[string]Response   `json:"responses"`
	Security    []map[string][]string `json:"security,omitempty"`
	XPermission string                `json:"x-trstctl-permission,omitempty"`
	// XAlsoRequires lists permissions the operation checks beyond
	// x-trstctl-permission, each with the request shape that needs it (N7-L1).
	XAlsoRequires      []XConditionalPermission `json:"x-trstctl-also-requires,omitempty"`
	XPublicRationale   string                   `json:"x-trstctl-public-rationale,omitempty"`
	XSensitiveResponse bool                     `json:"x-trstctl-sensitive-response,omitempty"`
	XReadOnly          bool                     `json:"x-trstctl-read-only,omitempty"`
	XAvailability      string                   `json:"x-trstctl-availability,omitempty"`
	XUnavailableReason string                   `json:"x-trstctl-unavailable-reason,omitempty"`
}

// XConditionalPermission is a permission an operation checks beyond
// x-trstctl-permission, and when.
type XConditionalPermission struct {
	Permission string `json:"permission"`
	When       string `json:"when"`
}

// Parameter is a path or query parameter.
type Parameter struct {
	Name        string  `json:"name"`
	In          string  `json:"in"`
	Required    bool    `json:"required,omitempty"`
	Description string  `json:"description,omitempty"`
	Schema      *Schema `json:"schema,omitempty"`
}

// RequestBody describes a request payload.
type RequestBody struct {
	Required bool                 `json:"required,omitempty"`
	Content  map[string]MediaType `json:"content"`
}

// Response describes one response.
type Response struct {
	Description string               `json:"description"`
	Content     map[string]MediaType `json:"content,omitempty"`
}

// MediaType binds a content type to a schema.
type MediaType struct {
	Schema *Schema `json:"schema,omitempty"`
}

// Components holds reusable schemas and security schemes.
type Components struct {
	Schemas         map[string]*Schema        `json:"schemas"`
	SecuritySchemes map[string]SecurityScheme `json:"securitySchemes,omitempty"`
}

// SecurityScheme is the OpenAPI security-scheme subset used by guarded routes.
type SecurityScheme struct {
	Type         string `json:"type"`
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Name         string `json:"name,omitempty"`
	In           string `json:"in,omitempty"`
	Description  string `json:"description,omitempty"`
}

// Schema is a (deliberately small) JSON Schema: a $ref, or an inline type.
type Schema struct {
	Ref         string             `json:"$ref,omitempty"`
	Type        string             `json:"type,omitempty"`
	Format      string             `json:"format,omitempty"`
	Description string             `json:"description,omitempty"`
	Items       *Schema            `json:"items,omitempty"`
	Properties  map[string]*Schema `json:"properties,omitempty"`
	Required    []string           `json:"required,omitempty"`
	OneOf       []*Schema          `json:"oneOf,omitempty"`
	Enum        []string           `json:"enum,omitempty"`
	MinLength   int                `json:"minLength,omitempty"`
	MaxLength   int                `json:"maxLength,omitempty"`
	Pattern     string             `json:"pattern,omitempty"`
	MinItems    int                `json:"minItems,omitempty"`
	MaxItems    int                `json:"maxItems,omitempty"`
	Maximum     int64              `json:"maximum,omitempty"`
	// AdditionalProperties types free-key maps (e.g. principal -> scopes).
	AdditionalProperties *Schema `json:"additionalProperties,omitempty"`
	// ApprovalActions preserves the valid pairs behind two separate string enums.
	ApprovalActions map[string][]string `json:"x-trstctl-approval-actions,omitempty"`
	// namesField is the field whose person this field names (person_names.go).
	namesField string
	// signedAsIs marks a part of an answer that is signed: nothing is written into it.
	signedAsIs bool
	// revisedFields are the fields of an editable record that edit_revision covers (record_revision.go).
	revisedFields []string
}

func ref(name string) *Schema { return &Schema{Ref: "#/components/schemas/" + name} }

func str() *Schema       { return &Schema{Type: "string"} }
func uuid() *Schema      { return &Schema{Type: "string", Format: "uuid"} }
func timestamp() *Schema { return &Schema{Type: "string", Format: "date-time"} }

// SchemaRef returns a component-reference schema for licensed route schemas.
func SchemaRef(name string) *Schema { return ref(name) }

// StringSchema returns a JSON string schema for licensed route schemas.
func StringSchema() *Schema { return str() }

// IntegerSchema returns a JSON integer schema for licensed route schemas.
func IntegerSchema() *Schema { return &Schema{Type: "integer"} }

// BooleanSchema returns a JSON boolean schema for licensed route schemas.
func BooleanSchema() *Schema { return &Schema{Type: "boolean"} }

// TimestampSchema returns an RFC 3339 timestamp schema for licensed route schemas.
func TimestampSchema() *Schema { return timestamp() }

// ArraySchema returns an array schema for licensed route schemas.
func ArraySchema(items *Schema) *Schema { return &Schema{Type: "array", Items: items} }

// ObjectSchema returns an object schema for licensed route schemas.
func ObjectSchema(props map[string]*Schema, required ...string) *Schema {
	return object(props, required...)
}

func idempotencyHeaderParam() Parameter {
	return Parameter{
		Name:        "Idempotency-Key",
		In:          "header",
		Required:    true,
		Description: "Caller-supplied idempotency key; replays return the original mutation result.",
		Schema:      str(),
	}
}

func managedKeyApprovalRefusalResponse() Response {
	return Response{
		Description: "Forbidden. If the command opened a still-pending exact approval request, code is managed_key_approval_pending and approval_request_id plus intent_digest identify it. Other 403 refusals do not claim a pending request.",
		Content:     map[string]MediaType{"application/problem+json": {Schema: ref("ManagedKeyApprovalProblem")}},
	}
}

func managedKeyAcceptedResponse() Response {
	return Response{
		Description: "The command and provider outbox intent are durable; read status_url until the operation completes or fails. Replaying the same Idempotency-Key returns this receipt.",
		Content:     map[string]MediaType{"application/json": {Schema: ref("ManagedKeyOperation")}},
	}
}

// buildSpec generates the OpenAPI document from the route registry. The spec
// endpoint itself is omitted from the documented paths.
func buildSpec(routes []route, extraSchemas map[string]*Schema) *Document {
	schemas := componentSchemas()
	for name, schema := range windowsLocalAccountSchemas() {
		schemas[name] = schema
	}
	for name, schema := range serviceDependentSchemas() {
		schemas[name] = schema
	}
	for name, schema := range cloudMachineChangeSchemas() {
		schemas[name] = schema
	}
	for name, schema := range customerAssuranceSchemas() {
		schemas[name] = schema
	}
	for name, schema := range spiffeUpstreamJWTKeySchemas() {
		schemas[name] = schema
	}
	for name, schema := range secretVersionBatchSchemas() {
		schemas[name] = schema
	}
	for name, schema := range deletedSecretSchemas() {
		schemas[name] = schema
	}
	for name, schema := range secretRestoreSchemas() {
		schemas[name] = schema
	}
	for name, schema := range cloudFootprintSchemas() {
		schemas[name] = schema
	}
	for name, schema := range pamCaseSchemas() {
		schemas[name] = schema
	}
	for name, schema := range adcsForestSchemas() {
		schemas[name] = schema
	}
	for name, schema := range applianceHSMSchemas() {
		schemas[name] = schema
	}
	for name, schema := range estateSchemas() {
		schemas[name] = schema
	}
	for name, schema := range accessCampaignSchemas() {
		schemas[name] = schema
	}
	for name, schema := range cmdbSyncSchemas() {
		schemas[name] = schema
	}
	for name, schema := range policyFleetSchemas() {
		schemas[name] = schema
	}
	for name, schema := range secretScopedSyncSchemas() {
		schemas[name] = schema
	}
	for name, schema := range secretDeliverySchemas() {
		schemas[name] = schema
	}
	for name, schema := range secretMigrationSchemas() {
		schemas[name] = schema
	}
	for name, schema := range changeImpactSchemas() {
		schemas[name] = schema
	}
	for name, schema := range identityApplicationSchemas() {
		schemas[name] = schema
	}
	for name, schema := range applicationEstateSchemas() {
		schemas[name] = schema
	}
	for name, schema := range operationLedgerSchemas() {
		schemas[name] = schema
	}
	for name, schema := range revocationReportSchemas() {
		schemas[name] = schema
	}
	for name, schema := range operationsDashboardSchemas() {
		schemas[name] = schema
	}
	for name, schema := range rehearsalSchemas() {
		schemas[name] = schema
	}
	for name, schema := range changeSetSchemas() {
		schemas[name] = schema
	}
	for name, schema := range accessBundleSchemas() {
		schemas[name] = schema
	}
	for name, schema := range slackAppSchemas() {
		schemas[name] = schema
	}
	for name, schema := range adcsDecisionSchemas() {
		schemas[name] = schema
	}
	for name, schema := range mdmCheckInSchemas() {
		schemas[name] = schema
	}
	for name, schema := range mdmCheckInWaveSchemas() {
		schemas[name] = schema
	}
	for name, schema := range factoryBatchSchemas() {
		schemas[name] = schema
	}
	for name, schema := range incidentCloseSchemas() {
		schemas[name] = schema
	}
	for name, schema := range orderedRolloutSchemas() {
		schemas[name] = schema
	}
	for name, schema := range compromiseIncidentSchemas() {
		schemas[name] = schema
	}
	for name, schema := range breakglassOfflineSchemas() {
		schemas[name] = schema
	}
	for name, schema := range caLastCRLSchemas() {
		schemas[name] = schema
	}
	for name, schema := range ticketSchemas() {
		schemas[name] = schema
	}
	for name, schema := range keyVaultDisableSchemas() {
		schemas[name] = schema
	}
	for name, schema := range workloadJWTKeySchemas() {
		schemas[name] = schema
	}
	for name, schema := range oidcIssuerSchemas() {
		schemas[name] = schema
	}
	for name, schema := range evidenceReportSchemas() {
		schemas[name] = schema
	}
	for name, schema := range switchingImportSchemas() {
		schemas[name] = schema
	}
	for name, schema := range switchingWaveSchemas() {
		schemas[name] = schema
	}
	for name, schema := range issuerMoveLeftoverSchemas() {
		schemas[name] = schema
	}
	for name, schema := range issuerMoveSchemas() {
		schemas[name] = schema
	}
	for name, schema := range hostFileSchemas() {
		schemas[name] = schema
	}
	for name, schema := range extraSchemas {
		schemas[name] = schema
	}
	addPersonFields(routes, schemas)
	revisionSchemas(routes, schemas)
	doc := &Document{
		OpenAPI: "3.1.0",
		Info: Info{
			Title:       "trstctl API",
			Version:     "v1",
			Description: "Resource-oriented REST API for trstctl. Mutations require an Idempotency-Key; errors use RFC 7807 problem+json unless an operation documents a typed status receipt; lists use cursor pagination. A command that needs a second person answers 403 with its own approval-required code and the ID of the approval request while a reviewer has not decided; when a reviewer denied the request, the same command answers 403 with the code approval_denied, the request ID, who denied it and their reason, and a pipeline stops instead of waiting.",
		},
		Paths: map[string]PathItem{},
		Components: Components{
			Schemas: schemas,
			SecuritySchemes: map[string]SecurityScheme{
				"BearerAuth": { // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
					Type:         "http",
					Scheme:       "bearer",
					BearerFormat: "trstctl API token",
					Description:  "Hashed API token resolved to a tenant-scoped principal with named trstctl permissions.",
				},
				"SessionCookie": {
					Type:        "apiKey",
					In:          "cookie",
					Name:        sessionCookieName,
					Description: "Verified browser session from OIDC, SAML, or LDAP; mutating requests also require the double-submit CSRF token.",
				},
			},
		},
	}
	for _, r := range routes {
		if r.path == specPath {
			continue
		}
		// Normalize a Go ServeMux trailing-wildcard segment ("{name...}", which lets a
		// path parameter span multiple segments, e.g. a hierarchical secret name) to the
		// standard OpenAPI "{name}" template, so the published contract stays valid
		// OpenAPI while the served route still matches multi-segment values.
		docPath := openapiPath(r.path)
		pi := doc.Paths[docPath]
		if pi == nil {
			pi = PathItem{}
			doc.Paths[docPath] = pi
		}
		op := &Operation{OperationID: r.opID, Summary: r.summary, Responses: map[string]Response{}}
		// A contradictory route never suppresses mutation confirmation.
		op.XReadOnly = r.readOnly && !r.mutation
		if r.sensitiveResponse {
			op.XSensitiveResponse = true
		}
		if r.perm != "" {
			op.Security = []map[string][]string{{"BearerAuth": {}}, {"SessionCookie": {}}}
			op.XPermission = string(r.perm)
			for _, also := range r.alsoRequires {
				op.XAlsoRequires = append(op.XAlsoRequires, XConditionalPermission{Permission: string(also.Permission), When: also.When})
			}
		} else if rationale := publicRationaleForRoute(r); rationale != "" {
			op.XPublicRationale = rationale
		}
		if r.mutation {
			op.Parameters = append(op.Parameters, idempotencyHeaderParam())
		}
		if r.opID == "provisionManagedTenant" {
			op.Parameters = append(op.Parameters,
				Parameter{Name: "X-Tenant-ID", In: "header", Schema: uuid(), Description: "Optional assertion of the provider tenant that reviewed the request; must match the authenticated tenant. Required when X-Trstctl-Expected-Subject is supplied."},
				Parameter{Name: "X-Trstctl-Expected-Subject", In: "header", Schema: str(), Description: "Percent-encoded authenticated subject that reviewed the request, paired with X-Tenant-ID. Required for requests carrying a browser session cookie; optional for other callers. Missing browser assertions or a changed operator return 409 before mutation or replay; duplicate, empty or malformed values return 400. This assertion does not authenticate the caller."},
			)
		}
		switch r.opID {
		case "openAgentUpgradeCampaign", "pauseAgentUpgradeCampaign", "resumeAgentUpgradeCampaign", "assignAgentUpgradeRing", "autoAssignAgentUpgradeRings":
			op.Parameters = append(op.Parameters,
				Parameter{Name: "X-Tenant-ID", In: "header", Schema: uuid(), Description: "Tenant that reviewed the rollout change. Required with a browser session."},
				Parameter{Name: "X-Trstctl-Expected-Subject", In: "header", Schema: str(), Description: "Percent-encoded subject that reviewed the rollout change. Required with a browser session. A changed operator returns 409 before mutation or replay."})
		case "changeExpiryCoverage", "assignOwnership", "claimDiscoveryFinding", "createOwner", "updateOwner", "attestOwner",
			"putProviderAccessPolicy", "consentProviderAccess", "putProviderPermissions", "endProviderWork", "changeLocalPassphrase":
			op.Parameters = append(op.Parameters,
				Parameter{Name: "X-Tenant-ID", In: "header", Schema: uuid(), Description: "Tenant that reviewed the selection. When supplied, it must match the authenticated tenant."},
				Parameter{Name: "X-Trstctl-Expected-Subject", In: "header", Schema: str(), Description: "Percent-encoded subject that reviewed the selection. A changed account returns 409 before saving the decision or replaying its receipt."},
			)
		}
		for _, pp := range r.pathParams {
			op.Parameters = append(op.Parameters, Parameter{Name: pp.name, In: "path", Required: true, Description: pp.desc, Schema: schemaForParam(pp)})
		}
		for _, q := range r.query {
			op.Parameters = append(op.Parameters, Parameter{Name: q.name, In: "query", Required: q.required, Description: q.desc, Schema: schemaForParam(q)})
		}
		if r.reqSchema != "" {
			contentType := r.reqContentType
			if contentType == "" {
				contentType = "application/json"
			}
			op.RequestBody = &RequestBody{Required: !r.reqOptional, Content: map[string]MediaType{
				contentType: {Schema: ref(r.reqSchema)},
			}}
		}
		problemContent := map[string]MediaType{"application/problem+json": {Schema: ref("Problem")}}
		if r.unavailableReason != "" {
			op.Deprecated = true
			op.XAvailability = "unavailable"
			op.XUnavailableReason = r.unavailableReason
			op.Responses["501"] = Response{Description: r.unavailableReason, Content: problemContent}
		} else {
			success := Response{Description: "success"}
			if r.resSchema != "" {
				success.Content = map[string]MediaType{"application/json": {Schema: ref(r.resSchema)}}
			}
			op.Responses[r.successCode] = success
		}
		op.Responses["4XX"] = Response{Description: "client error", Content: problemContent}
		op.Responses["5XX"] = Response{Description: "server error", Content: problemContent}
		for status, response := range r.responseOverrides {
			op.Responses[status] = response
		}
		pi[strings.ToLower(r.method)] = op
	}
	return doc
}

func secretRotationDueRunUnavailableResponse() Response {
	return Response{
		Description: "The scheduler may return a cached typed fail-stop receipt after claiming this Idempotency-Key; pre-handler or disabled-subsystem failures remain RFC 7807 problems.",
		Content: map[string]MediaType{
			"application/json":         {Schema: ref("SecretRotationDueRun")},
			"application/problem+json": {Schema: ref("Problem")},
		},
	}
}

func secretRotationUnavailableResponse() Response {
	return Response{
		Description: "Static and dynamic-lease provider rotation is unavailable until one durable worker owns every effect and compensation phase.",
		Content: map[string]MediaType{
			"application/problem+json": {Schema: ref("Problem")},
		},
	}
}

func schemaForParam(p param) *Schema {
	typ := p.typ
	if typ == "" {
		typ = "string"
	}
	return &Schema{Type: typ, Format: p.format}
}

func object(props map[string]*Schema, required ...string) *Schema {
	return &Schema{Type: "object", Properties: props, Required: required}
}

// auditActor is who made a change, as the history records it.
func auditActor() *Schema {
	return object(map[string]*Schema{"subject": str(), "roles": {Type: "array", Items: str()}})
}

func componentSchemas() map[string]*Schema {
	capabilityLicensePosture := object(map[string]*Schema{
		"tier":  {Type: "string", Enum: []string{"community", "enterprise", "provider"}},
		"state": {Type: "string", Enum: []string{"community", "active", "grace", "read_only"}},
	}, "tier", "state")
	capabilityViewStage := object(map[string]*Schema{
		"name":       {Type: "string", Enum: []string{"discover", "understand", "configure", "preview", "execute", "observe", "recover", "verify", "automate"}},
		"completion": {Type: "string", Enum: []string{"complete", "not_applicable", "intentional_api_only", "blocked", "missing"}},
		"reason":     str(),
	}, "name", "completion")
	capabilityUnavailableAction := object(map[string]*Schema{
		"operation_id": str(),
		"code":         {Type: "string", Enum: []string{"not_attached", "not_implemented", "dependency_not_configured"}},
		"detail":       str(),
	}, "operation_id", "code", "detail")
	capabilityRuntimeOperation := object(map[string]*Schema{
		"operation_id": str(),
		"state":        {Type: "string", Enum: []string{"allowed", "scoped", "denied", "unavailable"}},
		"code":         {Type: "string", Enum: []string{"not_implemented", "dependency_not_configured"}},
		"detail":       str(),
	}, "operation_id", "state")
	capabilityViewActions := object(map[string]*Schema{
		"allowed":     {Type: "array", Items: str()},
		"scoped":      {Type: "array", Items: str()},
		"denied":      {Type: "array", Items: str()},
		"unavailable": {Type: "array", Items: ref("CapabilityUnavailableAction")},
	}, "allowed", "scoped", "denied", "unavailable")
	capabilityViewItem := object(map[string]*Schema{
		"capability_id":       str(),
		"name":                str(),
		"purpose":             str(),
		"tool":                {Type: "string", Enum: []string{"discover", "certificates", "workloads_machines", "secrets", "software_trust", "operations", "platform_integrations"}},
		"classification":      {Type: "string", Enum: []string{"primary", "supporting"}},
		"console_route":       str(),
		"maturity":            {Type: "string", Enum: []string{"absent", "api_cli_only", "observe_only", "partial_workflow", "complete_vertical_slice"}},
		"release_blocking":    {Type: "boolean"},
		"edition":             {Type: "string", Enum: []string{"core", "core_with_licensed_extensions"}},
		"runtime_state":       {Type: "string", Enum: []string{"catalog_only", "unavailable", "partially_available", "available"}},
		"authorization_state": {Type: "string", Enum: []string{"catalog_only", "none", "scoped", "partial", "full"}},
		"dependency_state":    {Type: "string", Enum: []string{"none", "documented_not_runtime_verified"}},
		"dependencies":        {Type: "array", Items: str()},
		"stages":              {Type: "array", Items: ref("CapabilityViewStage")},
		"actions":             ref("CapabilityViewActions"),
	}, "capability_id", "name", "purpose", "tool", "classification", "console_route", "maturity", "release_blocking", "edition", "runtime_state", "authorization_state", "dependency_state", "dependencies", "stages", "actions")
	capabilityView := object(map[string]*Schema{
		"schema_version":          {Type: "integer"},
		"contract_schema_version": {Type: "integer"},
		"license":                 ref("CapabilityLicensePosture"),
		"enforcement_note":        str(),
		"operations":              {Type: "array", Items: ref("CapabilityRuntimeOperation")},
		"items":                   {Type: "array", Items: ref("CapabilityViewItem")},
	}, "schema_version", "contract_schema_version", "license", "enforcement_note", "operations", "items")

	expiryGrant := &Schema{Type: "string", Enum: []string{"granted", "missing", "unknown", "unavailable"}, Description: "Directory roles include both notification read and write, lack one, could not be assessed, or have no eligible recipient. No grant of authority or proof of delivery."}
	ownerExpiryResponseAccess := object(map[string]*Schema{"primary": expiryGrant, "next_backup": expiryGrant}, "primary", "next_backup")
	ownerExpiryReadiness := object(map[string]*Schema{
		"status":           {Type: "string", Enum: []string{"disabled", "review_required", "checked", "unavailable"}, Description: "Only checked reports current recipient eligibility. No message is sent. Returned on individual owner reads to editors with notification visibility."},
		"primary_eligible": {Type: "boolean"},
		"backup_eligible":  {Type: "boolean"},
	}, "status", "primary_eligible", "backup_eligible")
	owner := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "kind": {Type: "string", Enum: []string{"user", "team", "workload", "service", "vendor"}},
		"name": str(), "email": str(), "created_at": timestamp(),
		"application_id": str(), "service": str(), "business_unit": str(), "environment": str(),
		"escalation_chain":      {Type: "array", Items: str()},
		"ownership_verified_at": timestamp(), "ownership_verified_by": str(),
		"ownership_complete": {Type: "boolean"}, "ownership_attested": {Type: "boolean"},
		"ownership_current": {Type: "boolean"}, "ownership_attestation_due_at": timestamp(),
		"acceptance":             {Type: "string", Enum: []string{"accepted", "not_answered", "declined", "offboarded", "not_asked"}, Description: "Whether the responsible person accepted; returned in owner lists."},
		"expiry_readiness":       ref("OwnerExpiryReadiness"),
		"expiry_response_access": ref("OwnerExpiryResponseAccess"),
		// I2 provenance. Optional, because absent must stay distinguishable from
		// recorded-and-empty: a row that predates provenance has no origin, and
		// stamping one would read like a recorded answer.
		"ownership_source": str(), "ownership_source_ref": str(),
		"ownership_source_observed_at": str(),
	}, "id", "tenant_id", "kind", "name", "escalation_chain", "ownership_complete", "ownership_attested", "ownership_current")
	ownerReq := object(map[string]*Schema{
		"kind": {Type: "string", Enum: []string{"user", "team", "workload", "service", "vendor"}}, "name": str(), "email": str(),
		"application_id": {Type: "string", Description: "The application this owner answers for. Needed, with environment, before the owner can be confirmed with owners attest."},
		"service":        str(), "business_unit": str(),
		"environment":      {Type: "string", Description: "The environment this owner answers for, such as production. Needed, with application_id, before the owner can be confirmed with owners attest."},
		"escalation_chain": {Type: "array", Items: str()},
	}, "kind", "name")
	expiryCoverage := object(map[string]*Schema{
		"responder_id": {Type: "string", Description: "Interim responder owner ID, empty when no responder is configured. This does not assign certificates."},
		"revision":     {Type: "string", Description: "Reviewed revision. Empty before the first assignment."},
	}, "responder_id", "revision")
	expiryCoverageChange := object(map[string]*Schema{
		"action":            {Type: "string", Enum: []string{"assign", "clear"}},
		"responder_id":      {Type: "string", Description: "Attested person with an eligible backup for assign. Omit for clear."},
		"previous_revision": {Type: "string", Description: "The revision from the last read. Empty before the first assignment."},
	}, "action")
	ownershipAssignmentReq := object(map[string]*Schema{
		"owner_id": uuid(),
		"inventory_ids": {
			Type: "array", MinItems: 1, MaxItems: projections.MaxOwnershipAssignmentAssets,
			Items: &Schema{Type: "string", MinLength: 3, MaxLength: projections.MaxOwnershipAssignmentInventoryIDLength},
		},
		"reason":           {Type: "string", MinLength: 1, MaxLength: projections.MaxOwnershipAssignmentReasonLength},
		"certificate_only": {Type: "boolean", Description: "Give only the certificates to the owner. Without it, the identity that manages a claimed certificate moves along, because one certificate has one responsible person. Set it when two different owners are wanted on purpose."},
		"preview":          {Type: "boolean", Description: "Say which records the owner would get, with the identities that move along, and change nothing."},
	}, "owner_id", "inventory_ids", "reason")
	ownershipAssignmentResult := object(map[string]*Schema{
		"owner_id": uuid(),
		"assigned": {
			Type: "array", MinItems: 1, MaxItems: projections.MaxOwnershipAssignmentAssets,
			Items: &Schema{Type: "string", MinLength: 3, MaxLength: projections.MaxOwnershipAssignmentInventoryIDLength},
		},
		"also_assigned": {Type: "array", Items: str(), Description: "The identities that moved along with the selected certificates; they are in assigned as well."},
		"preview":       {Type: "boolean", Description: "True when nothing was changed; assigned says what would happen."},
		"assigned_by":   {Type: "string", MinLength: 1, MaxLength: projections.MaxOwnershipAssignmentPrincipalLength},
		"assigned_at":   timestamp(),
	}, "owner_id", "assigned", "also_assigned", "assigned_by", "assigned_at")
	roleStates := []string{"accepted", "not_answered", "declined", "nobody_to_ask", "offboarded", "not_asked"}
	ownerRolePerson := object(map[string]*Schema{
		"role": {Type: "string", Enum: []string{"owner", "backup"}}, "name": str(), "display_name": str(),
		"state": {Type: "string", Enum: roleStates, Description: "accepted; not_answered (asked, with since); declined (with reason); nobody_to_ask (see problem); offboarded (counts as not accepted); not_asked (named before anybody was asked)"},
		"since": timestamp(), "answered_at": timestamp(), "reason": str(),
		"problem":        {Type: "string", Enum: []string{"no_address", "no_account", "shared_address", "offboarded", "address_not_allowed", "cannot_answer"}},
		"repair":         {Type: "string", Enum: []string{"set_address", "invite_person", "use_personal_address", "choose_another_person", "use_allowed_address", "grant_rights"}},
		"missing_rights": {Type: "array", Items: str()},
		"mine":           {Type: "boolean", Description: "You are this person: only you can answer for the role."},
	}, "role", "name", "state")
	ownerResponsibilityObj := object(map[string]*Schema{
		"owner_id": uuid(), "state": {Type: "string", Enum: roleStates}, "assets": {Type: "integer"},
		"asset_names": {Type: "array", Items: str()},
		"mail":        {Type: "string", Enum: []string{"mail", "console_only"}, Description: "mail: requests also go by personal mail; console_only: no channel for personal mail, only the console asks"},
		"people":      {Type: "array", Items: ownerRolePerson},
	}, "owner_id", "state", "assets", "mail", "people")
	ownerRoleAnswerReq := object(map[string]*Schema{
		"role":   {Type: "string", Enum: []string{"owner", "backup"}},
		"answer": {Type: "string", Enum: []string{"accepted", "declined"}},
		"reason": {Type: "string", MaxLength: projections.MaxRoleAnswerReasonLength, Description: "Required to decline."},
	}, "answer")
	ownerRoleAnswerResult := object(map[string]*Schema{
		"owner_id": uuid(), "state": {Type: "string", Enum: roleStates}, "assets": {Type: "integer"},
		"asset_names": {Type: "array", Items: str()}, "mail": {Type: "string", Enum: []string{"mail", "console_only"}},
		"people":      {Type: "array", Items: ownerRolePerson},
		"assigned_by": str(), "told": {Type: "boolean", Description: "A decline was passed on to the person who assigned, by mail."},
	}, "owner_id", "state", "assets", "mail", "people", "told")
	ownerRoleAskReq := object(map[string]*Schema{"owner_id": uuid()})
	ownerRoleAskResult := object(map[string]*Schema{"asked": {Type: "integer"}, "owners": {Type: "integer"}}, "asked", "owners")
	ownerRoleRequestList := object(map[string]*Schema{"items": {Type: "array", Items: object(map[string]*Schema{
		"owner_id": uuid(), "owner_name": str(), "role": {Type: "string", Enum: []string{"owner", "backup"}},
		"since": timestamp(), "assigned_by": str(), "assets": {Type: "integer"}, "asset_names": {Type: "array", Items: str()},
		"other": {Type: "string", Description: "The deputy of an owner, or the owner of a deputy."},
	}, "owner_id", "owner_name", "role", "since", "assets")}}, "items")
	ownershipException := object(map[string]*Schema{
		"id": uuid(), "identity_id": uuid(), "reason": str(), "granted_by": str(),
		"granted_at": timestamp(), "expires_at": timestamp(), "revoked_by": str(),
		"revoked_at": timestamp(), "revocation_reason": str(), "active": {Type: "boolean"},
	}, "id", "identity_id", "reason", "granted_by", "granted_at", "expires_at", "active")
	ownershipExceptionReq := object(map[string]*Schema{"reason": str(), "expires_at": timestamp()}, "reason", "expires_at")
	ownershipExceptionRevokeReq := object(map[string]*Schema{"reason": str()}, "reason")

	issuer := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "kind": {Type: "string", Enum: []string{"x509_ca", "ssh_ca"}},
		"name": str(), "chain": {Type: "array", Items: str()}, "public_key": str(),
		"internal": {Type: "boolean"}, "chainless": {Type: "boolean"}, "created_at": timestamp(),
	}, "id", "kind", "name")
	issuerReq := object(map[string]*Schema{
		"kind": {Type: "string", Enum: []string{"x509_ca", "ssh_ca"}}, "name": str(),
		"chain": {Type: "array", Items: str()}, "public_key": str(), "internal": {Type: "boolean"},
	}, "kind", "name")
	protocolProfileStatus := object(map[string]*Schema{
		"profile":   {Type: "string", Enum: []string{"eval"}},
		"active":    {Type: "boolean"},
		"protocols": {Type: "array", Items: str()},
	}, "profile", "active", "protocols")
	cmpQualificationCheck := object(map[string]*Schema{
		"id": str(), "label": str(), "passed": {Type: "boolean"}, "detail": str(), "recovery": str(),
	}, "id", "label", "passed", "detail")
	cmpQualification := object(map[string]*Schema{
		"checked_at": timestamp(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"endpoint": str(), "profile": str(), "binding_mode": {Type: "string", Enum: []string{"subject-bound", "registration-authority"}},
		"client_trust_anchor_count": {Type: "integer"},
		"checks":                    {Type: "array", Items: ref("CMPQualificationCheck")},
		"preview_writes":            {Type: "array", Items: str()},
		"preview_external_effects":  {Type: "array", Items: str()},
		"preview_signer_calls":      {Type: "array", Items: str()},
		"proof":                     {Type: "array", Items: str()}, "blockers": {Type: "array", Items: str()},
	}, "checked_at", "ready", "effect_free", "endpoint", "profile", "binding_mode", "client_trust_anchor_count", "checks", "preview_writes", "preview_external_effects", "preview_signer_calls", "proof", "blockers")
	tsaQualificationCheck := object(map[string]*Schema{
		"id": str(), "label": str(), "passed": {Type: "boolean"}, "detail": str(), "recovery": str(),
	}, "id", "label", "passed", "detail")
	tsaCertificate := object(map[string]*Schema{
		"serial":      {Type: "string", Description: "Lowercase hex serial, as the CA's CRL and OCSP responder name it."},
		"state":       {Type: "string", Enum: []string{"active", "retired", "revoked", "ended"}, Description: "active: tokens are issued under it; retired: rotated out and still valid for the tokens it signed; revoked; ended: the certificate tokens would be issued under is past its end, so rotate."},
		"not_before":  timestamp(),
		"not_after":   timestamp(),
		"cert_sha256": str(),
		"cert_pem":    str(),
		"revoked_at":  timestamp(),
		"reason":      {Type: "string", Description: "RFC 5280 revocation reason name."},
	}, "serial", "state", "not_before", "not_after", "cert_sha256", "cert_pem")
	tsaCertificateList := object(map[string]*Schema{
		"items":              {Type: "array", Items: ref("TSACertificate")},
		"crl":                {Type: "string", Description: "Where the issuing CA publishes the CRL that lists revoked TSA certificates."},
		"ocsp":               {Type: "string", Description: "The issuing CA's OCSP responder for this tenant."},
		"ca_certificate_pem": {Type: "string", Description: "The certificate of the issuing CA. Who verifies timestamps trusts it."},
	}, "items", "crl", "ocsp", "ca_certificate_pem")
	tsaRotation := object(map[string]*Schema{
		"current":  ref("TSACertificate"),
		"previous": ref("TSACertificate"),
	}, "current", "previous")
	tsaRotateRequest := object(map[string]*Schema{
		"revoke_previous_reason": {Type: "string", Description: "Optional RFC 5280 reason (keyCompromise, superseded, cessationOfOperation, ...) to revoke the outgoing certificate with; omit to retire it, still valid for the timestamps it signed."},
	})
	tsaRevokeRequest := object(map[string]*Schema{
		"reason": {Type: "string", Description: "RFC 5280 revocation reason name."},
	}, "reason")
	auditTSAStatus := object(map[string]*Schema{
		"serial": str(),
		"ocsp":   {Type: "string", Format: "byte", Description: "DER OCSP response from the TSA's issuing CA."},
	}, "serial", "ocsp")
	auditValidation := object(map[string]*Schema{
		"tsa_status":  {Type: "array", Items: ref("AuditTSAStatus")},
		"captured_at": timestamp(),
	}, "tsa_status", "captured_at")
	tsaQualification := object(map[string]*Schema{
		"checked_at": timestamp(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"endpoint": str(), "policy_oid": str(),
		"checks":                   {Type: "array", Items: ref("TSAQualificationCheck")},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"preview_signer_calls":     {Type: "array", Items: str()},
		"proof":                    {Type: "array", Items: str()}, "blockers": {Type: "array", Items: str()},
	}, "checked_at", "ready", "effect_free", "endpoint", "policy_oid", "checks", "preview_writes", "preview_external_effects", "preview_signer_calls", "proof", "blockers")
	spiffeQualificationCheck := object(map[string]*Schema{
		"id": str(), "label": str(), "passed": {Type: "boolean"}, "detail": str(), "recovery": str(),
	}, "id", "label", "passed", "detail")
	spiffeHostCertificate := object(map[string]*Schema{
		"serial": str(), "not_after": timestamp(), "agent": str(), "issued_at": timestamp(),
	}, "serial", "not_after", "agent", "issued_at")
	spiffeHostEntry := object(map[string]*Schema{
		"spiffe_id": str(), "agent": str(), "agent_serving": {Type: "boolean"},
		"last_certificate": spiffeHostCertificate,
	}, "spiffe_id", "agent", "agent_serving")
	spiffeQualification := object(map[string]*Schema{
		"checked_at": timestamp(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"trust_domain": str(), "socket_uri": str(), "transport": {Type: "string", Enum: []string{"unix"}}, "socket_mode": str(),
		"registration_entry_count": {Type: "integer"}, "local_socket_deprecated": {Type: "boolean"}, "local_workloads_served": {Type: "boolean", Description: "A85: whether this control-plane socket still issues SVIDs to local workloads (protocols.spiffe.serve_local_workloads). False means it serves bundles and JWT validation only; workloads fetch from their host agent's socket."}, "hybrid_svids": {Type: "boolean", Description: "Whether this socket returns a classical plus ML-DSA-65 SVID pair. Stock go-spiffe v2.8.1 requires false."},
		"supported_operations":     {Type: "array", Items: str()},
		"host_agents_serving":      {Type: "integer", Description: "Host agents that serve registration entries and answer workloads now."},
		"host_entries":             {Type: "array", Items: spiffeHostEntry, Description: "Entries that host agents deliver, each with the newest certificate fetched for it since the control plane started."},
		"checks":                   {Type: "array", Items: ref("SPIFFEQualificationCheck")},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"preview_signer_calls":     {Type: "array", Items: str()},
		"proof":                    {Type: "array", Items: str()}, "blockers": {Type: "array", Items: str()},
		"client_boundary": str(),
	}, "checked_at", "ready", "effect_free", "trust_domain", "socket_uri", "transport", "socket_mode", "registration_entry_count", "local_socket_deprecated", "local_workloads_served", "hybrid_svids", "supported_operations", "host_agents_serving", "host_entries", "checks", "preview_writes", "preview_external_effects", "preview_signer_calls", "proof", "blockers", "client_boundary")

	caSpec := object(map[string]*Schema{
		"common_name":           str(),
		"organization":          {Type: "string", Description: "The organization name in the CA certificate's subject; none when empty."},
		"permitted_dns_domains": {Type: "array", Items: str()},
		"max_path_len":          {Type: "integer"},
		"extended_key_usages":   {Type: "array", Items: str()},
		"ttl_seconds":           {Type: "integer"},
		"signature_algorithm":   str(),
	}, "common_name")
	caCeremonyStartReq := object(map[string]*Schema{
		"find_existing_root": {Type: "boolean"},
		"operation":          {Type: "string", Enum: []string{"create_root", "import_offline_root", "import_existing_ca", "prepare_existing_ca", "create_intermediate", "create_offline_intermediate", "issue_intermediate_csr", "rekey_ca", "cross_sign_ca", "import_offline_cross_sign", "rekey_offline_root", "release_managed_ca_leaf", "revoke_ca", "import_ca_key", "grant_upstream_standing_approval", "publish_last_crl"}},
		"parent_id":          uuid(), "authority_id": uuid(), "csr_pem": str(), "certificate_pem": str(),
		"dependent_id": uuid(), "expected_certificate_sha256": str(), "risk_accepted": {Type: "boolean"},
		"target_certificate_pem": str(), "cross_certificate_pem": str(), "reverse_cross_certificate_pem": str(),
		"reason": str(), "signer_handle": str(), "threshold": {Type: "integer"}, "spec": ref("CASpec"),
		"principal":         {Type: "string", Description: "grant_upstream_standing_approval (OD-8): the SPIRE server's token subject the approval is for"},
		"trust_domain":      {Type: "string", Description: "grant_upstream_standing_approval: the SPIFFE trust domain every CA it signs must name (its URI SAN spiffe://<trust_domain>)"},
		"valid_for_seconds": {Type: "integer", Description: "grant_upstream_standing_approval: how long the approval lasts, at most 90 days"},
	}, "operation", "threshold")
	caStandingApproval := object(map[string]*Schema{
		"id": uuid(), "ca_id": uuid(), "principal": str(), "trust_domain": str(), "spec": ref("CASpec"),
		"ceremony_id": uuid(), "granted_by": str(), "granted_at": timestamp(), "expires_at": timestamp(),
		"status":     {Type: "string", Enum: []string{"active", "expired", "revoked"}},
		"revoked_at": timestamp(), "revoked_by": str(), "revoke_reason": str(),
		"signings":       {Type: "integer", Description: "How many CA CSRs were signed under the approval; each is in the audit trail."},
		"last_signed_at": timestamp(),
	}, "id", "ca_id", "principal", "trust_domain", "spec", "ceremony_id", "granted_by", "granted_at", "expires_at", "status", "signings")
	caSignedIntermediate := object(map[string]*Schema{
		"certificate_id": uuid(), "serial": str(), "subject": str(), "fingerprint": str(),
		"status":    {Type: "string", Enum: []string{"active", "ended", "revoked"}},
		"signed_at": timestamp(), "not_before": timestamp(), "not_after": timestamp(),
		"max_path_len":          {Type: "integer", Description: "How many CA levels may follow this certificate; -1 says it states no limit."},
		"permitted_dns_domains": {Type: "array", Items: str()}, "excluded_dns_domains": {Type: "array", Items: str()},
		"permitted_uri_domains": {Type: "array", Items: str()},
		"ceremony_id":           str(), "ceremony_opened_by": str(), "ceremony_approved_by": {Type: "array", Items: str()},
		"standing_approval_id": str(), "standing_approval_principal": str(),
		"revoked_at": timestamp(), "revocation_reason": str(),
		"certificate_pem": str(),
	}, "certificate_id", "serial", "subject", "fingerprint", "status", "signed_at", "not_before", "not_after", "max_path_len",
		"permitted_dns_domains", "excluded_dns_domains", "permitted_uri_domains", "ceremony_id", "ceremony_opened_by",
		"ceremony_approved_by", "certificate_pem")
	caSignedIntermediateBefore := object(map[string]*Schema{
		"count":         {Type: "integer", Description: "CA certificates signed before trstctl kept the certificate; they are not on the list and cannot be revoked here."},
		"oldest_serial": str(), "oldest_signed_at": timestamp(),
		"complete_since": {Type: "string", Format: "date-time", Description: "The date of the newest of them. Every CA certificate signed after it is on the list."},
	}, "count")
	caSignedIntermediateList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("CASignedIntermediate")}, "next_cursor": str(),
		"before": ref("CASignedIntermediatesBefore"),
	}, "items", "next_cursor", "before")
	caStandingApprovalGrantReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "principal": str(), "trust_domain": str(), "valid_for_seconds": {Type: "integer"}, "spec": ref("CASpec"),
	}, "ceremony_id", "principal", "trust_domain", "valid_for_seconds", "spec")
	caStandingApprovalRevokeReq := object(map[string]*Schema{"reason": str()}, "reason")
	caCeremony := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "purpose": str(), "threshold": {Type: "integer"},
		"status":             {Type: "string", Description: "pending until the operation the ceremony authorizes has run, also once enough custodians approved it (quorum_met)."},
		"notice":             {Type: "string", Description: "Present while the ceremony waits and the workspace knows too few people who can approve it. Somebody who has never signed in is not known yet."},
		"quorum_met":         {Type: "boolean", Description: "The ceremony has every approval it needs. A pending one waits for someone to run the operation it authorizes, such as creating the root; a completed one records that its quorum was met. A cancelled one is never met."},
		"approvals":          {Type: "integer", Description: "Credit toward the approval threshold. A single-operator approval can satisfy the entire threshold."},
		"recorded_approvals": {Type: "integer", Description: "Number of custodian approval records backed by events. Each record counts once, including a single-operator approval."},
		"sole_operator":      {Type: "boolean", Description: "True when an explicit single-operator approval was recorded for this ceremony."},
		"opener":             str(), "created_at": timestamp(),
		"closed_at": timestamp(), "closed_by": str(), "close_reason": str(),
		"release_review": ref("CAReleaseCeremonyReview"),
		"review": object(map[string]*Schema{
			"operation": str(), "common_name": str(), "authority": str(), "parent": str(), "key_algorithm": str(),
			"ttl_seconds": {Type: "integer"}, "permitted_dns_domains": {Type: "array", Items: str()},
			"max_path_len": {Type: "integer", Description: "Levels of authority allowed below it. -1 is no limit."}, "extended_key_usages": {Type: "array", Items: str()},
			"other_permitted_names": {Type: "array", Items: str()}, "excluded_names": {Type: "array", Items: str()},
			"organization": str(), "approved_request": ref("CACeremonyStartRequest"),
			"certificate_sha256": str(), "public_key_sha256": str(), "not_after": timestamp(),
			"outside_key": {Type: "boolean", Description: "The certificate to be signed holds a key that none of the organization's authorities signs with."},
			"principal":   str(), "trust_domain": str(), "valid_for_seconds": {Type: "integer"},
			"reason": {Type: "string", Description: "The words of the person who opened the ceremony. Everything else is read from what the approval covers."},
		}, "operation", "permitted_dns_domains", "extended_key_usages", "other_permitted_names", "excluded_names"),
	}, "id", "tenant_id", "purpose", "threshold", "status", "approvals", "quorum_met", "created_at")
	caReleaseReview := object(map[string]*Schema{
		"key_id": uuid(), "certificate_id": uuid(), "source_event_id": str(),
		"source_sequence": {Type: "integer"}, "serial": str(), "certificate_sha256": str(),
		"revocation_event_id": str(), "revocation_sequence": {Type: "integer"},
		"subject": str(), "not_after": timestamp(), "reason": str(), "risk_accepted": {Type: "boolean"},
	}, "key_id", "certificate_id", "source_event_id", "source_sequence", "serial", "certificate_sha256", "reason", "risk_accepted")
	caCeremonyCancelReq := object(map[string]*Schema{"reason": str()}, "reason")
	caCeremonyPlanAuthority := object(map[string]*Schema{
		"id": uuid(), "common_name": str(), "kind": str(), "status": str(),
	}, "id", "common_name", "kind", "status")
	caCeremonyPlanPreview := object(map[string]*Schema{
		"root_review_key":          str(),
		"existing_root_ceremony":   object(map[string]*Schema{"id": str(), "purpose": str(), "authority_id": str()}, "id", "purpose"),
		"capability":               {Type: "string", Enum: []string{"F48"}},
		"operation":                caCeremonyStartReq.Properties["operation"],
		"ready":                    {Type: "boolean"},
		"request_fingerprint":      str(),
		"approval_threshold":       {Type: "integer"},
		"required_permission":      str(),
		"normalized_spec":          ref("CASpec"),
		"parent":                   ref("CACeremonyPlanAuthority"),
		"authority":                ref("CACeremonyPlanAuthority"),
		"release_review":           ref("CAReleaseCeremonyReview"),
		"changes":                  {Type: "array", Items: str()},
		"risks":                    {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"sensitive_inputs":         {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
	}, "capability", "operation", "ready", "request_fingerprint", "approval_threshold", "required_permission", "normalized_spec", "changes", "risks", "verification_steps", "sensitive_inputs", "preview_writes", "preview_external_effects")
	caCreateRootReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "spec": ref("CASpec"),
	}, "ceremony_id", "spec")
	oauthProviderActionReq := object(map[string]*Schema{"reason": str()})
	cloudKeyReplaceReq := object(map[string]*Schema{
		"provider": {Type: "string", Description: "The tenant dynamic-secret provider's ID: an aws-sts provider, or its legacy aws-iam name."},
		"role":     {Type: "string", Description: "One of the provider's allowed roles."},
		"reason":   str(),
	}, "provider", "role")
	cloudKeyActionResult := object(map[string]*Schema{
		"request_id": uuid(), "finding_id": uuid(),
		"action":        {Type: "string", Enum: []string{"deactivate_key"}},
		"provider":      {Type: "string", Enum: []string{"aws-iam"}},
		"user":          str(),
		"access_key_id": str(),
		"replacement":   {Type: "string", Description: "dynamic-secret:<provider>/<role>, the evidence the finding records."},
		"status":        {Type: "string", Enum: []string{"queued"}},
	}, "request_id", "finding_id", "action", "provider", "user", "access_key_id", "replacement", "status")
	findingAnnotationReq := object(map[string]*Schema{"reason": str()})
	findingAnnotationResult := object(map[string]*Schema{
		"request_id": uuid(), "finding_id": uuid(),
		"provider": {Type: "string", Enum: []string{"slack", "jira", "github", "gitlab", "registry"}},
		"object":   {Type: "object", AdditionalProperties: str()},
		"status":   {Type: "string", Enum: []string{"queued"}},
	}, "request_id", "finding_id", "provider", "object", "status")
	oauthProviderActionResult := object(map[string]*Schema{
		"request_id": uuid(), "finding_id": uuid(),
		"action":   {Type: "string", Enum: []string{"revoke_grant", "block_app", "unblock_app"}},
		"provider": {Type: "string", Enum: []string{"okta", "microsoft", "google"}},
		"app_id":   str(), "principal": str(),
		"status": {Type: "string", Enum: []string{"queued"}},
	}, "request_id", "finding_id", "action", "provider", "app_id", "status")
	distrustedRootRemovalReq := object(map[string]*Schema{
		"fingerprint": {Type: "string", Description: "The finding's certificate SHA-256 fingerprint, as reviewed."},
		"anchor_path": {Type: "string", Description: "The trust-store file the finding names, as reviewed."},
		"reason":      str(),
	}, "fingerprint", "anchor_path")
	caImportOfflineRootReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(), "spec": ref("CASpec"),
		"possession_signature": {Type: "string", Description: "Optional. The offline root's signature, base64, over the bytes \"trstctl offline root proof of possession v1\", a zero byte, then ceremony_id: ECDSA or RSA (PKCS #1 v1.5) over SHA-256 of those bytes, Ed25519 over the bytes, ML-DSA over their SHA-256 digest. Without it the import records possession_proof not_proven."},
	}, "ceremony_id", "certificate_pem", "spec")
	caImportExistingReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(), "signer_handle": str(), "parent_id": uuid(), "spec": ref("CASpec"),
	}, "ceremony_id", "certificate_pem", "signer_handle", "spec")
	caPrepareExistingImportCSRReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(), "parent_id": uuid(), "spec": ref("CASpec"),
	}, "ceremony_id", "certificate_pem", "spec")
	caExistingImportCSR := object(map[string]*Schema{
		"ceremony_id": uuid(), "parent_id": uuid(), "issuer_sha256": str(), "csr_pem": str(), "signer_handle": str(),
	}, "ceremony_id", "issuer_sha256", "csr_pem", "signer_handle")
	caCreateIntermediateReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "parent_id": uuid(), "spec": ref("CASpec"),
	}, "ceremony_id", "parent_id", "spec")
	caCreateOfflineIntermediateCSRReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "spec": ref("CASpec"),
	}, "ceremony_id", "spec")
	caImportOfflineIntermediateReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(), "spec": ref("CASpec"),
	}, "ceremony_id", "certificate_pem", "spec")
	caIssueIntermediateReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "csr_pem": str(), "spec": ref("CASpec"),
	}, "ceremony_id", "csr_pem", "spec")
	caAuthorityRotationReq := object(map[string]*Schema{
		"successor_id": uuid(), "reason": str(),
	}, "successor_id")
	caAuthorityRekeyReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "ttl_seconds": {Type: "integer"}, "reason": str(),
	}, "ceremony_id")
	caKeyImportOfferReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(), "parent_id": uuid(), "spec": ref("CASpec"),
	}, "ceremony_id", "certificate_pem", "spec")
	caKeyImportOffer := object(map[string]*Schema{
		"ceremony_id": uuid(), "tenant_id": uuid(), "operation_id": uuid(),
		"version":               {Type: "integer", Description: "Authenticated import offer version. Current offers carry 2. Historical HTTP retry responses can omit the v2 fields."},
		"suite":                 {Type: "string", Description: "The authenticated v2 profile uses HPKE base mode with ML-KEM-768/P-256, HKDF-SHA-256 and AES-256-GCM."},
		"public_key":            {Type: "string", Format: "byte", Description: "The signer's one-time HPKE recipient public key, bound by the signature."},
		"expected_public_key":   {Type: "string", Format: "byte", Description: "The approved certificate's PKIX public key. The imported private key must match it."},
		"signer_handle":         str(),
		"allowed_purposes":      {Type: "array", Items: &Schema{Type: "integer"}, Description: "Signed signer protocol purpose identifiers. Current CA import permits only CA_SIGN (1)."},
		"allowed_hashes":        {Type: "array", Items: &Schema{Type: "integer"}, Description: "Signed signer protocol hash restrictions. The CA import's empty set keeps its current hash policy."},
		"require_authorization": {Type: "boolean", Description: "Signed dual-control requirement. True for CA private-key import."},
		"issued_at_unix":        {Type: "integer", Format: "int64", Description: "Issue time as Unix seconds."},
		"expires_at_unix":       {Type: "integer", Format: "int64", Description: "Exclusive expiry as Unix seconds."},
		"signer_public_key":     {Type: "string", Format: "byte", Description: "The offer identity's public PKIX key. Verify it against a fingerprint obtained separately from the signer host."},
		"signature":             {Type: "string", Format: "byte", Description: "ASN.1 ECDSA P-256 signature over the authenticated offer transcript."},
	}, "ceremony_id", "tenant_id", "operation_id", "suite", "public_key", "expected_public_key", "signer_handle")
	caImportKeyReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(), "parent_id": uuid(), "spec": ref("CASpec"),
		"sealed_key_v2": {Type: "string", Format: "byte", Description: "PKCS#8 private key sealed with the upgraded wrap-key CLI after authenticating the signer offer. Required for v2 import."},
	}, "ceremony_id", "certificate_pem", "spec", "sealed_key_v2")
	caRevocationReasons := []string{"key_compromise", "ca_compromise", "affiliation_changed", "superseded", "cessation_of_operation", "privilege_withdrawn"}
	caAuthorityRevokeReq := object(map[string]*Schema{
		"ceremony_id": uuid(),
		"reason":      {Type: "string", Enum: caRevocationReasons, Description: "The revocation reason the revoke_ca ceremony approved."},
	}, "ceremony_id", "reason")
	caCrossSignReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(),
	}, "ceremony_id", "certificate_pem")
	caOfflineCrossSignImportReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "target_certificate_pem": str(), "cross_certificate_pem": str(),
	}, "ceremony_id", "target_certificate_pem", "cross_certificate_pem")
	caOfflineRootRekeyReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "successor_certificate_pem": str(), "new_signed_by_previous_pem": str(),
		"previous_signed_by_new_pem": str(), "reason": str(), "spec": ref("CASpec"),
	}, "ceremony_id", "successor_certificate_pem", "new_signed_by_previous_pem", "previous_signed_by_new_pem", "reason", "spec")
	caIntermediateCSR := object(map[string]*Schema{
		"ceremony_id": uuid(), "parent_id": uuid(), "csr_pem": str(), "signer_handle": str(),
	}, "ceremony_id", "parent_id", "csr_pem", "signer_handle")
	// The CA calendar's read surface (H5). The band is computed at read time from
	// not_after, so it is a judgment about now rather than a stored value that
	// would be wrong tomorrow. An authority with no recorded expiry carries no
	// horizon at all rather than a fabricated one.
	// The agent job ledger's operations surface (A1). Counts and one age, never
	// tenant identifiers or payloads: an operator must be able to see the fabric
	// is moving without being handed anyone's data to see it.
	agentJobQueue := object(map[string]*Schema{
		"kind": str(), "enabled": {Type: "boolean"},
		"pending": {Type: "integer"}, "claimed": {Type: "integer"},
		"oldest_unclaimed_seconds": {Type: "integer"},
	}, "kind", "enabled", "pending", "claimed")
	// A3: credential-custody health. Counts and one age; no tenant, agent,
	// reference name or value appears anywhere in this shape.
	// F1: AD CS template posture. Verdict first, directory attributes as
	// supporting detail — what an operator needs is "which templates can be
	// used to become someone else", not a template list.
	adcsTemplateFinding := object(map[string]*Schema{
		"id":          str(),
		"severity":    {Type: "string", Enum: []string{"medium", "high", "critical"}},
		"summary":     str(),
		"remediation": str(),
		"published":   {Type: "boolean"},
		// F3: the attributes and values that produced the finding, so an
		// operator can check it against the template's own property page.
		"evidence": {Type: "array", Items: ref("ADCSFindingEvidence")},
	}, "id", "severity", "summary", "remediation")
	adcsFindingEvidence := object(map[string]*Schema{
		"attribute": str(), "observed": str(),
	}, "attribute", "observed")
	adcsTemplate := object(map[string]*Schema{
		"domain": str(), "template": str(), "display_name": str(),
		"schema_version":        {Type: "integer"},
		"published_by":          {Type: "array", Items: str()},
		"enrollment_principals": {Type: "array", Items: str()},
		"enrollment_membership": ref("ADCSEnrollmentMembership"),
		// Empty severity means no findings, which is a real state; the console
		// renders it clean rather than unknown.
		"worst_severity": {Type: "string", Enum: []string{"", "medium", "high", "critical"}},
		"findings":       {Type: "array", Items: ref("ADCSTemplateFinding")},
		"observed_by":    str(), "observed_at": timestamp(),
	}, "domain", "template", "published_by", "worst_severity", "findings", "observed_at")
	adcsEnrollmentEndpoint := object(map[string]*Schema{
		"source": adcsEndpointProbeSourceSchema(), "not_checked_reason": {Type: "string", Enum: []string{"deadline_or_cancellation"}},
		"kind":                {Type: "string", Enum: []string{"web_enrollment", "ndes", "ndes_admin"}},
		"url":                 str(),
		"state":               {Type: "string", Enum: []string{"anonymous_access", "authentication_required", "redirected", "not_found", "unreachable", "reachable_other", "not_checked"}},
		"http_status":         {Type: "integer"},
		"authentication":      {Type: "array", Items: str()},
		"tls_verified":        {Type: "boolean"},
		"extended_protection": {Type: "string", Enum: []string{"enabled", "disabled", "unobserved"}},
	}, "kind", "url", "state", "authentication", "tls_verified", "extended_protection")
	adcsEnrollmentService := object(map[string]*Schema{
		"endpoint_probe": ref("ADCSEndpointProbeCoverage"),
		"domain":         str(), "service": str(), "dns_name": str(),
		"enrollment_web_services":  {Type: "array", Items: str()},
		"endpoints":                {Type: "array", Items: ref("ADCSEnrollmentEndpoint")},
		"agent_restriction_state":  {Type: "string", Enum: []string{"enabled", "disabled", "unobserved"}},
		"agent_restriction_source": str(),
		"worst_severity":           {Type: "string", Enum: []string{"", "medium", "high", "critical"}},
		"findings":                 {Type: "array", Items: ref("ADCSTemplateFinding")},
		"observed_by":              str(), "observed_at": timestamp(),
	}, "domain", "service", "enrollment_web_services", "endpoints", "agent_restriction_state", "agent_restriction_source", "worst_severity", "findings", "observed_by", "observed_at")
	adcsObservedTemplate := object(map[string]*Schema{
		"enrollment_acl": ref("ADCSEnrollmentACL"), "enrollment_membership": ref("ADCSEnrollmentMembership"),
		"name": str(), "display_name": str(), "oid": str(), "schema_version": {Type: "integer"},
		"enrollee_supplies_subject": {Type: "boolean"}, "enrollee_supplies_san": {Type: "boolean"},
		"requires_manager_approval": {Type: "boolean"}, "exportable_key": {Type: "boolean"},
		"ekus": {Type: "array", Items: str()}, "enrollment_principals": {Type: "array", Items: str()},
		"published_by": {Type: "array", Items: str()},
	}, "name", "enrollee_supplies_subject", "enrollee_supplies_san", "requires_manager_approval", "exportable_key")
	adcsAgentRestrictions := object(map[string]*Schema{
		"state": {Type: "string", Enum: []string{"enabled", "disabled", "unobserved"}}, "source": str(),
	}, "state", "source")
	adcsObservedService := object(map[string]*Schema{
		"endpoint_probe": ref("ADCSEndpointProbeCoverage"),
		"name":           str(), "dns_name": str(), "templates": {Type: "array", Items: str()},
		"enrollment_web_services": {Type: "array", Items: str()},
		"endpoints":               {Type: "array", Items: ref("ADCSEnrollmentEndpoint")},
		"agent_restrictions":      ref("ADCSAgentRestrictions"),
	}, "name", "agent_restrictions")
	adcsRuleFinding := object(map[string]*Schema{
		"template": str(), "resource_kind": {Type: "string", Enum: []string{"template", "enrollment_service"}},
		"resource": str(), "id": str(),
		"severity": {Type: "string", Enum: []string{"medium", "high", "critical"}},
		"summary":  str(), "remediation": str(), "published": {Type: "boolean"},
		"evidence": {Type: "array", Items: ref("ADCSFindingEvidence")},
	}, "template", "resource_kind", "resource", "id", "severity", "summary", "remediation", "published")
	adcsAuditReference := object(map[string]*Schema{
		"event_id": str(), "event_type": str(), "sequence": {Type: "integer"},
		"digest": str(), "observed_at": timestamp(),
	}, "event_id", "event_type", "sequence", "digest", "observed_at")
	adcsObservedInventory := object(map[string]*Schema{
		"endpoint_probe_page": ref("ADCSEndpointProbePage"),
		"templates":           {Type: "array", Items: ref("ADCSObservedTemplate")},
		"enrollment_services": {Type: "array", Items: ref("ADCSObservedService")},
	}, "templates", "enrollment_services")
	adcsComplianceObservation := object(map[string]*Schema{
		"reference": ref("ADCSAuditReference"), "run_id": str(), "source_id": str(), "domain": str(),
		"agent_id": str(), "agent_name": str(), "directory_verified": {Type: "boolean"},
		"inventory": ref("ADCSObservedInventory"), "findings": {Type: "array", Items: ref("ADCSRuleFinding")},
	}, "reference", "run_id", "source_id", "domain", "agent_id", "agent_name", "directory_verified", "inventory", "findings")
	adcsComplianceDrift := object(map[string]*Schema{
		"reference": ref("ADCSAuditReference"), "run_id": str(), "source_id": str(), "domain": str(),
		"agent_id": str(), "observed_by": str(), "direction": {Type: "string", Enum: []string{"worse", "better", "neutral"}},
		"worsened": {Type: "boolean"}, "changes": {Type: "array", Items: ref("ADCSTemplateDriftChange")},
		"lifecycle": {Type: "array", Items: ref("ADCSTemplateLifecycleChange")},
	}, "reference", "run_id", "source_id", "domain", "agent_id", "observed_by", "direction", "worsened", "changes", "lifecycle")
	adcsComplianceEvidence := object(map[string]*Schema{
		"observations": {Type: "array", Items: ref("ADCSComplianceObservation")},
		"drift":        {Type: "array", Items: ref("ADCSComplianceDrift")},
	}, "observations", "drift")
	adcsInventorySource := object(map[string]*Schema{
		"source_id": uuid(), "name": str(), "schedule_id": uuid(),
		"schedule_enabled": {Type: "boolean"}, "monitoring_interval_seconds": {Type: "integer"},
		"last_run_id":     uuid(),
		"last_run_status": {Type: "string", Enum: []string{"pending", "running", "succeeded", "failed"}},
		"last_run_error":  str(), "last_run_created_at": timestamp(), "last_run_completed_at": timestamp(),
	}, "source_id", "name", "schedule_enabled", "last_run_status")
	adcsPosture := object(map[string]*Schema{
		"enrollment_service_limit_reached": {Type: "boolean", Description: "True when the bounded service view reaches 500 rows; additional services may exist."},
		// observed distinguishes "no AD CS estate" from "nobody has looked",
		// which are opposite facts an empty list cannot tell apart.
		"observed":            {Type: "boolean"},
		"sources":             {Type: "array", Items: ref("ADCSInventorySource")},
		"templates":           {Type: "array", Items: ref("ADCSTemplate")},
		"enrollment_services": {Type: "array", Items: ref("ADCSEnrollmentService")},
		"critical":            {Type: "integer"}, "high": {Type: "integer"}, "medium": {Type: "integer"},
		"guidance": str(),
	}, "observed", "templates", "enrollment_services", "critical", "high", "medium", "guidance")
	adcsTemplateDriftChange := object(map[string]*Schema{
		"template": str(), "direction": {Type: "string", Enum: []string{"worse", "better", "neutral"}},
		"change": str(), "attribute": str(), "before": str(), "after": str(),
	}, "template", "direction", "change")
	adcsTemplateLifecycleChange := object(map[string]*Schema{
		"template": str(), "lifecycle": {Type: "string", Enum: []string{"added", "removed"}},
		"was_dangerous": {Type: "boolean"}, "now_dangerous": {Type: "boolean"},
	}, "template", "lifecycle")
	adcsTemplateDrift := object(map[string]*Schema{
		"id": uuid(), "run_id": uuid(), "source_id": uuid(), "domain": str(),
		"agent_id": uuid(), "observed_by": str(), "observed_at": timestamp(),
		"direction": {Type: "string", Enum: []string{"worse", "better", "neutral"}},
		"worsened":  {Type: "boolean"},
		"changes":   {Type: "array", Items: ref("ADCSTemplateDriftChange")},
		"lifecycle": {Type: "array", Items: ref("ADCSTemplateLifecycleChange")},
	}, "id", "run_id", "source_id", "domain", "agent_id", "observed_by", "observed_at", "direction", "worsened", "changes", "lifecycle")
	adcsDriftHistory := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("ADCSTemplateDrift")},
	}, "items")
	agentJobRedemptions := object(map[string]*Schema{
		"live":                {Type: "integer"},
		"total":               {Type: "integer"},
		"oldest_live_seconds": {Type: "integer"},
	}, "live", "total")
	// A1: signed receipt health. Counts and one closed-set refusal reason — the
	// statement and signature themselves stay in the ledger, not on a summary.
	agentJobReceipts := object(map[string]*Schema{
		"verified":             {Type: "integer"},
		"rejected":             {Type: "integer"},
		"last_rejected_reason": str(),
		"last_rejected_at":     timestamp(),
	}, "verified", "rejected")
	agentJobPosture := object(map[string]*Schema{
		"served":          {Type: "boolean"},
		"claimable_kinds": {Type: "array", Items: str()},
		"generated_at":    timestamp(),
		"queues":          {Type: "array", Items: ref("AgentJobQueue")},
		"redemptions":     ref("AgentJobRedemptions"),
		"receipts":        ref("AgentJobReceipts"),
	}, "served", "claimable_kinds", "generated_at", "queues", "redemptions", "receipts")
	// The ACME external account binding operator surface (B4). No field here
	// carries the HMAC key in any form — the credential's secret stays byte-backed
	// in locked memory where configuration put it (AN-8).
	acmeEABCredential := object(map[string]*Schema{
		"key_id":               str(),
		"state":                {Type: "string", Enum: []string{"active", "disabled", "expired", "exhausted", "unavailable"}},
		"reason":               str(),
		"allowed_identifiers":  {Type: "array", Items: str()},
		"max_orders":           {Type: "integer"},
		"not_after":            timestamp(),
		"accounts_bound":       {Type: "integer"},
		"orders_created":       {Type: "integer"},
		"orders_denied":        {Type: "integer"},
		"disabled_in_config":   {Type: "boolean"},
		"disabled_by_operator": {Type: "boolean"},
		"last_used_at":         timestamp(),
		"profile":              str(),
		"hmac_key_ref":         str(),
	}, "key_id", "state", "accounts_bound", "orders_created", "orders_denied", "disabled_in_config", "disabled_by_operator")
	// A53: the served policy replaces scope, quota, window and profile. A50/A54:
	// rotation takes a secret-store reference; the key is never in a request or
	// a response.
	acmeEABPolicyUpdate := object(map[string]*Schema{
		"allowed_identifiers": {Type: "array", Items: str()},
		"max_orders":          {Type: "integer"},
		"not_after":           timestamp(),
		"profile":             str(),
	})
	acmeEABRotationRequest := object(map[string]*Schema{
		"successor_key_id": str(),
		"hmac_key_ref":     str(),
	}, "successor_key_id", "hmac_key_ref")
	// The ACME admin surface (A52). No key material in any field; an account
	// is named by its public account-key thumbprint.
	acmeAccount := object(map[string]*Schema{
		"id": str(), "status": {Type: "string", Enum: []string{"valid", "deactivated"}},
		"contact": {Type: "array", Items: str()}, "eab_key_id": str(),
		"orders": {Type: "integer"}, "certificates": {Type: "integer"},
	}, "id", "status", "orders", "certificates")
	acmeAccountList := object(map[string]*Schema{
		"served": {Type: "boolean"}, "generated_at": timestamp(),
		"items": {Type: "array", Items: ref("ACMEAccount")},
	}, "served", "generated_at", "items")
	acmeChallenge := object(map[string]*Schema{
		"id": str(), "type": str(), "status": str(),
	}, "id", "type", "status")
	acmeAuthorization := object(map[string]*Schema{
		"id": str(), "domain": str(), "status": str(),
		"challenges": {Type: "array", Items: ref("ACMEChallenge")}, "created_at": timestamp(),
	}, "id", "domain", "status", "challenges", "created_at")
	acmeOrder := object(map[string]*Schema{
		"id": str(), "account_id": str(), "status": str(),
		"identifiers": {Type: "array", Items: str()}, "profile": str(), "auth_mode": str(), "replaces": str(),
		"certificate_id": str(), "certificate_serial": str(), "certificate_fingerprint": str(),
		"certificate_record_id": str(), "revoked": {Type: "boolean"},
		"authorizations": {Type: "array", Items: ref("ACMEAuthorization")}, "created_at": timestamp(),
	}, "id", "account_id", "status", "identifiers", "revoked", "authorizations", "created_at")
	acmeOrderList := object(map[string]*Schema{
		"served": {Type: "boolean"}, "account_id": str(), "generated_at": timestamp(),
		"items": {Type: "array", Items: ref("ACMEOrder")},
	}, "served", "generated_at", "items")
	acmeEABPosture := object(map[string]*Schema{
		"served": {Type: "boolean"}, "required": {Type: "boolean"},
		"generated_at": timestamp(),
		"items":        {Type: "array", Items: ref("ACMEEABCredential")},
	}, "served", "required", "generated_at", "items")
	acmeOperatorAction := object(map[string]*Schema{
		"kind":  {Type: "string", Enum: []string{"activate_eval_profile", "connect_acme_client", "repair_prerequisites", "repair_startup_configuration"}},
		"label": str(), "detail": str(), "method": str(), "path": str(),
	}, "kind", "label", "detail")
	acmeDomainValidationActivity := object(map[string]*Schema{
		"order_id": str(), "domain": str(),
		"order_status":         {Type: "string", Enum: []string{"pending", "ready", "processing", "valid"}},
		"authorization_status": {Type: "string", Enum: []string{"pending", "valid"}},
		"challenge_methods":    {Type: "array", Items: &Schema{Type: "string", Enum: []string{"http-01", "dns-01", "tls-alpn-01", "device-attest-01"}}},
		"validated_method":     {Type: "string", Enum: []string{"http-01", "dns-01", "tls-alpn-01", "device-attest-01"}},
		"validation_skipped":   {Type: "boolean"},
		"created_at":           timestamp(),
	}, "order_id", "domain", "order_status", "authorization_status", "challenge_methods", "validation_skipped", "created_at")
	acmeOperatorPlan := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "served": {Type: "boolean"}, "tenant_bound": {Type: "boolean"},
		"directory_path":             {Type: "string", Enum: []string{"/directory"}},
		"challenge_methods":          {Type: "array", Items: &Schema{Type: "string", Enum: []string{"http-01", "dns-01", "tls-alpn-01"}}},
		"private_network_validation": {Type: "boolean"},
		"eab_required":               {Type: "boolean"}, "eab_configured": {Type: "integer"}, "eab_active": {Type: "integer"},
		"dns01_provider_configs": {Type: "integer"}, "issuing_profile": str(),
		"issuing_profile_auth_mode": {Type: "string", Enum: []string{"public_trust", "trust_authenticated"}},
		"issuing_profile_ready":     {Type: "boolean"},
		"activation_mode":           {Type: "string", Enum: []string{"startup_configuration", "eval_profile_event"}},
		"activation_required":       {Type: "boolean"}, "activation_available": {Type: "boolean"},
		"next_action": ref("ACMEOperatorAction"),
		"blockers":    {Type: "array", Items: str()}, "warnings": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()},
		"validation_activity": {Type: "array", Items: ref("ACMEDomainValidationActivity")},
		"generated_at":        timestamp(),
	}, "ready", "served", "tenant_bound", "directory_path", "challenge_methods", "private_network_validation", "eab_required", "eab_configured", "eab_active",
		"dns01_provider_configs", "issuing_profile", "issuing_profile_auth_mode", "issuing_profile_ready", "activation_mode", "activation_required", "activation_available",
		"next_action", "blockers", "warnings", "recovery_steps", "preview_writes", "preview_external_effects", "validation_activity", "generated_at")
	caAuthorityHorizon := object(map[string]*Schema{
		"band_months": {Type: "integer"}, "months_remaining": {Type: "integer"},
		"severity":            {Type: "string", Enum: []string{"low", "informational", "warning", "critical"}},
		"renew_by":            timestamp(),
		"validity_compressed": {Type: "boolean"},
		"leaf_validity_days":  {Type: "integer"},
		"expired":             {Type: "boolean"},
		"expiry_unknown":      {Type: "boolean"},
		"truncated_leaves":    {Type: "integer"},
		"truncated_leaf_ids":  {Type: "array", Items: uuid()},
	}, "months_remaining", "severity", "validity_compressed", "leaf_validity_days", "expired", "expiry_unknown")
	caAuthority := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "parent_id": uuid(), "common_name": str(),
		"kind": str(), "status": str(), "signer_handle": str(),
		"certificate_pem": {Type: "string", Description: "The CA's certificate followed by its chain up to the root. To trust only one of them, take that block; the root is the last."},
		"serial":          str(), "not_after": timestamp(), "max_path_len": {Type: "integer"},
		"permitted_dns_names": {Type: "array", Items: str()},
		"extended_key_usages": {Type: "array", Items: str()},
		"replaces_id":         uuid(),
		"key_algorithm":       str(),
		"created_at":          timestamp(),
		"horizon":             ref("CAAuthorityHorizon"),
		"rollover_draft":      ref("CARolloverDraft"),
		"possession_proof": {Type: "string", Enum: []string{"self_signature", "signer_challenge", "offline_signature", "not_proven"},
			Description: "How possession of the authority's key was established by the call that created or imported it. Present on that call's response and in the creation event; listings omit it."},
		"revoked_at":        timestamp(),
		"revocation_reason": {Type: "string", Enum: caRevocationReasons, Description: "Why the authority's key was revoked; set with status revoked."},
		"leaf_revocation_links": {Type: "boolean",
			Description: "In listings: whether certificates this authority issues carry CRL and OCSP links. False means ca.hierarchy_revocation_base_url is not set, so relying parties cannot check revocation."},
	}, "id", "tenant_id", "common_name", "kind", "status", "certificate_pem", "signer_handle", "serial", "max_path_len", "created_at")
	caRolloverDraft := object(map[string]*Schema{
		"band_months": {Type: "integer", Description: "The CA calendar band the authority had entered when the draft was made."},
		"not_after":   timestamp(),
		"ceremony_id": uuid(),
		"ceremony_status": {Type: "string", Enum: []string{"pending", "completed", "cancelled"},
			Description: "The drafted re-key ceremony's state: pending until custodians approve and a person executes the re-key with this plan."},
		"approvals":           {Type: "integer", Description: "Credit toward the approval threshold. A single-operator approval can satisfy the entire threshold."},
		"recorded_approvals":  {Type: "integer", Description: "Number of custodian approval records backed by events. Each record counts once, including a single-operator approval."},
		"sole_operator":       {Type: "boolean", Description: "True when an explicit single-operator approval was recorded for this ceremony."},
		"threshold":           {Type: "integer"},
		"preview_fingerprint": str(),
		"reason":              {Type: "string", Description: "The re-key reason the ceremony binds; execute the re-key with it and ttl_seconds."},
		"ttl_seconds":         {Type: "integer", Format: "int64"},
		"not_drafted_reason":  {Type: "string", Description: "Why no ceremony could be opened, such as an offline root whose re-key needs its offline package."},
		"drafted_at":          timestamp(),
	}, "band_months", "not_after", "approvals", "threshold", "drafted_at")
	caAuthorityRevocation := object(map[string]*Schema{
		"authority":             ref("CAAuthority"),
		"reason":                {Type: "string", Enum: caRevocationReasons},
		"revoked_at":            timestamp(),
		"signer_revoked":        {Type: "boolean", Description: "The isolated signer itself reports the authority's key revoked."},
		"parent_id":             uuid(),
		"revoked_on_parent_crl": {Type: "boolean", Description: "The authority's certificate was revoked on its managed parent's CRL."},
		"ceremony_id":           uuid(),
		"follow_up":             {Type: "array", Items: str()},
	}, "authority", "reason", "revoked_at", "signer_revoked", "revoked_on_parent_crl", "ceremony_id", "follow_up")
	caAuthorityRotationIssuer := object(map[string]*Schema{
		"authority_id": uuid(), "role": str(), "status": str(), "issue_path": str(),
	}, "authority_id", "role", "status", "issue_path")
	caAuthorityRotation := object(map[string]*Schema{
		"predecessor":       ref("CAAuthority"),
		"successor":         ref("CAAuthority"),
		"issue_path":        str(),
		"active_issue_path": str(),
		"overlap_issuers":   {Type: "array", Items: ref("CAAuthorityRotationIssuer")},
	}, "predecessor", "successor", "issue_path", "active_issue_path", "overlap_issuers")
	caAuthorityRotationPlanPreview := object(map[string]*Schema{
		"capability":               {Type: "string", Enum: []string{"F48"}},
		"operation":                {Type: "string", Enum: []string{"rotate_ca"}},
		"ready":                    {Type: "boolean"},
		"request_fingerprint":      str(),
		"required_permission":      {Type: "string", Enum: []string{"issuers:write"}},
		"reason":                   str(),
		"predecessor":              ref("CACeremonyPlanAuthority"),
		"successor":                ref("CACeremonyPlanAuthority"),
		"changes":                  {Type: "array", Items: str()},
		"risks":                    {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
	}, "capability", "operation", "ready", "request_fingerprint", "required_permission", "reason", "predecessor", "successor", "changes", "risks", "verification_steps", "preview_writes", "preview_external_effects")
	caCrossSign := object(map[string]*Schema{
		"issuer_authority_id": uuid(), "target_sha256": str(), "certificate_pem": str(),
		"ceremony_id": uuid(), "imported": {Type: "boolean"},
	}, "issuer_authority_id", "target_sha256", "certificate_pem", "ceremony_id", "imported")
	caOfflineRootRekey := object(map[string]*Schema{
		"rotation": ref("CAAuthorityRotation"), "new_signed_by_previous_pem": str(),
		"previous_signed_by_new_pem": str(), "ceremony_id": uuid(),
	}, "rotation", "new_signed_by_previous_pem", "previous_signed_by_new_pem", "ceremony_id")
	caDiscoveryItem := object(map[string]*Schema{
		"id": str(), "source_id": str(), "source": {Type: "string", Enum: []string{"external_ca_registry", "ca_hierarchy"}},
		"scope": {Type: "string", Enum: []string{"public", "private"}}, "type": str(), "name": str(), "status": str(),
		"managed": {Type: "boolean"}, "parent_id": uuid(), "serial": str(), "not_after": timestamp(),
		"inventory_path": str(), "issuance_path": str(), "import_path": str(),
		"discovery_methods": {Type: "array", Items: str()},
	}, "id", "source_id", "source", "scope", "type", "name", "status", "managed", "inventory_path", "discovery_methods")
	caDiscoverySummary := object(map[string]*Schema{
		"public_count":            {Type: "integer"},
		"private_count":           {Type: "integer"},
		"external_registry_count": {Type: "integer"},
		"authority_count":         {Type: "integer"},
	}, "public_count", "private_count", "external_registry_count", "authority_count")
	caDiscoveryInventory := object(map[string]*Schema{
		"items":   {Type: "array", Items: ref("CADiscoveryItem")},
		"summary": ref("CADiscoverySummary"),
	}, "items", "summary")
	caIssueLeafReq := object(map[string]*Schema{
		"csr_pem": str(), "ttl_seconds": {Type: "integer", Description: "Lifetime of the certificate in seconds. Omit it when profile_name is set to get the profile's default lifetime."},
		"usages":       {Type: "array", Items: str(), Description: "Key usages that the request asks for, by their names in a Kubernetes CertificateSigningRequest, such as digital signature or server auth. They only narrow what the authority would issue."},
		"profile_name": {Type: "string", Description: "Name of an active certificate profile to issue under. Its extended key usages, validity, key rules and names apply, and a profile bound to a CA (managed_ca_id) issues only from that CA. A code-signing profile checks the subject against its allowed_subject_names."},
	}, "csr_pem")
	caLeafEvaluation := object(map[string]*Schema{
		"allowed":               {Type: "boolean"},
		"reason":                {Type: "string", Description: "Why the authority would refuse the request; absent when allowed."},
		"ca_id":                 str(),
		"effective_ttl_seconds": {Type: "integer", Description: "The lifetime a signing would use, clamped to the issuer and the profile."},
	}, "allowed", "ca_id")
	caIssuedLeaf := object(map[string]*Schema{
		"certificate_pem": str(), "serial": str(), "not_after": timestamp(),
	}, "certificate_pem", "serial", "not_after")
	caIssuedIntermediate := object(map[string]*Schema{
		"certificate_pem": str(), "serial": str(), "not_after": timestamp(),
		"certificate_id": {Type: "string", Format: "uuid", Description: "The certificate's record in the inventory, where it can be found and revoked."},
	}, "certificate_pem", "serial", "not_after", "certificate_id")
	externalCA := object(map[string]*Schema{
		"id": str(), "type": str(), "name": str(), "status": str(),
		"revokes_managed_certificates": {Type: "boolean", Description: "Whether this configured account can revoke a managed inventory certificate through trstctl. Includes the selected account protocol and any configured AD CS revocation relay."},
		"revokes_by_serial":            {Type: "boolean", Description: "This authority, when available, revokes a certificate trstctl did not issue by its serial alone (A163)."},
		"revokes_by_certificate":       {Type: "boolean", Description: "This authority, when available, revokes a found certificate from its bytes (an ACME authority, N10)."},
		"revoke_by":                    {Type: "string", Enum: []string{"thumbprint", "certificate_dn"}, Description: "A Venafi authority's revocation addressing (OD-7): by the certificate's SHA-1 thumbprint, or by the DN of the certificate object that holds it (found by thumbprint, for a policy that revokes only by DN). Absent for other authorities."},
		"issues":                       {Type: "boolean", Description: "trstctl can order certificates from this CA."},
		"renews":                       {Type: "boolean", Description: "trstctl can renew certificates through this CA."},
		"revokes":                      {Type: "boolean", Description: "trstctl can revoke at this CA a certificate that it recorded."},
		"reads_status":                 {Type: "boolean", Description: "trstctl reads a certificate's status back from the CA's OCSP responder when the certificate names one."},
		"last_answer": object(map[string]*Schema{
			"to":     {Type: "string", Enum: []string{"check", "order"}},
			"ok":     {Type: "boolean"},
			"reason": {Type: "string", Description: "What the CA answered, or what a check found."},
			"at":     timestamp(),
		}, "to", "ok", "at"),
	}, "id", "type", "name", "status", "revokes_by_serial", "revokes_by_certificate", "issues", "renews", "revokes", "reads_status")
	externalCACheck := object(map[string]*Schema{
		"id": str(), "ok": {Type: "boolean"}, "checked_at": timestamp(),
		"steps": {Type: "array", Items: object(map[string]*Schema{
			"name": str(), "ok": {Type: "boolean"}, "detail": str(),
		}, "name", "ok", "detail")},
	}, "id", "ok", "checked_at", "steps")
	externalCAIssueReq := object(map[string]*Schema{
		"csr_pem": str(), "dns_names": {Type: "array", Items: str()}, "ttl_seconds": {Type: "integer"},
		"profile_name": str(), "requested_ekus": {Type: "array", Items: str()},
		"owner_id": {Type: "string", Format: "uuid", Description: "The owner that answers for the certificate. When omitted, the owner of the certificate it replaces applies, and then the profile's default_owner_id."},
	}, "csr_pem", "dns_names")
	externalCAIssued := object(map[string]*Schema{
		"certificate_pem": str(), "serial": str(), "not_after": timestamp(), "issuer": str(),
	}, "certificate_pem", "serial", "not_after", "issuer")

	// N1-L1: issuances an upstream CA holds for a manager's approval.
	externalCAHeldIssueProps := map[string]*Schema{
		"ca_request_id": {Type: "integer", Description: "The CA's own request id; resuming reads the request back by it."},
		"dns_names":     {Type: "array", Items: str()},
		"status":        {Type: "string", Enum: []string{"held", "issued", "denied"}},
		"serial":        str(), "held_at": timestamp(), "resolved_at": timestamp(),
	}
	externalCAHeldIssue := object(externalCAHeldIssueProps, "ca_request_id", "dns_names", "status", "held_at")
	externalCAHeldIssueResumeProps := map[string]*Schema{"certificate_pem": str(), "not_after": timestamp()}
	for name, schema := range externalCAHeldIssueProps {
		externalCAHeldIssueResumeProps[name] = schema
	}
	externalCAHeldIssueResume := object(externalCAHeldIssueResumeProps, "ca_request_id", "dns_names", "status", "held_at")

	identityKinds := []string{"x509_certificate", "ssh_certificate", "ssh_key", "secret", "api_key", "workload_identity"}
	identity := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "kind": {Type: "string", Enum: identityKinds},
		"name": str(), "owner_id": uuid(), "issuer_id": uuid(),
		"status":                  {Type: "string", Description: "An accepted X.509 request returns issuing. Read the identity for the current outcome. Issued requires a retained, verifiable public certificate. A failed attempt is issuance_failed. Missing or conflicting evidence is issuance_unconfirmed."},
		"issuance_failure_code":   {Type: "string", Description: "Safe category for a failed signing attempt. The worker may still be active. Check the exact issuer result before recovery."},
		"issuance_failure_detail": {Type: "string", Description: "The sentence of the certificate profile rule that refused the request, when issuance_failure_code is certificate_profile_refused. At most 512 bytes."},
		"terminal_pending":        {Type: "boolean", Description: "A revoked or retired identity command is already authoritative but its event has not projected. Signing, deployment and host renewal are denied while recovery completes."},
		// B4-8: targets on which an operator rollback holds automatic renewal.
		"renewal_paused":        {Type: "array", Items: ref("IdentityRenewalPause")},
		"terminal_target_state": {Type: "string", Enum: []string{"revoked", "retired"}, Description: "Target of the accepted pending terminal command; absent when no command is pending."},
		"not_before":            timestamp(), "not_after": timestamp(), "attributes": {Type: "object"}, "created_at": timestamp(),
		// A244: what the inventory says the certificate is.
		"inventory_state": {Type: "string", Enum: inventoryStates(),
			Description: "issuing means signing is pending. issuance_failed means work failed before a certificate was recorded. issuance_unconfirmed means the public result cannot be established. issued means the active certificate awaits delivery. delivery_failed means the last attempt to deliver it failed; the delivery receipt says why and an attempt that can retry does. delivered means a target took it. verify_failed means the bound destination failed a check. served requires a successful readback with no outstanding contradictory check for that delivery."},
		"installed_on": object(map[string]*Schema{
			"server": {Type: "string", Description: "The host agent that installs the certificate."}, "destination": {Type: "string", Description: "The deployment target that holds it."}, "address": {Type: "string", Description: "The address trstctl checks."},
		}, "destination"),
		"replaced_by_identity_id": {Type: "string", Description: "On lists: the identity whose certificate this site serves now, after a move or another reviewed replacement. This record is history."},
		"install_refusal": object(map[string]*Schema{
			"destination":             {Type: "string", Description: "The deployment target whose agent could not install the certificate."},
			"renewal":                 {Type: "boolean", Description: "An earlier certificate is installed there and stays. False: nothing has been installed there yet."},
			"detail":                  {Type: "string", Description: "What the host said, or, when not_signed, why the control plane had no certificate for it."},
			"at":                      timestamp(),
			"ended":                   {Type: "boolean", Description: "Nothing more happens by itself: ask for another try."},
			"next_attempt_at":         timestamp(),
			"question":                {Type: "boolean", Description: "Say that the certificate on the destination is yours when you try again."},
			"destination_certificate": ref("EndpointDestinationCertificate"),
			"not_signed":              {Type: "boolean", Description: "The host is not the cause: the control plane had no certificate to give it."},
			"unavailable_ca":          {Type: "string", Description: "The CA whose outage is the cause; its connection can be tested."},
		}, "destination", "renewal", "detail", "at", "ended"),
		"renewal_blocked": {Type: "string", Description: "Why nothing can carry out a renewal now, and what to do: the destination is switched off or removed, its agent was removed, or the CA or certificate rule is retired."},
		// A36: why the last host renewal did not complete.
		"renewal_failure": func() *Schema {
			s := object(map[string]*Schema{
				"cause":          {Type: "string", Description: "Why, in plain words, from the control plane's own records (the job's certificate authority request, or whether a certificate was signed); never the agent's own text."},
				"job_id":         {Type: "integer", Format: "int64"},
				"attempt":        {Type: "integer"},
				"unavailable_ca": {Type: "string", Description: "The CA whose outage is the cause; its connection can be tested."},
			}, "cause", "job_id", "attempt")
			s.Description = "On a single identity read. While status is renewal_failed: the newest renewal that did not complete, and why; retry renewal (a transition to renewing) starts a new attempt. While status is renewing: present only when the renewal waits for the signer or the event log, and goes on by itself."
			return s
		}(),
		"installation_check": func() *Schema {
			s := object(map[string]*Schema{
				"destination": {Type: "string", Description: "The deployment target the certificate was installed on. Absent for a caller without connectors:read."},
				"address":     {Type: "string", Description: "Where trstctl looked. Absent when the failed check left no observation, and for a caller without connectors:read."},
				"found":       {Type: "string", Enum: []string{"unreachable", "another_certificate", "not_checked"}, Description: "What it saw there."},
				"since":       timestamp(),
				"checked_at":  timestamp(),
			}, "found", "since")
			s.Description = "Present while the installed certificate has not been found at its listener. trstctl looks again by itself, and renews at the usual time."
			return s
		}(),
	}, "id", "kind", "name", "owner_id", "status")
	identityReq := object(map[string]*Schema{
		"kind": {Type: "string", Enum: identityKinds}, "name": str(), "owner_id": uuid(),
		"issuer_id": uuid(), "attributes": {Type: "object"},
	}, "kind", "name", "owner_id")

	// subject_csr_pem is the CSR-first path (B1): supply your own PKCS#10 request
	// on a transition to issued and the control plane signs it rather than
	// generating a subject key, so the private key stays where you made it.
	// Omitting it keeps the deprecated server-side-keygen path, which records an
	// issuance.server_side_keygen event every time it runs.
	transitionReq := object(map[string]*Schema{
		"selected_certificate_id": {Type: "string", Format: "uuid", Description: "Exact active certificate to renew through its recorded identity and destination. Preview before executing."},
		"preview_fingerprint":     {Type: "string", Description: "The preview's request_fingerprint. Required with selected_certificate_id, optional otherwise: when it is sent, the request is refused with 409 if the preview no longer holds."},
		"to":                      {Type: "string", Enum: []string{"issued", "deployed", "renewing", "renewal_failed", "revoked", "retired"}},
		"reason":                  str(),
		"subject_csr_pem":         {Type: "string", Description: "One public PKCS#10 CSR PEM, at most 64 KiB. A malformed nonempty CSR can return a durably replayed 400 problem with code identity_csr_rejected_before_transition and an exact tenant/subject/identity/request-key/CSR-SHA256/to/reason disposition. Only that exact disposition confirms no issuance transition was performed for this attempt; arbitrary 4xx responses do not authorize replacing an uncertain request key."},
		"expected_version":        {Type: "integer"},
	}, "to")
	identityTransitionPreview := object(map[string]*Schema{
		"selected_renewal": object(map[string]*Schema{
			"certificate_id": uuid(), "fingerprint": str(), "owner_id": uuid(), "certificate_owner_id": uuid(), "target_id": uuid(), "target_revision": str(), "issuer_source": str(), "issuer_id": str(), "identity_digest": str(), "approval_required": {Type: "boolean"},
			"profile": object(map[string]*Schema{"profile_name": str(), "profile_id": uuid(), "profile_version": {Type: "integer"}, "profile_spec_digest": str(), "requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"}}, "requested_ttl_seconds", "effective_ttl_seconds"),
		}, "certificate_id", "fingerprint", "owner_id", "issuer_source", "issuer_id", "identity_digest", "approval_required", "profile"),
		"capability":                 str(),
		"ready":                      {Type: "boolean"},
		"identity_id":                uuid(),
		"identity_name":              str(),
		"identity_kind":              {Type: "string", Enum: identityKinds},
		"owner_id":                   uuid(),
		"owner_name":                 str(),
		"from":                       str(),
		"observed_status":            {Type: "string", Description: "For an accepted X.509 issuance, the observed signing result at preview time. Use this for display. The from field remains the internal lifecycle edge used for approval and execution."},
		"to":                         str(),
		"expected_version":           {Type: "integer"},
		"event_type":                 str(),
		"side_effect":                {Type: "boolean"},
		"side_effect_destination":    str(),
		"request_fingerprint":        str(),
		"required_permission":        str(),
		"prerequisites":              {Type: "array", Items: str()},
		"preview_writes":             {Type: "array", Items: str()},
		"preview_external_effects":   {Type: "array", Items: str()},
		"execution_writes":           {Type: "array", Items: str()},
		"execution_external_effects": {Type: "array", Items: str()},
		"verification_steps":         {Type: "array", Items: str()},
		"warnings":                   {Type: "array", Items: str()},
		"no_notification_channel":    {Type: "boolean", Description: "A revocation review only: this installation has no notification channel, so no one is told outside the console."},
		"guidance":                   str(),
		"keygen_refused":             {Type: "boolean", Description: "The issuance needs a requester key: this tenant has control-plane key generation off and neither a CSR nor an agent-executed target would supply one."},
		"profile_refused":            {Type: "boolean", Description: "The certificate profile the mint would apply refuses this issuance for a reason that needs no key (its enrollment protocol or validity); execution refuses it before recording anything."},
		"profile_refusal":            {Type: "string", Description: "The profile's own reason when profile_refused is true."},
		"requested_ttl_seconds":      {Type: "integer", Description: "On an issuance preview: the lifetime the profile asks for, its default_validity or 30 days."},
		"effective_ttl_seconds":      {Type: "integer", Description: "On an issuance preview: the lifetime the certificate gets after the profile's maximum. The issuing authority may shorten it more."},
		"lifetime_reason":            {Type: "string", Description: "Why effective_ttl_seconds is shorter than requested_ttl_seconds; omitted when it is not."},
		"key_plan": object(map[string]*Schema{
			"next_key": {Type: "string", Enum: []string{"host_generated", "requester_retained", "appliance", "control_plane", "unknown"},
				Description: "Who creates the private key for the next certificate, as the renewal dispatcher will decide it."},
			"replaces_requester_key": {Type: "boolean", Description: "true when the requester created the current key and the host will replace it under the operator's recorded installation-check choice."},
			"target_id":              uuid(),
			"consent_check_id":       uuid(),
			"consent_by":             str(),
			"explanation":            str(),
		}, "next_key", "replaces_requester_key", "explanation"),
		"served_certificate_id": {Type: "string", Format: "uuid", Description: "On a revocation: the certificate that the identity's endpoint serves now. Revoking the identity ends its renewals, so nothing replaces that certificate. Revoke only the certificate to keep the identity and have trstctl put a new one in its place."},
	}, "capability", "ready", "identity_id", "identity_name", "identity_kind", "owner_id", "from", "to", "expected_version", "event_type", "side_effect", "request_fingerprint", "required_permission", "prerequisites", "preview_writes", "preview_external_effects", "execution_writes", "execution_external_effects", "verification_steps", "warnings", "guidance")
	revocationReasons := []string{"unspecified", "keyCompromise", "caCompromise", "affiliationChanged", "superseded", "cessationOfOperation", "certificateHold", "privilegeWithdrawn", "aaCompromise"}
	brokerAgentStrings := func(desc string) *Schema { return &Schema{Type: "array", Items: str(), Description: desc} }
	brokerAgent := object(map[string]*Schema{
		"agent_id":        str(),
		"state":           {Type: "string", Enum: []string{"active", "released", "withdrawn", "waiting"}, Description: "active: the workload holds the ID. released: any workload may take it. withdrawn: no identity is issued until a person decides. waiting: its earlier certificates do not show one workload, so an administrator registers it."},
		"registered":      {Type: "boolean", Description: "a person registered it, with limits"},
		"method":          str(),
		"subject":         {Type: "string", Description: "the attested subject, or a pattern with * that a person registered"},
		"subject_pattern": {Type: "boolean"},
		"issuer":          {Type: "string", Description: "the issuer the workload's proof must name; empty admits any issuer of a configured trust source"},
		"trust_source":    {Type: "string", Description: "the ID of the trust source whose keys verified the workload, the one platform the ID is bound to; empty until the next proof for a binding made before sources were kept"},
		"scopes":          brokerAgentStrings("the scopes the registration allows; empty when not registered"),
		"max_ttl_seconds": {Type: "integer", Description: "the longest lifetime the registration allows; 0 is the broker's limit"},
		"requesters":      brokerAgentStrings("who may ask for this agent; empty is anybody who may issue certificates"),
		"principals":      brokerAgentStrings("the sign-ins the agent itself uses, to find what it asked for"),
		"bound_source":    {Type: "string", Enum: []string{"", "first_use", "history", "registration"}},
		"updated_by":      str(), "reason": str(), "updated_at": timestamp(),
	}, "agent_id", "state", "registered", "method", "subject", "subject_pattern", "issuer", "trust_source", "scopes", "max_ttl_seconds",
		"requesters", "principals", "bound_source", "updated_by", "reason")
	brokerAgentList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("BrokerAgent")}, "next_cursor": str(),
	}, "items", "next_cursor")
	brokerAgentRegistrationReq := object(map[string]*Schema{
		"method":          {Type: "string", Description: "the attestation method the workload proves itself with"},
		"subject":         {Type: "string", Description: "the attested subject, or a pattern in which * stands for any characters"},
		"issuer":          {Type: "string", Description: "the issuer the proof must name; leave empty to accept any configured trust source of the method"},
		"trust_source":    {Type: "string", Description: "the ID of the trust source whose workload you mean; needed when two enabled sources of the method have the same issuer, such as two clusters"},
		"scopes":          brokerAgentStrings("the scopes the agent may ask for"),
		"max_ttl_seconds": {Type: "integer", Description: "the longest lifetime; 0 or absent is the broker's limit"},
		"requesters":      brokerAgentStrings("who may ask; absent is anybody who may issue certificates"),
		"principals":      brokerAgentStrings("the sign-ins the agent itself uses"),
	}, "method", "subject", "scopes")
	brokerAgentReleaseReq := object(map[string]*Schema{
		"reason": {Type: "string", Description: "an RFC 5280 revocation reason such as affiliationChanged or keyCompromise"},
	}, "reason")
	brokerAgentWithdrawReq := object(map[string]*Schema{
		"reason":         {Type: "string", Description: "an RFC 5280 revocation reason such as keyCompromise or cessationOfOperation"},
		"also_agent_ids": brokerAgentStrings("other agents to withdraw in the same step, such as those the preview names"),
	}, "reason")
	brokerAgentResult := object(map[string]*Schema{
		"agent": ref("BrokerAgent"), "revoked_certificates": {Type: "integer"},
		"runs": {Type: "array", Items: uuid(), Description: "access bundle runs given out under the agent's ID, revoked by this command"},
		"sessions": {Type: "array", Description: "live privileged sessions opened under the agent's ID, revoked by this command", Items: object(map[string]*Schema{
			"id": uuid(), "target_type": str(), "target_id": str(), "role": str(), "status": str(),
		}, "id", "target_type", "target_id", "role", "status")},
	}, "agent", "revoked_certificates", "runs", "sessions")
	brokerAgentWithdrawal := object(map[string]*Schema{
		"agents": {Type: "array", Items: ref("BrokerAgent")}, "revoked_certificates": {Type: "integer"},
	}, "agents", "revoked_certificates")
	brokerAgentWithdrawalPreview := object(map[string]*Schema{
		"agent": ref("BrokerAgent"), "live_certificates": {Type: "integer"},
		"requested_agent_ids": brokerAgentStrings("agents that the searched sign-ins asked for, and those they asked for in turn"),
		"searched_requesters": brokerAgentStrings("the sign-ins that were searched"), "guidance": str(),
	}, "agent", "live_certificates", "requested_agent_ids", "searched_requesters", "guidance")
	// Q4: revoke one AI agent's broker identity in one call.
	brokerAgentIdentityRevokeReq := object(map[string]*Schema{
		"reason": {Type: "string", Description: "an RFC 5280 revocation reason such as keyCompromise or cessationOfOperation"},
	}, "reason")
	bulkRevokeReq := object(map[string]*Schema{
		"ids":          {Type: "array", Items: uuid()},
		"identity_ids": {Type: "array", Items: uuid()},
		"certificate_ids": {Type: "array", Items: uuid(), MinItems: 1, MaxItems: projections.MaxCertificateRevocationBatch,
			Description: "Exact certificate inventory IDs, not lifecycle identity IDs. Do not combine with ids, identity_ids or identity criteria. Requires a verified served issuing authority; unsupported issuers fail per item without switching CA. removeFromCRL is not a revocation action."},
		"owner_id":  uuid(),
		"issuer_id": uuid(),
		"kind":      {Type: "string", Enum: identityKinds},
		"status":    {Type: "string", Enum: []string{"requested", "issued", "deployed", "renewing", "renewal_failed", "revoked", "retired", "handed_over"}},
		"reason":    {Type: "string", Enum: revocationReasons},
	}, "reason")
	identityCloseReq := object(map[string]*Schema{
		"identity_ids": {Type: "array", Items: uuid(), MinItems: 1, MaxItems: 200, Description: "The sites to take out of service, one identity each."},
		"preview":      {Type: "boolean", Description: "Say what would happen and change nothing."},
	}, "identity_ids")
	identityHandOverReq := object(map[string]*Schema{
		"identity_ids": {Type: "array", Items: uuid(), MinItems: 1, MaxItems: 200, Description: "The sites to hand over, one identity each."},
		"handed_to":    {Type: "string", Description: "Who takes the sites; recorded with the time of the hand-over."},
		"preview":      {Type: "boolean", Description: "Say what would happen and change nothing."},
	}, "identity_ids", "handed_to")
	identityTakeBackReq := object(map[string]*Schema{
		"identity_ids": {Type: "array", Items: uuid(), MinItems: 1, MaxItems: 200, Description: "The handed-over sites to take back, one identity each."},
		"preview":      {Type: "boolean", Description: "Say what would happen and change nothing."},
	}, "identity_ids")
	handOverItem := object(map[string]*Schema{
		"identity_id": uuid(),
		"name":        str(),
		"state":       str(),
		"result": {Type: "string", Enum: []string{"handed_over", "would_hand_over", "already_handed_over", "cannot_hand_over", "failed",
			"taken_back", "would_take_back", "not_handed_over", "cannot_take_back"}},
		"detail":         str(),
		"handed_over_at": timestamp(),
		"handed_to":      str(),
		"certificate": object(map[string]*Schema{
			"serial": str(), "fingerprint": str(), "issuer": str(), "dns_names": {Type: "array", Items: str()}, "not_after": timestamp(),
		}, "serial", "fingerprint", "issuer", "dns_names"),
		"owner": object(map[string]*Schema{"name": str(), "email": str()}, "name"),
		"destination": object(map[string]*Schema{
			"name": str(), "connector": str(), "agent": str(),
			"files": {Type: "object", Description: "The destination's file paths, names and checked address."},
		}, "name", "connector", "files"),
	}, "identity_id", "name", "state")
	identityHandOverResult := object(map[string]*Schema{
		"preview":           {Type: "boolean"},
		"approval_required": {Type: "boolean", Description: "Another person approves the hand-over before anything happens."},
		"items":             {Type: "array", Items: ref("HandOverItem")},
	}, "preview", "approval_required", "items")
	identityTakeBackResult := object(map[string]*Schema{
		"preview": {Type: "boolean"},
		"items":   {Type: "array", Items: ref("HandOverItem")},
	}, "preview", "items")
	handedOverList := object(map[string]*Schema{
		"items":     {Type: "array", Items: ref("HandOverItem")},
		"truncated": {Type: "boolean", Description: "Older hand-overs exist than the list holds: it ends at the newest 1,000."},
	}, "items")
	identityProfileReq := object(map[string]*Schema{
		"profile_name": {Type: "string", Description: "The active certificate profile the identity follows from now on."},
		"reason":       {Type: "string", Description: "Why the identity changes profile; kept in the audit log."},
		"preview":      {Type: "boolean", Description: "Say what would change and change nothing."},
	}, "profile_name", "reason")
	identityProfileResult := object(map[string]*Schema{
		"identity_id":              uuid(),
		"name":                     str(),
		"preview":                  {Type: "boolean"},
		"previous_profile_name":    {Type: "string", Description: "The profile the identity followed before; empty when it had none."},
		"profile_name":             str(),
		"changed":                  {Type: "boolean", Description: "False when the identity follows this profile already."},
		"change_approval_required": {Type: "boolean", Description: "The change waits for a second person, because the present profile or the deployment asks for approval."},
		"approval_required":        {Type: "boolean", Description: "The profile asks a second person to approve each issuance."},
		"effective_ttl_seconds":    {Type: "integer", Format: "int64", Description: "The lifetime of the next certificate under this profile."},
		"steps":                    {Type: "array", Items: str()},
	}, "identity_id", "name", "preview", "profile_name", "changed", "approval_required", "change_approval_required", "effective_ttl_seconds", "steps")
	identityCloseItem := object(map[string]*Schema{
		"identity_id": uuid(),
		"name":        str(),
		"state":       {Type: "string", Description: "The lifecycle state of the identity after the command, or now with a preview."},
		"result":      {Type: "string", Enum: []string{"closed", "would_close", "already_closed", "cannot_close", "failed"}, Description: "What the command did; with a preview, would_close says that it would close the site. A failed site says in detail how far it got; repeat the command."},
		"steps":       {Type: "array", Items: str(), Description: "What closing the site does."},
		"yours":       {Type: "array", Items: str(), Description: "What stays for the operator: the site in the configuration of the web server, and the files on the host."},
		"detail":      str(),
	}, "identity_id", "name", "state", "result", "steps", "yours")
	identityCloseResult := object(map[string]*Schema{
		"preview":           {Type: "boolean"},
		"approval_required": {Type: "boolean", Description: "Another person approves the revocation of all named sites once, before anything happens. The command without preview then answers 403 with the request; send it again, with the same key, after the approval."},
		"items":             {Type: "array", Items: ref("IdentityCloseItem")},
	}, "preview", "approval_required", "items")
	certificateReportRow := object(map[string]*Schema{
		"name": str(), "owner": str(), "state": str(), "issuer": str(), "serial": str(),
		"ends": timestamp(), "last_renewal": timestamp(),
		"places": {Type: "array", Items: str(), Description: "Every place where a recent check saw the certificate served."},
	}, "name", "owner", "state", "issuer", "serial", "places")
	certificateReport := object(map[string]*Schema{
		"items": {Type: "array", Items: certificateReportRow},
	}, "items")
	bulkRevokeItem := object(map[string]*Schema{
		"id":     uuid(),
		"status": {Type: "string", Enum: []string{"revoked", "queued", "skipped", "failed"}},
		"error":  str(),
		"notice": {Type: "string", Description: "What the revocation leaves to do: the names of the identities whose endpoints still serve this certificate, and whether trstctl replaces it."},
	}, "id", "status")
	bulkRevokeResult := object(map[string]*Schema{
		"total_matched": {Type: "integer"},
		"total_revoked": {Type: "integer"},
		"total_queued":  {Type: "integer", Description: "External revocation intents accepted. These certificates are not confirmed revoked until their recorded issuing CA accepts the request."},
		"total_skipped": {Type: "integer"},
		"total_failed":  {Type: "integer"},
		"items":         {Type: "array", Items: ref("BulkRevokeItem")},
	}, "total_matched", "total_revoked", "total_skipped", "total_failed", "items")
	// A257: the one-call revoke also ends what acts as the agent.
	brokerAgentIdentityRevokeResult := object(map[string]*Schema{
		"total_matched": {Type: "integer"},
		"total_revoked": {Type: "integer"},
		"total_queued":  {Type: "integer", Description: "External revocation intents accepted. These certificates are not confirmed revoked until their recorded issuing CA accepts the request."},
		"total_skipped": {Type: "integer"},
		"total_failed":  {Type: "integer"},
		"items":         {Type: "array", Items: ref("BulkRevokeItem")},
		"runs":          {Type: "array", Items: uuid(), Description: "access bundle runs minted for the agent's ID, revoked by this call"},
		"sessions": {Type: "array", Description: "live privileged sessions the agent opened, itself or through a run, revoked by this call", Items: object(map[string]*Schema{
			"id": uuid(), "target_type": str(), "target_id": str(), "role": str(), "status": str(),
		}, "id", "target_type", "target_id", "role", "status")},
	}, "total_matched", "total_revoked", "total_skipped", "total_failed", "items", "runs", "sessions")

	operationApprovalStatuses := []string{"pending", "approved", "denied", "expired", "superseded", "consumed"}
	operationApprovalResourceKinds, operationApprovalActions, byKind := approvalOperationEnums()
	approvalReq := object(map[string]*Schema{
		"action":          {Type: "string", Enum: identityApprovalActions},
		"request_id":      uuid(),
		"intent_digest":   str(),
		"single_operator": {Type: "boolean", Description: "The requester approving their own request under the tenant's single-operator mode; refused otherwise and under regulated governance."},
	}, "action", "request_id", "intent_digest")
	approval := object(map[string]*Schema{
		"id": uuid(), "intent_digest": str(), "resource": str(),
		"action":   {Type: "string", Enum: operationApprovalActions},
		"approver": str(), "approvals": {Type: "integer"},
		"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"},
		"status": {Type: "string", Enum: operationApprovalStatuses},
	}, "id", "intent_digest", "resource", "action", "approver", "approvals", "approval_count", "required_approvals", "status")
	certificateSigningReview := object(map[string]*Schema{
		"requested_ttl_seconds": {Type: "integer", Description: "Certificate lifetime requested by this signing attempt."},
		"effective_ttl_seconds": {Type: "integer", Description: "Certificate lifetime authorized by this signing policy. The issued certificate determines actual validity."},
		"profile":               str(), "profile_version": {Type: "integer"}, "issuer_source": str(), "issuer_id": str(),
		"issuance_request_id": uuid(), "csr_identifiers": ref("IssuanceRequestCSRIdentifiers"),
		"csr_supplied": {Type: "boolean", Description: "The approval includes a CSR digest. Parsed details require certificate read access and a matching prepared request."},
	}, "requested_ttl_seconds", "effective_ttl_seconds", "csr_supplied")
	approvalRequestRecord := object(map[string]*Schema{
		"certificate_review": ref("CertificateSigningReview"),
		"id":                 uuid(), "intent_digest": str(), "resource_id": str(), "resource_name": str(),
		"resource_kind": {Type: "string", Enum: append(slices.Clone(operationApprovalResourceKinds), profileEditResourceKind)},
		"action":        {Type: "string", Enum: operationApprovalActions}, "requester": str(),
		"from_state": str(), "to_state": str(), "target_version": str(), "reason": str(),
		"evidence_refs": {Type: "array", Items: str()},
		"asked": {Type: "array", Description: "What the request asks for, one argument at a time, for a person to read. An argument that could hold a secret is named and its value is not shown.",
			Items: object(map[string]*Schema{"argument": str(), "text": str()}, "argument", "text")},
		"not_ready":          {Type: "array", Items: str(), Description: "What would stop the work today, such as an agent that needs another version. It is read when the request is shown and is no part of what is approved."},
		"own_request":        {Type: "boolean", Description: "The caller made this request, or an API token that the caller created did. Another person approves it, or the caller as the only operator in single-operator mode."},
		"approval_count":     {Type: "integer"},
		"deciders_count":     {Type: "integer", Description: "How many can decide this waiting request: those who hold the right, other than the requester and whoever gains by it. At most 25 are counted."},
		"deciders":           {Type: "array", Items: str(), Description: "Who they are, for a caller with access:read."},
		"required_approvals": {Type: "integer"},
		"status":             {Type: "string", Enum: operationApprovalStatuses},
		"ended_reason":       {Type: "string", Enum: []string{"withdrawn_by_requester"}, Description: "Set on a superseded request that its requester withdrew."},
		"covered_by":         approvalCoverSchema(),
		"created_at":         timestamp(), "expires_at": timestamp(),
	}, "id", "intent_digest", "resource_id", "resource_name", "resource_kind", "action", "requester", "target_version", "evidence_refs", "approval_count", "required_approvals", "status", "created_at", "expires_at")
	// Taking back a change of a certificate rule answers in the same shape, though
	// such a change waits in the list of profile approvals and not in this queue.
	approvalRequestRecord.ApprovalActions = maps.Clone(byKind)
	approvalRequestRecord.ApprovalActions[profileEditResourceKind] = []string{"change"}
	approvalRequestList := object(map[string]*Schema{
		"items":                  {Type: "array", Items: ref("PendingApprovalRequest")},
		"next_cursor":            str(),
		"awaiting_administrator": {Type: "integer", Description: "How many waiting requests only an administrator may see and decide; absent for administrators and when there are none."},
	}, "items")
	approvalDecisionInput := object(map[string]*Schema{
		"intent_digest":   str(),
		"single_operator": {Type: "boolean", Description: "The requester approving their own request under the tenant's single-operator mode; refused otherwise and under regulated governance."},
		"reason":          {Type: "string", Description: "What the reviewer wants to keep with the approval, at most 1000 characters. It is recorded in the audit log."},
	}, "intent_digest")
	approvalDenialInput := object(map[string]*Schema{
		"intent_digest": str(),
		"reason":        str(),
	}, "intent_digest", "reason")
	approvalDecision := object(map[string]*Schema{
		"id": uuid(), "intent_digest": str(), "resource": str(),
		"action":   {Type: "string", Enum: operationApprovalActions},
		"approver": str(), "approvals": {Type: "integer"},
		"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"},
		"status": {Type: "string", Enum: operationApprovalStatuses},
	}, "id", "intent_digest", "resource", "action", "approver", "approvals", "approval_count", "required_approvals", "status")
	secretApprovalReq := object(map[string]*Schema{
		"action":     {Type: "string", Enum: []string{"rotate", "recover", "delete", "undelete"}},
		"request_id": uuid(), "intent_digest": str(),
		"single_operator": {Type: "boolean", Description: "The requester approving their own request under the tenant's single-operator mode; refused otherwise and under regulated governance."},
	}, "action", "request_id", "intent_digest")
	secretApproval := object(map[string]*Schema{
		"id": uuid(), "intent_digest": str(), "resource": str(), "action": {Type: "string", Enum: []string{"rotate", "recover", "delete", "undelete"}},
		"approver": str(), "approvals": {Type: "integer"},
		"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"},
		"status": {Type: "string", Enum: operationApprovalStatuses},
	}, "id", "intent_digest", "resource", "action", "approver", "approvals", "approval_count", "required_approvals", "status")
	breakglassBundle := object(map[string]*Schema{
		"request_id": str(),
		"subject":    str(),
		"cert_der":   {Type: "string", Format: "byte"},
		"reason":     str(),
		"approvals":  {Type: "array", Items: str()},
		"issued_at":  timestamp(),
		"signature":  {Type: "string", Format: "byte"},
	}, "request_id", "subject", "cert_der", "reason", "approvals", "issued_at", "signature")
	breakglassReconcileReq := object(map[string]*Schema{
		"bundles": {Type: "array", Items: ref("BreakglassBundle")},
	}, "bundles")
	breakglassReconcileResp := object(map[string]*Schema{
		"reconciled": {Type: "integer"},
	}, "reconciled")
	// BreakglassIssueRequest is retained below as an unreferenced legacy schema so
	// the additive-only contract checker preserves the historical API shape. Live
	// operations use the two ceremony schemas and never accept caller-authored
	// approver names.
	breakglassLegacyIssueReq := object(map[string]*Schema{
		"request_id": str(), "subject": str(), "csr_der": {Type: "string", Format: "byte"},
		"reason": str(), "approvals": {Type: "array", Items: str()}, "ttl_seconds": {Type: "integer"},
	}, "request_id", "subject", "csr_der", "reason", "approvals")
	breakglassIssueIntentReq := object(map[string]*Schema{
		"request_id":  str(),
		"subject":     str(),
		"csr_der":     {Type: "string", Format: "byte"},
		"reason":      str(),
		"ttl_seconds": {Type: "integer"},
	}, "request_id", "subject", "csr_der", "reason")
	breakglassIssueExecutionReq := object(map[string]*Schema{
		"ceremony_id": uuid(),
		"request_id":  str(),
		"subject":     str(),
		"csr_der":     {Type: "string", Format: "byte"},
		"reason":      str(),
		"ttl_seconds": {Type: "integer"},
	}, "ceremony_id", "request_id", "subject", "csr_der", "reason")
	breakglassPrerequisite := object(map[string]*Schema{
		"id": str(), "ready": {Type: "boolean"}, "detail": str(), "remediation": str(),
	}, "id", "ready", "detail")
	breakglassIssuePlanPreview := object(map[string]*Schema{
		"capability": {Type: "string", Enum: []string{"F34"}}, "operation": {Type: "string", Enum: []string{"issue_breakglass"}},
		"ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"request_id": str(), "subject": str(), "reason": str(), "requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"},
		"csr_sha256": str(), "csr_common_name": str(),
		"csr_dns_names": {Type: "array", Items: str()}, "csr_ip_addresses": {Type: "array", Items: str()},
		"csr_email_addresses": {Type: "array", Items: str()}, "csr_uris": {Type: "array", Items: str()},
		"request_fingerprint": str(), "approval_threshold": {Type: "integer"}, "configured_operator_count": {Type: "integer"},
		"required_permission": str(), "prerequisites": {Type: "array", Items: ref("BreakglassPrerequisite")}, "blockers": {Type: "array", Items: str()},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()}, "preview_signer_calls": {Type: "array", Items: str()},
		"execution_writes": {Type: "array", Items: str()}, "execution_external_effects": {Type: "array", Items: str()}, "execution_signer_calls": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()}, "verification_steps": {Type: "array", Items: str()},
	}, "capability", "operation", "ready", "effect_free", "request_id", "subject", "reason", "requested_ttl_seconds", "effective_ttl_seconds",
		"csr_sha256", "csr_common_name", "csr_dns_names", "csr_ip_addresses", "csr_email_addresses", "csr_uris",
		"request_fingerprint", "approval_threshold", "configured_operator_count", "required_permission", "prerequisites", "blockers",
		"preview_writes", "preview_external_effects", "preview_signer_calls", "execution_writes", "execution_external_effects", "execution_signer_calls", "recovery_steps", "verification_steps")
	breakglassIssueResp := object(map[string]*Schema{
		"bundle":           ref("BreakglassBundle"),
		"reconciled":       {Type: "integer"},
		"audit_event_type": str(),
	}, "bundle", "reconciled", "audit_event_type")
	breakglassIssueReceipt := object(map[string]*Schema{
		"tenant_id": uuid(), "ceremony_id": uuid(), "request_id": str(), "subject": str(),
		"request_digest": str(), "bundle": ref("BreakglassBundle"),
		"event_sequence": {Type: "integer", Format: "int64"}, "issued_at": timestamp(),
	}, "tenant_id", "ceremony_id", "request_id", "subject", "request_digest", "event_sequence", "issued_at")
	breakglassIssueReceiptList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("BreakglassIssueReceipt")}, "next_cursor": str(),
	}, "items", "next_cursor")
	breakglassCeremony := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "purpose": str(), "threshold": {Type: "integer"},
		"status": str(), "approvals": {Type: "integer"}, "opener": str(), "created_at": timestamp(),
	}, "id", "tenant_id", "purpose", "threshold", "status", "approvals", "created_at")
	breakglassRotationIntent := object(map[string]*Schema{
		"reason": str(), "ttl_seconds": {Type: "integer"},
	}, "reason", "ttl_seconds")
	breakglassRotationReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "reason": str(), "ttl_seconds": {Type: "integer"},
	}, "ceremony_id", "reason", "ttl_seconds")
	breakglassRotation := object(map[string]*Schema{
		"previous_signer_handle": str(), "active_signer_handle": str(),
		"previous_certificate_pem": str(), "active_certificate_pem": str(),
		"new_signed_by_previous_pem": str(), "previous_signed_by_new_pem": str(),
		"ceremony_id": uuid(), "request_digest": str(),
	}, "previous_signer_handle", "active_signer_handle", "previous_certificate_pem", "active_certificate_pem", "new_signed_by_previous_pem", "previous_signed_by_new_pem", "ceremony_id", "request_digest")
	breakglassCrossSignReq := object(map[string]*Schema{
		"ceremony_id": uuid(), "certificate_pem": str(),
	}, "certificate_pem")
	breakglassCrossSign := object(map[string]*Schema{
		"issuer_signer_handle": str(), "target_sha256": str(), "certificate_pem": str(), "ceremony_id": uuid(),
	}, "issuer_signer_handle", "target_sha256", "certificate_pem", "ceremony_id")
	breakglassAuthorityReceipt := object(map[string]*Schema{
		"tenant_id": uuid(), "ceremony_id": uuid(), "kind": {Type: "string", Enum: []string{"rotation", "cross_sign"}},
		"subject": str(), "request_digest": str(), "event_sequence": {Type: "integer", Format: "int64"}, "completed_at": timestamp(),
		"rotation": ref("BreakglassRotation"), "cross_sign": ref("BreakglassCrossSign"),
	}, "tenant_id", "ceremony_id", "kind", "subject", "request_digest", "event_sequence", "completed_at")
	breakglassAuthorityReceiptList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("BreakglassAuthorityReceipt")}, "next_cursor": str(),
	}, "items", "next_cursor")

	list := func(item string) *Schema {
		return object(map[string]*Schema{
			"items":       {Type: "array", Items: ref(item)},
			"next_cursor": str(),
		}, "items")
	}

	// attentionList is a list that, with attention=true, also counts what needs somebody.
	attentionList := func(item string) *Schema {
		return object(map[string]*Schema{
			"items":       {Type: "array", Items: ref(item)},
			"next_cursor": str(),
			"total":       {Type: "integer", Description: "With attention=true on a first page: every current failed or unfinished record."},
			"failed":      {Type: "integer", Description: "With attention=true on a first page: how many of them failed."},
		}, "items")
	}

	problemSchema := object(map[string]*Schema{
		"type": str(), "title": str(), "status": {Type: "integer"}, "detail": str(), "instance": str(), "code": str(),
		"may_approve_alone": {Type: "boolean", Description: "The requester can review this pending certificate approval under single-operator mode. Approving it still requires explicit confirmation and a fresh permission check."},
	})
	managedKeyApprovalProblem := object(map[string]*Schema{
		"type": str(), "title": str(), "status": {Type: "integer"}, "detail": str(), "instance": str(),
		"code":                {Type: "string", Description: "managed_key_approval_pending only when this command opened a still-pending exact approval request; other 403 refusals may have another code or no code."},
		"approval_request_id": uuid(), "intent_digest": str(),
	}, "type", "title", "status")
	editionTiers := []string{"community", "enterprise", "provider"}
	editionStates := []string{"community", "active", "grace", "read_only"}
	featureModes := []string{"enabled", "read_only", "off"}
	editionFeature := object(map[string]*Schema{
		"name":     str(),
		"tier":     {Type: "string", Enum: editionTiers},
		"licensed": {Type: "boolean"},
		"mode":     {Type: "string", Enum: featureModes},
	}, "name", "tier", "licensed", "mode")
	fipsAlgorithmMode := object(map[string]*Schema{
		"algorithm":       str(),
		"mode":            str(),
		"use":             str(),
		"module_boundary": str(),
		"approved":        {Type: "boolean"},
	}, "algorithm", "mode", "use", "module_boundary", "approved")
	fipsNonFIPSFence := object(map[string]*Schema{
		"surface":           str(),
		"algorithms":        {Type: "array", Items: str()},
		"status_under_fips": str(),
		"reason":            str(),
		"action":            str(),
		"evidence_ref":      str(),
	}, "surface", "algorithms", "status_under_fips", "reason", "action", "evidence_ref")
	fipsCustodyValidationCertificate := object(map[string]*Schema{
		"provider":                   str(),
		"boundary":                   str(),
		"certificate_ref":            str(),
		"validation_scope":           str(),
		"status":                     str(),
		"required_for_approved_mode": {Type: "boolean"},
	}, "provider", "boundary", "certificate_ref", "validation_scope", "status", "required_for_approved_mode")
	fipsRegulatedDeploymentProfile := object(map[string]*Schema{
		"profile_id":                      str(),
		"capability_id":                   str(),
		"standard":                        str(),
		"go_fips_module":                  str(),
		"go_fips_module_selector":         str(),
		"build_target":                    str(),
		"runtime_assertions":              {Type: "array", Items: str()},
		"module_active":                   {Type: "boolean"},
		"self_test_passed":                {Type: "boolean"},
		"crypto_boundary":                 str(),
		"product_certification_status":    str(),
		"product_certification_residual":  str(),
		"approved_algorithms":             {Type: "array", Items: ref("FIPSAlgorithmMode")},
		"non_fips_fences":                 {Type: "array", Items: ref("FIPSNonFIPSFence")},
		"hsm_kms_validation_certificates": {Type: "array", Items: ref("FIPSCustodyValidationCertificate")},
		"operator_required_artifacts":     {Type: "array", Items: str()},
		"evidence_refs":                   {Type: "array", Items: str()},
	}, "profile_id", "capability_id", "standard", "go_fips_module_selector", "approved_algorithms", "non_fips_fences", "hsm_kms_validation_certificates")
	fipsStatus := object(map[string]*Schema{
		"module_active":                  {Type: "boolean"},
		"required":                       {Type: "boolean"},
		"self_test_passed":               {Type: "boolean"},
		"capability_id":                  str(),
		"validated_module_path":          {Type: "boolean"},
		"standard":                       str(),
		"module":                         str(),
		"build_target":                   str(),
		"runtime_activation":             {Type: "array", Items: str()},
		"ci_gate":                        str(),
		"crypto_boundary":                str(),
		"product_certification_residual": str(),
		"regulated_deployment_profile":   ref("FIPSRegulatedDeploymentProfile"),
	}, "module_active", "required", "self_test_passed")
	editionPackagingEntry := object(map[string]*Schema{
		"id":               str(),
		"name":             str(),
		"column":           str(),
		"buyer_fit":        str(),
		"license_boundary": str(),
		"billing":          str(),
		"included":         {Type: "array", Items: str()},
	}, "id", "name", "column", "buyer_fit", "license_boundary", "billing", "included")
	deploymentEntitlementInfo := object(map[string]*Schema{
		"deployment_id":                         {Type: "string", Description: "This installation's ID, the value the license names for this slot."},
		"environment":                           {Type: "string", Enum: []string{"production", "non_production"}, Description: "Decided by the license slot the installation's ID matches."},
		"production_units_consumed":             {Type: "integer"},
		"bundled_non_production_deployments":    {Type: "integer"},
		"registered_non_production_deployments": {Type: "integer"},
		"non_production_slots_remaining":        {Type: "integer"},
	}, "environment", "production_units_consumed", "bundled_non_production_deployments", "registered_non_production_deployments", "non_production_slots_remaining")
	usageMeterDefinition := object(map[string]*Schema{
		"name":             str(),
		"classification":   str(),
		"primary_billable": {Type: "boolean"},
		"notes":            str(),
	}, "name", "classification", "primary_billable")
	editionPackaging := object(map[string]*Schema{
		"category_label":                      str(),
		"positioning":                         str(),
		"billable_unit":                       str(),
		"provider_billing_unit":               str(),
		"no_per_certificate_billing":          {Type: "boolean"},
		"no_ephemeral_identity_billing":       {Type: "boolean"},
		"certificate_counters_classification": str(),
		"managed_boundary":                    str(),
		"commercial_posture":                  str(),
		"bundled_non_production_deployments":  {Type: "integer"},
		"non_production_support_posture":      str(),
		"evidence_rail":                       {Type: "array", Items: str()},
		"editions":                            {Type: "array", Items: ref("EditionPackagingEntry")},
		"meters":                              {Type: "array", Items: ref("UsageMeterDefinition")},
	}, "category_label", "positioning", "billable_unit", "provider_billing_unit", "no_per_certificate_billing", "no_ephemeral_identity_billing", "certificate_counters_classification", "managed_boundary", "commercial_posture", "bundled_non_production_deployments", "non_production_support_posture", "evidence_rail", "editions", "meters")
	editionsInfo := object(map[string]*Schema{
		"tier":                   {Type: "string", Enum: editionTiers},
		"state":                  {Type: "string", Enum: editionStates},
		"customer":               str(),
		"license_id":             str(),
		"install_id":             {Type: "string", Description: "This installation's ID, minted at its first start. A license must name it. Shown to authenticated callers on every tier, so an operator can ask for a license."},
		"not_before":             {Type: "string", Format: "date-time", Description: "The license's issue time; before it (less one day of clock allowance) commercial features are read-only."},
		"not_yet_valid":          {Type: "boolean", Description: "True while the license clock is still ahead of not_before."},
		"expires_at":             timestamp(),
		"read_only_at":           timestamp(),
		"deployment_entitlement": ref("DeploymentEntitlementInfo"),
		"tenant_band":            {Type: "integer"},
		"managed_customer_band":  {Type: "integer"},
		"rights":                 {Type: "array", Items: &Schema{Type: "string", Enum: []string{"self_host", "managed_service", "resale"}}},
		"features":               {Type: "array", Items: ref("EditionFeature")},
		"fips":                   ref("FIPSStatus"),
		"packaging":              ref("EditionPackaging"),
	}, "tier", "state", "features", "fips", "packaging")
	managedOfferingStatus := object(map[string]*Schema{
		"waiting_provider_work":      {Type: "integer"},
		"waiting_provider_work_note": str(),
		"served":                     {Type: "boolean"},
		"provisioning_available":     {Type: "boolean"},
		"deployment_model":           str(),
		"tier":                       {Type: "string", Enum: editionTiers},
		"license_state":              {Type: "string", Enum: editionStates},
		"provider_plane_mode":        {Type: "string", Enum: featureModes},
		"tenant_band":                {Type: "integer"},
		"managed_customer_band":      {Type: "integer"},
		"billing_unit":               str(),
		"managed_boundary":           str(),
		"idempotency_required":       {Type: "boolean"},
		"event_type":                 str(),
		"mutation_path":              str(),
	}, "served", "provisioning_available", "deployment_model", "tier", "license_state", "provider_plane_mode", "billing_unit", "managed_boundary", "idempotency_required", "event_type", "mutation_path")
	platformRunMode := object(map[string]*Schema{
		"id":                   str(),
		"label":                str(),
		"packaging":            str(),
		"postgres_mode":        str(),
		"nats_mode":            str(),
		"signer_process_model": str(),
		"tenant_isolation":     str(),
		"intended_use":         str(),
		"evidence_refs":        {Type: "array", Items: str()},
	}, "id", "label", "packaging", "postgres_mode", "nats_mode", "signer_process_model", "tenant_isolation", "intended_use", "evidence_refs")
	platformHostArchive := object(map[string]*Schema{
		"os_arch":          str(),
		"postgres_version": str(),
		"runtime_pin":      str(),
		"runtime_check":    str(),
		"evaluation_only":  {Type: "boolean"},
	}, "os_arch", "postgres_version", "runtime_pin", "runtime_check", "evaluation_only")
	platformAirGap := object(map[string]*Schema{
		"capability":                   str(),
		"served":                       {Type: "boolean"},
		"runtime_egress_guard":         {Type: "boolean"},
		"no_phone_home_default":        {Type: "boolean"},
		"public_telemetry_fail_closed": {Type: "boolean"},
		"cloud_ai_fail_closed":         {Type: "boolean"},
		"data_residency_controls":      {Type: "array", Items: str()},
		"evidence_refs":                {Type: "array", Items: str()},
		"buyer_evidence_receipts":      {Type: "array", Items: str()},
	}, "capability", "served", "runtime_egress_guard", "no_phone_home_default", "public_telemetry_fail_closed", "cloud_ai_fail_closed", "data_residency_controls", "evidence_refs", "buyer_evidence_receipts")
	platformDistributionStatus := object(map[string]*Schema{
		"served":                   {Type: "boolean"},
		"capability":               str(),
		"capabilities":             {Type: "array", Items: str()},
		"control_plane_lineage":    str(),
		"default_evaluation_mode":  str(),
		"production_mode":          str(),
		"offline_license_verifier": {Type: "boolean"},
		"core_audit_and_export":    {Type: "boolean"},
		"run_modes":                {Type: "array", Items: ref("PlatformRunMode")},
		"supported_host_archives":  {Type: "array", Items: ref("PlatformHostArchive")},
		"air_gap":                  ref("PlatformAirGap"),
		"release_gates":            {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"buyer_evidence_receipts":  {Type: "array", Items: str()},
	}, "served", "capability", "capabilities", "control_plane_lineage", "default_evaluation_mode", "production_mode", "offline_license_verifier", "core_audit_and_export", "run_modes", "supported_host_archives", "air_gap", "release_gates", "evidence_refs", "buyer_evidence_receipts")
	enterpriseSupportTier := object(map[string]*Schema{
		"id":                   str(),
		"name":                 str(),
		"coverage":             str(),
		"initial_response_sla": str(),
		"update_cadence_sla":   str(),
		"escalation":           str(),
		"license_mode":         {Type: "string", Enum: featureModes},
		"contract_boundary":    str(),
	}, "id", "name", "coverage", "initial_response_sla", "update_cadence_sla", "escalation", "license_mode", "contract_boundary")
	enterpriseSupportSLATarget := object(map[string]*Schema{
		"severity":             str(),
		"applies_to":           str(),
		"initial_response_sla": str(),
		"update_cadence_sla":   str(),
		"target_restore":       str(),
		"escalation":           str(),
	}, "severity", "applies_to", "initial_response_sla", "update_cadence_sla", "target_restore", "escalation")
	enterpriseProfessionalService := object(map[string]*Schema{
		"id":               str(),
		"name":             str(),
		"engagement_model": str(),
		"deliverables":     {Type: "array", Items: str()},
	}, "id", "name", "engagement_model", "deliverables")
	enterpriseSupportCoverage := object(map[string]*Schema{
		"status": {Type: "string", Enum: []string{SupportOffered, SupportContracted, SupportEvidenced, SupportUnavailable}},
		"item":   str(),
	}, "status", "item")
	enterpriseSupportStatus := object(map[string]*Schema{
		"served":                {Type: "boolean"},
		"capability":            str(),
		"tier":                  {Type: "string", Enum: editionTiers},
		"license_state":         {Type: "string", Enum: editionStates},
		"support_mode":          {Type: "string", Enum: featureModes},
		"license_feature":       str(),
		"contract_boundary":     str(),
		"coverage":              {Type: "array", Items: ref("EnterpriseSupportCoverage")},
		"support_tiers":         {Type: "array", Items: ref("EnterpriseSupportTier")},
		"sla_targets":           {Type: "array", Items: ref("EnterpriseSupportSLATarget")},
		"professional_services": {Type: "array", Items: ref("EnterpriseProfessionalService")},
		"evidence_refs":         {Type: "array", Items: str()},
	}, "served", "capability", "tier", "license_state", "support_mode", "license_feature", "contract_boundary", "coverage", "support_tiers", "sla_targets", "professional_services", "evidence_refs")
	scaleBand := object(map[string]*Schema{
		"id":                 str(),
		"managed_credential": str(),
		"capacity_tier":      str(),
		"topology":           str(),
	}, "id", "managed_credential", "capacity_tier", "topology")
	scaleExecutionLane := object(map[string]*Schema{
		"id":                     str(),
		"subsystem":              str(),
		"worker_pool":            str(),
		"queue":                  str(),
		"bulkhead_env":           {Type: "array", Items: str()},
		"failure_mode":           str(),
		"external_side_effect":   str(),
		"replay_source":          str(),
		"scale_trigger":          str(),
		"hot_path_slo":           str(),
		"operator_control":       str(),
		"backpressure_signal":    str(),
		"measurement":            str(),
		"architecture_invariant": str(),
	}, "id", "subsystem", "worker_pool", "queue", "bulkhead_env", "failure_mode", "external_side_effect", "replay_source", "scale_trigger", "hot_path_slo", "operator_control", "backpressure_signal", "measurement", "architecture_invariant")
	scaleShardPlan := object(map[string]*Schema{
		"id":                  str(),
		"applies_to":          str(),
		"partition_key":       str(),
		"target_shard_size":   {Type: "integer"},
		"max_shard_count":     {Type: "integer"},
		"publication_surface": str(),
	}, "id", "applies_to", "partition_key", "target_shard_size", "max_shard_count", "publication_surface")
	scaleBackpressureRule := object(map[string]*Schema{
		"id":          str(),
		"applies_to":  str(),
		"limit":       str(),
		"reject_mode": str(),
		"signal":      str(),
	}, "id", "applies_to", "limit", "reject_mode", "signal")
	scaleReleaseGate := object(map[string]*Schema{
		"id":       str(),
		"command":  str(),
		"artifact": str(),
		"required": {Type: "boolean"},
	}, "id", "command", "artifact", "required")
	scaleUnitEconomics := object(map[string]*Schema{
		"estimated_cost_per_credential_usd": {Type: "number"},
		"postgres_gib_30_day":               {Type: "number"},
		"jetstream_gib_30_day":              {Type: "number"},
		"events_per_day":                    {Type: "integer"},
	}, "estimated_cost_per_credential_usd", "postgres_gib_30_day", "jetstream_gib_30_day", "events_per_day")
	scaleTenantIsolation := object(map[string]*Schema{
		"storage_enforcement": str(),
		"query_rule":          str(),
		"evidence_refs":       {Type: "array", Items: str()},
	}, "storage_enforcement", "query_rule", "evidence_refs")
	scaleDatastorePosture := object(map[string]*Schema{
		"postgres":  str(),
		"jetstream": str(),
		"rls":       str(),
		"outbox":    str(),
	}, "postgres", "jetstream", "rls", "outbox")
	scaleSignerPosture := object(map[string]*Schema{
		"process_model": str(),
		"transport":     str(),
		"scaling":       str(),
	}, "process_model", "transport", "scaling")
	scaleProjectionPosture := object(map[string]*Schema{
		"replay_floor_events_per_second": {Type: "integer"},
		"max_lag_events":                 {Type: "integer"},
		"rebuild_source":                 str(),
	}, "replay_floor_events_per_second", "max_lag_events", "rebuild_source")
	scaleHotPathSLO := object(map[string]*Schema{
		"id":                        str(),
		"hot_path":                  str(),
		"surface":                   str(),
		"owner":                     str(),
		"benchmark":                 str(),
		"p50_ms":                    {Type: "number"},
		"p95_ms":                    {Type: "number"},
		"p99_ms":                    {Type: "number"},
		"min_throughput_per_second": {Type: "number"},
		"error_budget_percent":      {Type: "number"},
		"max_queue_saturation":      {Type: "number"},
		"max_projection_lag_events": {Type: "integer"},
		"capacity_ref":              str(),
	}, "id", "hot_path", "surface", "owner", "benchmark", "p50_ms", "p95_ms", "p99_ms", "min_throughput_per_second", "error_budget_percent", "max_queue_saturation", "max_projection_lag_events", "capacity_ref")
	scaleCapacityTier := object(map[string]*Schema{
		"id":                                str(),
		"name":                              str(),
		"tenants":                           {Type: "integer"},
		"managed_credentials":               {Type: "integer"},
		"events_per_day":                    {Type: "integer"},
		"postgres_gib_30_day":               {Type: "number"},
		"jetstream_gib_30_day":              {Type: "number"},
		"control_plane_cpu":                 str(),
		"control_plane_memory_gib":          {Type: "integer"},
		"signer_cpu":                        str(),
		"signer_memory_gib":                 {Type: "integer"},
		"estimated_monthly_cost_usd":        {Type: "integer"},
		"estimated_cost_per_credential_usd": {Type: "number"},
		"notes":                             str(),
	}, "id", "name", "tenants", "managed_credentials", "events_per_day", "postgres_gib_30_day", "jetstream_gib_30_day", "control_plane_cpu", "control_plane_memory_gib", "signer_cpu", "signer_memory_gib", "estimated_monthly_cost_usd", "estimated_cost_per_credential_usd", "notes")
	scaleOrchestrationPlan := object(map[string]*Schema{
		"capability":                 str(),
		"served":                     {Type: "boolean"},
		"generated_at":               timestamp(),
		"target_credential_bands":    {Type: "array", Items: ref("ScaleBand")},
		"selected_capacity_tier":     ref("ScaleCapacityTier"),
		"hot_path_slos":              {Type: "array", Items: ref("ScaleHotPathSLO")},
		"execution_lanes":            {Type: "array", Items: ref("ScaleExecutionLane")},
		"shard_plan":                 {Type: "array", Items: ref("ScaleShardPlan")},
		"backpressure_policy":        {Type: "array", Items: ref("ScaleBackpressureRule")},
		"release_gates":              {Type: "array", Items: ref("ScaleReleaseGate")},
		"operator_actions":           {Type: "array", Items: str()},
		"residuals":                  {Type: "array", Items: str()},
		"evidence_refs":              {Type: "array", Items: str()},
		"measurement_artifacts":      {Type: "array", Items: str()},
		"estimated_daily_event_load": {Type: "integer"},
		"estimated_monthly_cost_usd": {Type: "integer"},
		"unit_economics":             ref("ScaleUnitEconomics"),
		"tenant_isolation":           ref("ScaleTenantIsolation"),
		"datastore":                  ref("ScaleDatastorePosture"),
		"signer":                     ref("ScaleSignerPosture"),
		"projection_replay":          ref("ScaleProjectionPosture"),
	}, "capability", "served", "generated_at", "target_credential_bands", "selected_capacity_tier", "hot_path_slos", "execution_lanes", "shard_plan", "backpressure_policy", "release_gates", "operator_actions", "residuals", "evidence_refs", "measurement_artifacts", "estimated_daily_event_load", "estimated_monthly_cost_usd", "unit_economics", "tenant_isolation", "datastore", "signer", "projection_replay")
	issuanceRegion := object(map[string]*Schema{
		"id":             str(),
		"region":         str(),
		"role":           str(),
		"writable_scope": str(),
		"datastore":      str(),
		"event_stream":   str(),
		"signer":         str(),
		"health_signal":  str(),
	}, "id", "region", "role", "writable_scope", "datastore", "event_stream", "signer", "health_signal")
	tenantWriteFence := object(map[string]*Schema{
		"id":               str(),
		"scope":            str(),
		"mechanism":        str(),
		"conflict_outcome": str(),
		"evidence":         str(),
	}, "id", "scope", "mechanism", "conflict_outcome", "evidence")
	regionalIssuanceLane := object(map[string]*Schema{
		"id":                  str(),
		"region":              str(),
		"accepted_traffic":    str(),
		"mutation_fence":      str(),
		"event_append":        str(),
		"outbox_mode":         str(),
		"signer_mode":         str(),
		"backpressure_signal": str(),
		"recovery":            str(),
	}, "id", "region", "accepted_traffic", "mutation_fence", "event_append", "outbox_mode", "signer_mode", "backpressure_signal", "recovery")
	regionalFailoverStep := object(map[string]*Schema{
		"id":      str(),
		"trigger": str(),
		"action":  str(),
		"gate":    str(),
	}, "id", "trigger", "action", "gate")
	activeActiveIssuancePlan := object(map[string]*Schema{
		"capability":              str(),
		"served":                  {Type: "boolean", Description: "True when the reference route is available; it does not prove regional HA is deployed."},
		"evidence_scope":          {Type: "string", Enum: []string{"reference_architecture"}, Description: "This response is a static architecture reference, not observed deployment or failover evidence."},
		"generated_at":            timestamp(),
		"topology":                str(),
		"write_model":             str(),
		"regions":                 {Type: "array", Items: ref("IssuanceRegion"), Description: "Example regional roles, not discovered deployment members."},
		"tenant_write_fences":     {Type: "array", Items: ref("TenantWriteFence")},
		"issuance_lanes":          {Type: "array", Items: ref("RegionalIssuanceLane")},
		"failover_runbook":        {Type: "array", Items: ref("RegionalFailoverStep")},
		"release_gates":           {Type: "array", Items: ref("ScaleReleaseGate")},
		"rpo_seconds":             {Type: "integer", Description: "Reference recovery point target; not measured for this deployment."},
		"rto_seconds":             {Type: "integer", Description: "Reference recovery time target; not measured for this deployment."},
		"operator_actions":        {Type: "array", Items: str()},
		"residuals":               {Type: "array", Items: str()},
		"evidence_refs":           {Type: "array", Items: str()},
		"architecture_invariants": {Type: "array", Items: str()},
	}, "capability", "served", "evidence_scope", "generated_at", "topology", "write_model", "regions", "tenant_write_fences", "issuance_lanes", "failover_runbook", "release_gates", "rpo_seconds", "rto_seconds", "operator_actions", "residuals", "evidence_refs", "architecture_invariants")
	managedTenantReq := object(map[string]*Schema{
		"tenant_id":              uuid(),
		"name":                   str(),
		"region":                 str(),
		"data_residency":         str(),
		"plan":                   str(),
		"support_tier":           str(),
		"slo_tier":               str(),
		"allow_unassigned_names": {Type: "boolean", Description: "Registers a second tenant although no DNS names are assigned to the tenants that would share the built-in issuing CA, and the first tenant's certificates from it then no longer renew. Without it such a request answers 409 tenant_names_unassigned."},
	}, "tenant_id", "name")
	managedTenant := object(map[string]*Schema{
		"tenant_id":          uuid(),
		"name":               str(),
		"provider_tenant_id": uuid(),
		"deployment_model":   str(),
		"managed":            {Type: "boolean"},
		"region":             str(),
		"data_residency":     str(),
		"plan":               str(),
		"support_tier":       str(),
		"slo_tier":           str(),
		"provisioned_by":     str(),
		"created_at":         timestamp(),
		"event_sequence":     {Type: "integer"},
	}, "tenant_id", "name", "provider_tenant_id", "deployment_model", "managed", "created_at", "event_sequence")
	nhiReviewItemReq := object(map[string]*Schema{
		"item_id": uuid(), "nhi_id": str(), "nhi_kind": str(), "display_name": str(),
		"owner_ref": str(), "resource": str(), "entitlement": str(), "risk": str(),
		"evidence_refs": {Type: "array", Items: str()},
	}, "nhi_id", "nhi_kind", "resource", "entitlement")
	nhiReviewCampaignStartReq := object(map[string]*Schema{
		"name": str(), "scope": str(), "reviewer_subject": str(),
		"due_at": timestamp(), "items": {Type: "array", Items: ref("NHIReviewItemRequest")},
		"single_operator": {Type: "boolean", Description: "the tenant's only operator names themself the reviewer, while single-operator mode holds (refused under regulated governance)"},
	}, "name", "items")
	nhiReviewDecisionReq := object(map[string]*Schema{
		"decision":         {Type: "string", Enum: []string{"certified", "revoked", "exception"}},
		"reviewer_subject": str(), "reason": str(),
		"decision_evidence_refs": {Type: "array", Items: str()},
		"next_review_days":       {Type: "integer", Description: "keep decisions: days until the next review, 1-730 (default 90)"},
	}, "decision")
	// Q1-L2: an operator's retry of a failed review revocation.
	nhiReviewRevocationRetryReq := object(map[string]*Schema{
		"reason": {Type: "string", Description: "Why the revocation is retried now, at most 200 characters; recorded with the retry."},
	}, "reason")
	nhiReviewItem := object(map[string]*Schema{
		"item_id": uuid(), "nhi_id": str(), "nhi_kind": str(), "display_name": str(),
		"owner_ref": str(), "resource": str(), "entitlement": str(), "risk": str(),
		"evidence_refs": {Type: "array", Items: str()},
		"status":        {Type: "string", Enum: []string{"pending", "certified", "revoked", "exception"}},
		"decision_by":   str(), "decision_reason": str(),
		"decision_evidence_refs": {Type: "array", Items: str()},
		"decided_at":             timestamp(), "created_at": timestamp(), "updated_at": timestamp(),
		"revocation_status": {Type: "string", Enum: []string{"requested", "manual", "failed", "closed"},
			Description: "what trstctl did about a revoke decision; closed only once the credential reads revoked"},
		"revocation_detail": str(), "revocation_requested_at": timestamp(), "closed_at": timestamp(),
		"closing_evidence": {Type: "string", Description: "what showed the credential revoked, or that trstctl no longer holds it"},
		"closed_as":        {Type: "string", Enum: []string{"revoked", "gone"}, Description: "why a closed revoke item closed: its credential read revoked, or trstctl no longer holds its record (gone)"},
		"next_review_at":   {Type: "string", Format: "date-time", Description: "a keep decision's next review date; no upstream right changed"},
	}, "item_id", "nhi_id", "nhi_kind", "display_name", "resource", "entitlement", "risk", "evidence_refs", "status", "created_at", "updated_at")
	// Q1: a campaign generated from the access graph or stale owner attestations.
	nhiReviewGenerateReq := object(map[string]*Schema{
		"name":             str(),
		"source":           {Type: "string", Enum: []string{"people_and_keys", "graph_reachers", "stale_owner_attestation", "pam_accounts"}},
		"target":           {Type: "string", Description: "graph_reachers: the graph node whose reachers to review"},
		"older_than_days":  {Type: "integer", Description: "stale_owner_attestation: attested longer ago than this (default: the attestation cadence). Owners with no application or environment, which cannot be attested, are always listed."},
		"reviewer_subject": str(), "due_at": timestamp(),
		"single_operator": {Type: "boolean", Description: "the tenant's only operator names themself the reviewer, while single-operator mode holds (refused under regulated governance)"},
	}, "name", "source")
	nhiReviewGenerateResp := object(map[string]*Schema{
		"campaign": ref("NHIReviewCampaign"),
		"coverage": object(map[string]*Schema{
			"sources": {Type: "array", Items: str()}, "not_covered": {Type: "array", Items: str()}, "note": str(),
		}, "sources", "not_covered", "note"),
	}, "campaign")
	nhiReviewCampaign := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(), "scope": str(),
		"reviewer_subject": str(), "requested_by": str(),
		"sole_operator":   {Type: "boolean", Description: "the requester is also the reviewer, as the tenant's only operator"},
		"status":          {Type: "string", Enum: []string{"open", "completed"}},
		"due_at":          timestamp(),
		"item_count":      {Type: "integer"},
		"pending_count":   {Type: "integer"},
		"certified_count": {Type: "integer"},
		"revoked_count":   {Type: "integer"},
		"exception_count": {Type: "integer"},
		"created_at":      timestamp(),
		"updated_at":      timestamp(),
		"completed_at":    timestamp(),
		"items":           {Type: "array", Items: ref("NHIReviewItem")},
	}, "id", "tenant_id", "name", "scope", "reviewer_subject", "requested_by", "status", "item_count", "pending_count", "certified_count", "revoked_count", "exception_count", "created_at", "updated_at")
	pqcCampaignStartReq := object(map[string]*Schema{
		"id": uuid(), "name": str(), "owner": str(), "deadline": timestamp(), "wave": str(),
		"readiness_criteria": {Type: "array", Items: str()},
		"finding_ids":        {Type: "array", Items: uuid()},
	}, "name", "owner", "deadline", "wave", "readiness_criteria", "finding_ids")
	pqcCampaignUpdateReq := object(map[string]*Schema{
		"owner": str(), "deadline": timestamp(), "wave": str(),
		"readiness_criteria":      {Type: "array", Items: str()},
		"readiness_status":        {Type: "string", Enum: []string{"pending", "passed", "blocked"}},
		"readiness_evidence_refs": {Type: "array", Items: str()},
	})
	pqcCampaignReadinessReq := object(map[string]*Schema{
		"status":        {Type: "string", Enum: []string{"pending", "passed", "blocked"}},
		"evidence_refs": {Type: "array", Items: str()},
	}, "status")
	campaignFindingDispositionReq := object(map[string]*Schema{
		"disposition":      {Type: "string", Enum: []string{"remediated", "excepted"}},
		"method":           str(),
		"reason":           str(),
		"evidence_refs":    {Type: "array", Items: str()},
		"evidence_digests": {Type: "array", Items: str()},
	}, "disposition", "method", "reason", "evidence_digests")
	pqcCampaignCloseReq := object(map[string]*Schema{"closed_by": str()})
	pqcCampaignFinding := object(map[string]*Schema{
		"finding_id": uuid(), "finding_digest": str(), "readiness_digest": str(), "kind": str(), "location": str(),
		"algorithm": str(), "key_bits": {Type: "integer"}, "protocol": str(), "cipher": str(),
		"disposition":        {Type: "string", Enum: []string{"pending", "remediated", "excepted"}},
		"remediation_method": str(), "disposition_reason": str(),
		"evidence_refs":    {Type: "array", Items: str()},
		"evidence_digests": {Type: "array", Items: str()},
		"dispositioned_at": timestamp(),
	}, "finding_id", "finding_digest", "kind", "location", "disposition", "evidence_refs", "evidence_digests")
	pqcCampaignClosure := object(map[string]*Schema{
		"format": str(), "signed_closure": str(),
		"public_jwks": {Type: "object", AdditionalProperties: &Schema{}},
	}, "format", "signed_closure", "public_jwks")
	pqcCampaign := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(), "owner": str(),
		"deadline": timestamp(), "wave": str(),
		"readiness_criteria":            {Type: "array", Items: str()},
		"readiness_status":              {Type: "string", Enum: []string{"pending", "passed", "blocked"}},
		"readiness_evidence_refs":       {Type: "array", Items: str()},
		"status":                        {Type: "string", Enum: []string{"open", "closed"}},
		"finding_count":                 {Type: "integer"},
		"pending_count":                 {Type: "integer"},
		"remediated_count":              {Type: "integer"},
		"excepted_count":                {Type: "integer"},
		"automated_execution_available": {Type: "boolean"},
		"automated_execution_note":      str(),
		"created_at":                    timestamp(), "updated_at": timestamp(), "closed_at": timestamp(),
		"findings": {Type: "array", Items: ref("PQCMigrationCampaignFinding")},
		"closure":  ref("PQCMigrationCampaignClosure"),
	}, "id", "tenant_id", "name", "owner", "deadline", "wave", "readiness_criteria", "readiness_status", "readiness_evidence_refs", "status", "finding_count", "pending_count", "remediated_count", "excepted_count", "automated_execution_available", "automated_execution_note", "created_at", "updated_at")
	pqcPilotTarget := object(map[string]*Schema{
		"target_id": str(), "address": str(), "server_name": str(), "connector": str(), "fingerprint": str(),
		"observed_addresses": {Type: "array", Items: str(), Description: "where an observer sees the target's traffic when NAT or a " +
			"load balancer sits in front of address (host:port, at most 16): observed traffic there counts for the target (X3-L2)"},
	}, "target_id", "address", "fingerprint")
	pqcPilotWaveReq := object(map[string]*Schema{
		"name": str(), "targets": {Type: "array", Items: ref("PQCPilotTarget")},
	}, "name", "targets")
	pqcPilotStartReq := object(map[string]*Schema{
		"id": uuid(), "name": str(), "authority_id": str(), "timeout_seconds": {Type: "integer"},
		"waves":                           {Type: "array", Items: ref("PQCPilotWaveRequest")},
		"require_observed_traffic":        {Type: "boolean"},
		"observed_traffic_window_seconds": {Type: "integer"},
	}, "name", "authority_id", "waves")
	pqcPilotTraffic := object(map[string]*Schema{
		"outcome":    {Type: "string", Enum: []string{"observed", "unobserved"}},
		"finding_id": str(), "server": str(), "tls_version": str(), "group": str(), "pq_hybrid": {Type: "boolean"},
		"last_seen": timestamp(),
	}, "outcome")
	pqcPilotResult := object(map[string]*Schema{
		"target_id": str(), "outcome": {Type: "string", Enum: []string{"negotiated", "rejected", "unreachable", "not_attempted"}},
		"handshake_ms": {Type: "integer"}, "chain_bytes": {Type: "integer"}, "detail": str(), "evidence_digest": str(),
		"observed_at": timestamp(), "traffic": ref("PQCPilotTraffic"),
	}, "target_id", "outcome", "handshake_ms", "chain_bytes", "observed_at")
	pqcPilotVerdict := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "halt": {Type: "boolean"}, "summary": str(),
		"negotiated": {Type: "integer"}, "rejected": {Type: "integer"}, "unreachable": {Type: "integer"}, "not_attempted": {Type: "integer"},
		"awaiting_traffic": {Type: "integer"}, "unobserved": {Type: "integer"},
	}, "ready", "halt", "summary", "negotiated", "rejected", "unreachable", "not_attempted")
	pqcPilotWave := object(map[string]*Schema{
		"index": {Type: "integer"}, "name": str(),
		"status":          {Type: "string", Enum: []string{"pending", "probing", "awaiting_traffic", "assessed", "skipped"}},
		"targets":         {Type: "array", Items: ref("PQCPilotTarget")},
		"outbox_id":       {Type: "integer"},
		"idempotency_key": str(),
		"results":         {Type: "array", Items: ref("PQCPilotResult")},
		"verdict":         ref("PQCPilotVerdict"),
		"dispatched_at":   timestamp(), "assessed_at": timestamp(), "traffic_checked_at": timestamp(),
	}, "index", "name", "status", "targets")
	pqcPilot := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(), "authority_id": str(), "requested_by": str(),
		"status":          {Type: "string", Enum: []string{"running", "halted", "completed"}},
		"wave_count":      {Type: "integer"},
		"current_wave":    {Type: "integer"},
		"halted_at_wave":  str(),
		"verdict_summary": str(),
		"signed_report":   {Type: "object", AdditionalProperties: &Schema{}},
		"created_at":      timestamp(), "updated_at": timestamp(), "finished_at": timestamp(),
		"waves":                           {Type: "array", Items: ref("PQCPilotWave")},
		"require_observed_traffic":        {Type: "boolean"},
		"observed_traffic_window_seconds": {Type: "integer"},
	}, "id", "tenant_id", "name", "status", "wave_count", "current_wave", "created_at", "updated_at")
	accessChangeRequestCreateReq := object(map[string]*Schema{
		"id": uuid(), "requested_action": {Type: "string", Enum: []string{"grant", "modify", "revoke", "rotate", "deploy", "break_glass"}},
		"requester_subject": str(), "nhi_id": str(), "nhi_kind": str(), "display_name": str(),
		"owner_ref": str(), "resource": str(), "entitlement": str(), "change_ref": str(),
		"change_system": str(), "change_url": str(), "risk": str(), "reason": str(),
		"evidence_refs": {Type: "array", Items: str()}, "required_approvals": {Type: "integer"},
	}, "requested_action", "nhi_id", "nhi_kind", "resource", "entitlement", "change_ref", "reason")
	accessChangeDecisionReq := object(map[string]*Schema{
		"decision":         {Type: "string", Enum: []string{"approved", "denied"}},
		"approver_subject": str(), "reason": str(), "single_operator": {Type: "boolean"},
		"decision_evidence_refs": {Type: "array", Items: str()},
	}, "decision")
	accessChangeDecision := object(map[string]*Schema{
		"request_id": uuid(), "approver_subject": str(),
		"decision": {Type: "string", Enum: []string{"approved", "denied"}},
		"reason":   str(), "decision_evidence_refs": {Type: "array", Items: str()},
		"decided_at": timestamp(), "sole_operator": {Type: "boolean"},
	}, "request_id", "approver_subject", "decision", "decision_evidence_refs", "decided_at")
	accessChangeRequest := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(),
		"requested_action":  {Type: "string", Enum: []string{"grant", "modify", "revoke", "rotate", "deploy", "break_glass"}},
		"requester_subject": str(), "nhi_id": str(), "nhi_kind": str(), "display_name": str(),
		"owner_ref": str(), "resource": str(), "entitlement": str(), "change_ref": str(),
		"change_system": str(), "change_url": str(), "risk": str(), "reason": str(),
		"evidence_refs":      {Type: "array", Items: str()},
		"status":             {Type: "string", Enum: []string{"pending", "approved", "denied"}},
		"required_approvals": {Type: "integer"},
		"approval_count":     {Type: "integer"},
		"created_at":         timestamp(),
		"updated_at":         timestamp(),
		"completed_at":       timestamp(),
		"decisions":          {Type: "array", Items: ref("AccessChangeDecision")},
	}, "id", "tenant_id", "requested_action", "requester_subject", "nhi_id", "nhi_kind", "display_name", "resource", "entitlement", "change_ref", "change_system", "risk", "reason", "evidence_refs", "status", "required_approvals", "approval_count", "created_at", "updated_at")

	kubernetesCertificateProvenance := object(map[string]*Schema{
		"cluster_id": str(), "namespace": str(),
		"request_name": str(), "request_uid": str(),
		"certificate_name": str(), "certificate_uid": str(),
		"fingerprint": str(), "controller_id": uuid(), "report_id": uuid(),
		"observed_at": timestamp(),
		"source":      {Type: "string", Enum: []string{"cert-manager", "native"}, Description: "Which kind of object asked for the certificate: a cert-manager CertificateRequest, or trstctl's own Certificate (which is then its own request: both names and UIDs are the Certificate's)."},
	}, "cluster_id", "namespace", "request_name", "request_uid", "certificate_name", "certificate_uid", "fingerprint", "controller_id", "report_id", "observed_at", "source")
	kubernetesCertificateProvenance.Description = "Authenticated enrolled-agent observation linking an exact issued leaf fingerprint to a cert-manager CertificateRequest and its controller-owned Certificate UID, or to a trstctl Certificate. Retained across request garbage collection. Does not prove Secret delivery or a served workload endpoint."
	inventoryStatusSchema := &Schema{Type: "string", Enum: []string{"active", "superseded", "revoked", "expired", "not_yet_valid", "not_found", "trust_anchor"}, Description: "Inventory state at read time. Revoked, superseded, not_found (a scan no longer finds it) and trust_anchor (a root that a host trusts) take precedence. Active means no known date boundary excludes the leaf. It does not prove trust, complete dates or a live deployment."}
	lifecycleStatusSchema := &Schema{Type: "string", Enum: []string{"active", "superseded", "revoked", "not_found", "trust_anchor"}, Description: "Recorded lifecycle state independent of the clock. Check status for expiry or a future validity start."}
	renewalWaitSchema := object(map[string]*Schema{
		"identity_id": uuid(), "name": str(),
		"agent_id":   {Type: "string", Description: "Left out for a caller without agents:read."},
		"agent_name": {Type: "string", Description: "Left out for a caller without agents:read."},
		"since":      {Type: "string", Format: "date-time", Description: "When the agent stopped answering. Left out for an agent that never answered, and for a caller without agents:read."},
		"reason":     {Type: "string", Enum: []string{waitAgentAbsent, waitAgentNotGranted, waitProfileUnusable, waitClaimsPaused, waitAgentNotStarted, waitPathNotPermitted}, Description: "Why the agent does not install. Left out for a caller without agents:read."},
		"detail":     {Type: "string", Description: "Who the certificate waits for, why, and what to do."},
	}, "identity_id", "name", "detail")
	certificate := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "owner_id": uuid(), "subject": str(),
		"renewal_waits":         ref("RenewalWait"),
		"owner_acceptance":      {Type: "string", Enum: []string{"accepted", "not_answered", "declined", "offboarded", "not_asked"}, Description: "Whether the person responsible in the owner record accepted. Read the owner's responsibility for the reason."},
		"identity_ids":          {Type: "array", Items: uuid(), Description: "Managing identities proved by retained issuance or successful delivery evidence. Returned by certificate inventory list/detail reads. Absent means no resolved binding; multiple values require explicit selection. Never inferred from a name or owner."},
		"kubernetes_provenance": {Type: "array", Items: ref("KubernetesCertificateProvenance"), Description: "Exact authenticated cert-manager request/Certificate UID observations for this issued fingerprint; absent when unobserved. Not deployment verification."},
		"sans":                  {Type: "array", Items: str()}, "issuer": str(), "serial": str(),
		"fingerprint": str(), "key_algorithm": str(), "not_before": timestamp(), "not_after": timestamp(),
		"key_bits":            {Type: "integer", Description: "Public key size in bits; omitted when unknown."},
		"signature_algorithm": {Type: "string", Description: "Algorithm the issuer signed the certificate with, for example SHA256-RSA; omitted when unknown."},
		"deployment_location": str(), "source": str(), "created_at": timestamp(),
		"replaced_at_address":       {Type: "string", Description: "Where a scan read another certificate in place of this one. Omitted for a certificate that is still served, and for one that a renewal by trstctl replaced."},
		"replaced_at":               {Type: "string", Format: "date-time", Description: "When the scan that showed the replacement finished."},
		"proposed_owner_id":         {Type: "string", Format: "uuid", Description: "The owner of the certificate that this one replaced at an address. It is a proposal: this certificate has no owner until a person assigns one."},
		"enrollment_protocol":       {Type: "string", Description: "The path that issued the certificate: api, acme, est, scep, cmp or agent. Omitted when it was not recorded"},
		"profile_name":              {Type: "string", Description: "The certificate profile that the enrollment protocol applied when trstctl issued the certificate. Omitted when it is not known"},
		"issued_by_trstctl":         {Type: "boolean", Description: "True when trstctl issued the certificate, over a protocol or by request, and not only found it"},
		"ca_signed_for_outside_key": {Type: "boolean", Description: "True for a CA certificate that a served CA signed for a key held outside trstctl. trstctl cannot renew it; revoking it ends everything below it."},
		"client_renewal":            {Type: "string", Description: "The client that renews the certificate itself: ACME, EST, SCEP, CMP or Kubernetes. Omitted when trstctl or a person renews it"},
		"came_back_unowned":         {Type: "boolean", Description: "This certificate came back from the CA after a restore and has no owner: nobody renews it. Assign an owner"},
		"needs_action":              {Type: "boolean", Description: "Whether a person has to look at this active certificate. The health counts and the alerts use the same rule"},
		"replaces_id":               {Type: "string", Format: "uuid", Description: "The certificate that this one replaced, when the renewal is known"},
		"replaced_by_id":            {Type: "string", Format: "uuid", Description: "The certificate that replaced this one, when the renewal is known or a scan read it at the same address"},
		"expected_ephemeral_expiry": {Type: "boolean", Description: "True for a certificate that is meant to end, by its immutable issuance command: a just-in-time certificate, one that a workload got by attestation, or a brokered agent's credential. Inventory and audit retain it, but it is not actionable renewal or owner-gap work."},
		"status":                    inventoryStatusSchema,
		"lifecycle_status":          lifecycleStatusSchema,
		"last_seen_at":              {Type: "string", Format: "date-time", Description: "When a scan last listed a certificate that is no longer found."},
		"last_seen_place":           {Type: "string", Description: "Where a scan last listed a certificate that is no longer found."},
		"revocation_pending":        {Type: "boolean", Description: "An exact local issuer revocation command is authoritative while its event projection is pending; OCSP Good and predecessor CRLs are refused."},
		"revocation_refusal": object(map[string]*Schema{"authority_id": str(), "answer": {Type: "string", Description: "What the CA said, without anything that was sent to it."},
			"refused_at": timestamp()}, "authority_id", "answer", "refused_at"),
		"revoked_at":        timestamp(),
		"revocation_reason": str(),
		// B5: per-certificate key custody. Empty means UNRECORDED, which is a
		// distinct answer from any observation.
		"key_origin":             {Type: "string", Enum: []string{"", "requester", "host_agent", "device", "appliance", "control_plane", "signer"}},
		"key_storage":            {Type: "string", Enum: []string{"", "locked_memory", "sealed_store", "file", "os_store", "pkcs11", "device_bound", "service", "kubernetes_secret", "appliance"}},
		"key_exportable":         {Type: "string", Enum: []string{"", "exportable", "non_exportable"}},
		"key_generated_by":       str(),
		"issuing_external_ca_id": {Type: "string", Description: "The configured external CA that issued this certificate, when one did."},
		"key_origin_derivation": {Type: "string", Enum: []string{"protocol_enrollment", "pqc_migration_reissue", "identity_issuance", "identity_renewal", "kubernetes_auto_issuance", "ephemeral_credential", "attested_svid", "agent_broker", "external_ca_order"},
			Description: "Set only when key_origin was derived from this certificate's retained issuance event because it was issued before its path recorded custody: the rule that proves it. Absent when the origin was recorded at issuance or is unrecorded."},
		"key_origin_proof_event_id": {Type: "string", Description: "The retained issuance event that proves a derived key_origin."},
		"custody_summary":           str(),
		"already_known":             {Type: "boolean", Description: "Set only on the answer to an import of a certificate the inventory already held. The import is an observation and never replaces the recorded owner."},
		"owner_kept":                {Type: "string", Description: "Set with already_known: the owner the certificate keeps."},
		"owner_change":              {Type: "string", Description: "Set when an import named a different owner than the one kept: the command that changes the owner."},
		"key_observations":          {Type: "array", Items: ref("CertificateKeyObservation"), Description: "A121: private-key files host agents reported whose public key matches this certificate, newest first (detail reads only). Where a matching key was seen, from the agent's metadata-only report; not a custody record. Absent when none was reported or the certificate's bytes are not held."},
		"deployments": {Type: "array", Description: "Destinations that trstctl put this certificate on, the newest delivery first (detail reads only, for a caller with connectors:read).", Items: object(map[string]*Schema{
			"connector": str(), "target": str(), "at": timestamp(),
			"verified": {Type: "boolean", Description: "whether the destination was seen presenting the certificate after a delivery"},
			"now":      {Type: "string", Enum: []string{store.DestinationReplaced, store.DestinationRemoved, store.DestinationStillDeployed, store.DestinationFailed, store.DestinationFilesChanged}, Description: "what the destination holds since"},
		}, "connector", "target", "at", "verified", "now")},
		"holders": {Type: "array", Description: "The units of destinations that hold this certificate now, such as one firewall or one server (detail reads only, for a caller with connectors:read).", Items: object(map[string]*Schema{
			"destination_id": str(), "destination": str(), "unit_id": str(), "unit": str(), "kind": str(),
			"state": {Type: "string", Enum: []string{"active", "beside"}, Description: "beside: the place holds another certificate too."},
			"since": timestamp(), "seen_at": timestamp(),
		}, "destination_id", "unit_id", "state", "since", "seen_at")},
		"key_copies": {Type: "array", Description: "The destinations that an ordered rollout sent a copy of this private key to, sealed for the agent named (detail reads only, for a caller with connectors:read).", Items: object(map[string]*Schema{
			"run_id": str(), "destination_id": str(), "destination": str(), "agent_id": str(), "made_at": timestamp(),
		}, "run_id", "destination_id", "agent_id", "made_at")},
		"rollout_runs": {Type: "array", Description: "The runs of ordered rollouts that brought this certificate into service (new) or replaced it (old), newest first (detail reads only, for a caller with connectors:read).", Items: object(map[string]*Schema{
			"run_id": str(), "rollout_id": str(), "rollout": str(), "as": {Type: "string", Enum: []string{"new", "old"}},
			"step": str(), "status": str(), "started_at": timestamp(), "ended_at": timestamp(),
		}, "run_id", "rollout_id", "as", "step", "status", "started_at")},
		"places_not_shown": {Type: "integer", Description: "How many more places hold this certificate than places lists (detail reads only)."},
		"places": {Type: "array", Description: "The places that hold this certificate now, newest first (detail reads only, for a caller with discovery:read): discovery findings that the last scan of their place still showed, and endpoints where trstctl saw it served. A place that nothing has read since stays, with the time it was last seen.", Items: object(map[string]*Schema{
			"source":  {Type: "string", Enum: []string{"discovery", "verified", "firewall"}, Description: "discovery: a finding with this fingerprint. verified: an endpoint where trstctl saw it served. firewall: a firewall that also holds the certificate for SSL Inbound Inspection, as the newest run of its inspection source found it; server then names the firewall and the rule."},
			"address": str(), "server": {Type: "string", Description: "The discovery source or deployment target that names the place."}, "seen_at": timestamp(),
			"managed": {Type: "boolean", Description: "Whether trstctl manages the place: a verified endpoint, or a finding that was claimed."},
		}, "source", "address", "seen_at", "managed")},
		"revocation_observations": {Type: "array", Items: ref("RevocationEndpointHealth"),
			Description: "Relay-verified CRL and OCSP answers that name this certificate, newest first (detail reads only): checks of its own serial when it is known only from a scan, and endpoint checks it represents."},
		"transparency": {Type: "array", Items: ref("CertificateTransparencyEntry"),
			Description: "What each Certificate Transparency log answered for this certificate's submissions, newest first (detail reads only)."},
		"certificate_bytes_held": {Type: "boolean", Description: "Whether trstctl holds the certificate itself, not only what was recorded about it. A row without its bytes cannot take part in cross-authority reconciliation until they are recovered."},
		"public_chain_state":     {Type: "string", Enum: []string{"chain", "leaf_only", "unavailable", "inconsistent"}, Description: "Certificate detail only. The saved issuance contains the leaf and one or more issuers, only the leaf, no verifiable issuance record, or conflicting data. This does not establish current trust or deployment."},
		"certificate_pem":        {Type: "string", Description: "Only on a successful getCertificate with include_public_chain=true. Public certificate first, followed by any issuer certificates saved with this exact issuance. Never includes a private key."},
		"der_recovery":           ref("CertificateDERRecoveryRecord"),
	}, "id", "tenant_id", "subject", "fingerprint", "status")
	certificateDERRecoveryRecord := object(map[string]*Schema{
		"method":       {Type: "string", Enum: []string{"ca_ledger", "endpoint"}},
		"evidence":     {Type: "string", Description: "The CA mint event that retained the certificate, or the endpoint address that served it."},
		"recovered_at": timestamp(),
	}, "method", "evidence", "recovered_at")
	certificateDERRecoveryRequest := object(map[string]*Schema{
		"method": {Type: "string", Enum: []string{"ca_ledger", "endpoint"},
			Description: "ca_ledger: a mint of this tenant's CAs that retained the certificate, found by the row's serial. endpoint: the certificate the row's host:port deployment location serves, dialed by the control plane."},
		"allow_private_endpoint": {Type: "boolean", Description: "Allow the endpoint method to dial a private address; requires egress:private and private_egress_cidrs."},
		"private_egress_cidrs":   {Type: "array", Items: str()},
	}, "method")
	certificateDERRecovery := object(map[string]*Schema{
		"certificate_id": uuid(), "fingerprint": str(),
		"method": {Type: "string", Enum: []string{"ca_ledger", "endpoint"}},
		"outcome": {Type: "string", Enum: []string{"recovered", "already_held", "not_found", "mismatch", "unreachable", "private_address"},
			Description: "recovered: bytes that hash to the row's fingerprint were attached; already_held: the row had them; not_found: no mint retained them or the row records no endpoint; mismatch: the endpoint serves another certificate; unreachable: the endpoint could not be read; private_address: its name leads to a private address, and the request may be sent again with exactly that address allowed."},
		"evidence": str(), "detail": str(),
		"private_address":     {Type: "string", Description: "With outcome private_address: the address the name led to. Send allow_private_endpoint with this address alone in private_egress_cidrs to read from it."},
		"relay_read_possible": {Type: "boolean", Description: "With outcome private_address: an agent with the network role is online and its scans keep certificates, so a network scan of the endpoint from that agent reads it too."},
	}, "certificate_id", "fingerprint", "method", "outcome")
	certificateTransparencyEntry := object(map[string]*Schema{
		"submission_id": uuid(), "log_url": str(),
		"log_id":        {Type: "string", Description: "The log id the SCT names: hex SHA-256 of the log's public key."},
		"entry_type":    {Type: "string", Enum: []string{"certificate", "precertificate"}},
		"sct_timestamp": {Type: "string", Format: "date-time"},
		"sct_status": {Type: "string", Enum: []string{"verified", "invalid", "unverified"},
			Description: "verified: the SCT's signature checked against the log key the submission named; invalid: it did not, or the SCT was malformed (sct_reason says which); unverified: no key was named for the log, or the SCT cannot be checked from the chain submitted (sct_reason says which)."},
		"sct_reason": str(),
		"inclusion_status": {Type: "string", Enum: []string{"pending", "verified", "not_included", "proof_invalid", "not_checked"},
			Description: "verified: the log's audit path leads from the entry to the root of a signed tree head checked against the log key; pending: not proven yet; not_included: a tree head the log signed after its maximum merge delay does not include the entry; proof_invalid: the proof or the tree head did not verify; not_checked: the SCT did not verify or the log serves no RFC 6962 proofs."},
		"inclusion_reason":     str(),
		"leaf_index":           {Type: "integer", Format: "int64"},
		"tree_size":            {Type: "integer", Format: "int64"},
		"root_hash":            str(),
		"inclusion_checked_at": {Type: "string", Format: "date-time"},
	}, "submission_id", "log_url", "entry_type", "sct_timestamp", "sct_status", "inclusion_status")
	verificationSuggestionEvidence := object(map[string]*Schema{
		"finding_id": uuid(), "run_id": uuid(), "source_id": uuid(), "fingerprint": str(), "discovered_at": timestamp(),
	}, "finding_id", "run_id", "source_id", "fingerprint", "discovered_at")
	verificationSuggestion := object(map[string]*Schema{
		"address":   {Type: "string", Description: "host:port where a discovery scan saw a certificate delivered to this target."},
		"last_seen": timestamp(),
		"evidence":  {Type: "array", Items: ref("VerificationSuggestionEvidence"), Description: "The newest findings that saw it, at most five."},
	}, "address", "last_seen", "evidence")
	verificationSuggestions := object(map[string]*Schema{
		"target_id": uuid(), "target_revision": str(), "verify_address": str(), "verify_server_name": str(),
		"suggestions": {Type: "array", Items: ref("VerificationSuggestion"), Description: "Newest first, at most 20. Empty when no scan saw a certificate delivered to this target."},
		"note":        str(),
	}, "target_id", "target_revision", "suggestions", "note")
	verificationAddressConfirmation := object(map[string]*Schema{
		"address":         {Type: "string", Description: "A suggested host:port; an address no finding suggests answers 409 (set any other address by updating the target)."},
		"server_name":     {Type: "string", Description: "The TLS server name verification sends; optional."},
		"target_revision": {Type: "string", Description: "The target revision the suggestions were read at; a changed target answers 409."},
	}, "address", "target_revision")
	certificateKeyObservation := object(map[string]*Schema{
		"agent": str(), "path": str(), "file_mode": str(), "encrypted": {Type: "boolean"}, "key_format": str(),
		"first_observed": timestamp(), "last_observed": timestamp(),
	}, "agent", "path", "encrypted", "first_observed", "last_observed")
	identityIssuanceResult := object(map[string]*Schema{
		"issuance_failure_code":   {Type: "string", Description: "Last safe signing diagnosis while no certificate is recorded. A pending command can have a failed attempt. No code authorizes resubmission."},
		"issuance_failure_detail": {Type: "string", Description: "The sentence of the certificate profile rule that refused the request, when issuance_failure_code is certificate_profile_refused. At most 512 bytes."},
		"identity_id":             uuid(), "request_key": str(),
		"state":       {Type: "string", Enum: []string{"pending", "issued", "failed", "unavailable", "cancelled"}},
		"certificate": ref("Certificate"), "certificate_pem": str(),
		"retry": object(map[string]*Schema{"allowed": {Type: "boolean"}, "reason": str(), "vault_refusal_sha256": {Type: "string", Pattern: "^[a-f0-9]{64}$", Description: "Digest of the administrator-supplied Vault refusal. Sending the exact current digest explicitly authorizes one new signing attempt after issuer verification. Omit for read-only certificate recovery."}}, "allowed", "reason"),
		"delivery": object(map[string]*Schema{
			"status":   {Type: "string", Enum: []string{"pending", "processing", "delivered", "failed", "cancelled"}},
			"attempts": {Type: "integer"},
		}, "status", "attempts"),
	}, "identity_id", "request_key", "state")
	identityIssuanceResult.Description = "Exact accepted issuance and its recorded public certificate. Failed means the worker exhausted automatic attempts. Check the issuer before retrying. Unavailable means no recorded leaf and either missing delivery evidence or a completed worker without a signing result. Cancelled means the job stopped after revocation or retirement and cannot be retried. Pending includes the exact agent job for a host-generated key. A recorded certificate takes precedence over worker status. Verify delivery and the live listener separately. Reads never retry issuance."
	identityDeploymentEvidence := object(map[string]*Schema{
		"identity_id": uuid(), "read_at": timestamp(),
		"receipt": ref("ConnectorDelivery"), "certificate": ref("Certificate"),
	}, "identity_id", "read_at")
	firstIssuanceRetryRequest := object(map[string]*Schema{"request_key": str(), "reason": str(), "confirmed_certificate_sha256": {Type: "string", Description: "After a failed first installation: your answer about the certificate on the destination, as for an enrollment. Leave request_key empty then."}, "vault_refusal_sha256": {Type: "string", Pattern: "^[a-f0-9]{64}$", Description: "Digest of the administrator-supplied Vault refusal. Sending the exact current digest explicitly authorizes one new signing attempt after issuer verification. Omit for read-only certificate recovery."}}, "reason")
	firstIssuanceRetryRequest.Description = "request_key names the failed issuance. Leave it out after a CA sent a certificate that the rule refused: the identity names the order, and one more is made."
	firstIssuanceRetry := object(map[string]*Schema{
		"identity_id": uuid(), "request_key": str(), "retry_event_id": str(),
		"state":    {Type: "string", Enum: []string{"pending"}},
		"attempts": {Type: "integer"}, "attempt_grant": {Type: "integer"},
	}, "identity_id", "request_key", "retry_event_id", "state", "attempts", "attempt_grant")
	firstIssuanceRetry.Description = "One audited additional attempt for the original failed ca.issue command. Attempts is its cumulative count before this grant, which always permits one additional claim. The original command, issuer binding and idempotency key are preserved. Retained source replay never refunds a consumed grant. Historical requests without a recorded certificate or recoverable signing operation require issuer reconciliation."
	identityDeploymentEvidence.Description = "Last completed deployment or rollback for this exact tenant and identity, ordered by receipt update time and ID. Historical evidence, not a fresh listener probe or a claim about other destinations. A later replacement may serve another certificate. No receipt means no retained completion; a receipt without certificate means inventory metadata is unavailable. Revoked and superseded certificate status is preserved."
	certificateIngest := object(map[string]*Schema{
		"pem": str(), "owner_id": uuid(), "deployment_location": str(), "source": str(),
	}, "pem")
	certificateHealthSummary := object(map[string]*Schema{
		"total":                 {Type: "integer"},
		"active":                {Type: "integer"},
		"expected_ephemeral":    {Type: "integer"},
		"revoked":               {Type: "integer"},
		"superseded":            {Type: "integer"},
		"not_found":             {Type: "integer", Description: "Certificates that no complete scan finds any more. They are not in active."},
		"trust_anchor":          {Type: "integer", Description: "Roots that host trust stores hold. They are not in active."},
		"expired":               {Type: "integer"},
		"expiring_7d":           {Type: "integer"},
		"expiring_30d":          {Type: "integer"},
		"expiring_7d_renewing":  {Type: "integer", Description: "The part of expiring_7d that renews by itself and is not late. Nobody has to act on it."},
		"expiring_30d_renewing": {Type: "integer", Description: "The part of expiring_30d that renews by itself and is not late. Nobody has to act on it."},
		"expiring_90d":          {Type: "integer"},
		"expiring_180d":         {Type: "integer"},
		"expiring_1y":           {Type: "integer"},
		"expiring_2y":           {Type: "integer"},
		"expiring_3y":           {Type: "integer"},
		"external_source_count": {Type: "integer"},
		"imported_count":        {Type: "integer"},
		"discovered_count":      {Type: "integer"},
		"unknown_expiry_count":  {Type: "integer"},
		"health":                {Type: "string", Enum: []string{"ok", "warning", "critical"}},
	}, "total", "active", "expected_ephemeral", "revoked", "superseded", "expired", "expiring_7d", "expiring_30d", "expiring_90d", "external_source_count", "imported_count", "discovered_count", "unknown_expiry_count", "health")
	certificateExpiryBucket := object(map[string]*Schema{
		// Long-horizon bands (H5). "later" keeps its name and its place at the end
		// of the partition but now means "beyond three years"; the 90-day ceiling
		// is what hid multi-year CA expiry.
		"name": {Type: "string", Enum: []string{
			"expired", "expiring_7d", "expiring_30d", "expiring_90d",
			"expiring_180d", "expiring_1y", "expiring_2y", "expiring_3y",
			"later", "unknown", "expected_ephemeral",
		}},
		"count": {Type: "integer"},
	}, "name", "count")
	certificateSourceHealth := object(map[string]*Schema{
		"source":       str(),
		"count":        {Type: "integer"},
		"external":     {Type: "boolean"},
		"expired":      {Type: "integer"},
		"expiring_30d": {Type: "integer"},
	}, "source", "count", "external", "expired", "expiring_30d")
	certificateHealthItem := object(map[string]*Schema{
		"id": uuid(), "subject": str(), "fingerprint": str(), "deployment_location": str(), "source": str(),
		"status":            inventoryStatusSchema,
		"lifecycle_status":  lifecycleStatusSchema,
		"not_after":         timestamp(),
		"days_remaining":    {Type: "integer"},
		"externally_issued": {Type: "boolean"},
	}, "id", "subject", "fingerprint", "source", "status", "days_remaining", "externally_issued")
	certificateHealthDashboard := object(map[string]*Schema{
		"generated_at":     timestamp(),
		"inventory_path":   str(),
		"expiring_path":    str(),
		"summary":          ref("CertificateHealthSummary"),
		"expiry_buckets":   {Type: "array", Items: ref("CertificateExpiryBucket")},
		"source_breakdown": {Type: "array", Items: ref("CertificateSourceHealth")},
		"expiring":         {Type: "array", Items: ref("CertificateHealthItem")},
		"key_algorithms": {Type: "array", Description: "active certificates by key algorithm, the most common first", Items: object(map[string]*Schema{
			"name": str(), "count": {Type: "integer"},
		}, "name", "count")},
		"recorded_by_day":       {Type: "array", Description: "certificates recorded on each of the last 30 days, in UTC; days without one are left out", Items: ref("CertificateDayCount")},
		"expiring_by_day":       {Type: "array", Description: "active certificates that expire on each of the next 90 days, in UTC; days without one are left out", Items: ref("CertificateDayCount")},
		"expiring_by_15_days":   {Type: "array", Items: &Schema{Type: "integer"}, Description: "active certificates that expire in each of the next six windows of 15 days, counted from generated_at"},
		"without_owner":         {Type: "integer", Description: "active certificates without an owner"},
		"without_owner_by_kind": {Type: "object", Description: "the records without_owner counts, by kind: certificates only", AdditionalProperties: &Schema{Type: "integer"}},
		"without_owner_scope":   {Type: "string", Description: "what without_owner counts and which other views count more kinds of record"},
		"renewal": object(map[string]*Schema{
			"automatic":           {Type: "integer", Description: "active certificates served for a managed identity: trstctl renews them"},
			"client_renewed":      {Type: "integer", Description: "active certificates that a device or client got through EST, SCEP, CMP, ACME, cert-manager or an attested workload: trstctl does not renew them, the client asks again if it does"},
			"manual":              {Type: "integer", Description: "the other active certificates, without those that are meant to expire"},
			"manual_expiring_47d": {Type: "integer", Description: "those of the manual ones that expire within 47 days"},
			"needs_action":        {Type: "integer", Description: "certificates that a person has to look at: expired, with a failed renewal, ending within 30 days (or in the last third of a shorter life) with nothing that renews them, or late because the device or client that renews them has not asked for a new one. List them with needs_action=true"},
		}, "automatic", "manual", "manual_expiring_47d", "needs_action"),
		"revoked_in_service": {Type: "array", Description: "the newest revoked identities whose certificate a site still serves; nothing replaces those certificates by itself", Items: object(map[string]*Schema{
			"identity_id": uuid(), "name": str(), "target": str(), "serial": str(), "revoked_at": timestamp(),
		}, "identity_id", "name", "target", "serial", "revoked_at")},
		"revoked_in_service_total": {Type: "integer", Description: "how many such identities there are in all"},
	}, "generated_at", "inventory_path", "expiring_path", "summary", "expiry_buckets", "source_breakdown", "expiring", "key_algorithms", "recorded_by_day", "expiring_by_day", "expiring_by_15_days", "without_owner", "renewal")
	rogueCertificateSummary := object(map[string]*Schema{
		"total_analyzed":      {Type: "integer"},
		"findings":            {Type: "integer"},
		"rogue":               {Type: "integer"},
		"non_compliant":       {Type: "integer"},
		"ct_unexpected":       {Type: "integer"},
		"weak_key":            {Type: "integer"},
		"distrusted_issuer":   {Type: "integer"},
		"lifetime_violations": {Type: "integer"},
		"expired_active":      {Type: "integer"},
		"owner_missing":       {Type: "integer"},
		"issuer_missing":      {Type: "integer"},
		"critical":            {Type: "integer"},
		"high":                {Type: "integer"},
		"medium":              {Type: "integer"},
		"low":                 {Type: "integer"},
		"recommendations":     {Type: "integer"},
		"policy_violations":   {Type: "integer"},
	}, "total_analyzed", "findings", "rogue", "non_compliant", "ct_unexpected", "weak_key", "lifetime_violations", "expired_active", "owner_missing", "issuer_missing", "critical", "high", "medium", "low", "recommendations")
	rogueCertificateFinding := object(map[string]*Schema{
		"id":              str(),
		"certificate_id":  uuid(),
		"discovery_id":    uuid(),
		"source_id":       uuid(),
		"run_id":          uuid(),
		"kind":            {Type: "string", Enum: []string{"rogue_certificate", "non_compliant_certificate"}},
		"policy_status":   {Type: "string", Enum: []string{"rogue", "non_compliant"}},
		"subject":         str(),
		"issuer":          str(),
		"serial":          str(),
		"fingerprint":     str(),
		"dns_names":       {Type: "array", Items: str()},
		"source":          str(),
		"owner_id":        uuid(),
		"status":          str(),
		"finding_types":   {Type: "array", Items: str()},
		"severity":        {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":      {Type: "integer"},
		"lifetime_days":   {Type: "integer"},
		"policy_max_days": {Type: "integer"},
		"log_url":         str(),
		"log_index":       {Type: "integer"},
		"matched_domain":  str(),
		"recommendation":  str(),
		"evidence_refs":   {Type: "array", Items: str()},
		"policy_violations": {Type: "array", Items: object(map[string]*Schema{
			"rule": str(), "severity": {Type: "string", Enum: []string{"critical", "high", "medium", "low"}}, "reason": str(),
			"remediation": {Type: "string", Enum: []string{"renew"}},
		}, "rule", "severity")},
		"discovered_at":     timestamp(),
		"not_before":        timestamp(),
		"not_after":         timestamp(),
		"installed_on":      {Type: "array", Items: ref("RogueInstalledTarget")},
		"issuer_revocation": ref("RogueIssuerRevocation"),
		"weak_key_reasons":  {Type: "array", Items: str()},
		"distrust": object(map[string]*Schema{
			"entry":   str(),
			"how":     {Type: "string", Enum: []string{"itself", "chain", "issuer_key_id", "issuer_name"}},
			"reason":  str(),
			"subject": str(),
		}, "entry", "how"),
	}, "id", "kind", "policy_status", "subject", "source", "finding_types", "severity", "risk_score", "recommendation", "evidence_refs")
	rogueCertificatePosture := object(map[string]*Schema{
		"capability":               str(),
		"generated_at":             timestamp(),
		"coverage":                 {Type: "array", Items: str()},
		"summary":                  ref("RogueCertificateSummary"),
		"findings":                 {Type: "array", Items: ref("RogueCertificateFinding")},
		"recommended_actions":      {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"policy_module_sha256":     str(),
		"policy_evaluated":         {Type: "integer"},
		"policy_evaluation_errors": {Type: "integer"},
		"read_limited":             {Type: "boolean", Description: "True when the posture read a full page (500) of certificates or of discovery findings, so a larger inventory is not fully rated."},
	}, "capability", "generated_at", "coverage", "summary", "findings", "recommended_actions", "evidence_refs", "policy_evaluated", "policy_evaluation_errors")
	crlDistributionShard := object(map[string]*Schema{
		"index":         {Type: "integer"},
		"url":           str(),
		"revoked_count": {Type: "integer"},
	}, "index", "url", "revoked_count")
	crlDistribution := object(map[string]*Schema{
		"tenant_id":         uuid(),
		"ca_id":             uuid(),
		"full_url":          str(),
		"full_number":       {Type: "integer"},
		"shard_count":       {Type: "integer"},
		"shards":            {Type: "array", Items: ref("CRLDistributionShard")},
		"delta_url":         str(),
		"delta_base_number": {Type: "integer"},
		"this_update":       timestamp(),
		"next_update":       timestamp(),
		"revoked_count":     {Type: "integer"},
	}, "tenant_id", "ca_id", "full_url", "full_number", "shard_count", "shards", "this_update", "next_update", "revoked_count")
	ctLogSubmissionReq := object(map[string]*Schema{
		"certificate_pem":          str(),
		"precertificate_pem":       str(),
		"chain_pem":                {Type: "array", Items: str(), MaxItems: MaxCTSubmissionChainEntries},
		"logs":                     {Type: "array", Items: str(), MinItems: 1, MaxItems: MaxCTSubmissionLogs},
		"allow_private_endpoint":   {Type: "boolean"},
		"private_egress_cidrs":     {Type: "array", Items: str()},
		"submission_profile":       str(),
		"operator_correlation_ref": str(),
		"log_public_keys": {Type: "object", AdditionalProperties: str(),
			Description: "Log URL to the log's public key, as base64 DER or a PUBLIC KEY PEM block. An SCT from a log with a key is verified against it and its inclusion is proven against the log's signed tree head; a log without one is submitted to and its SCT is kept unverified."},
	}, "certificate_pem", "logs")
	ctLogSubmissionLog := object(map[string]*Schema{
		"log_url":                      str(),
		"precertificate_queued":        {Type: "boolean"},
		"certificate_queued":           {Type: "boolean"},
		"precertificate_submission_id": uuid(),
		"certificate_submission_id":    uuid(),
	}, "log_url", "precertificate_queued", "certificate_queued")
	ctLogSubmissionNote := object(map[string]*Schema{
		"code":   str(),
		"detail": str(),
	}, "code", "detail")
	ctLogSubmission := object(map[string]*Schema{
		"capability": str(),
		"queued":     {Type: "integer"},
		"logs":       {Type: "array", Items: ref("CTLogSubmissionLog")},
		"residuals":  {Type: "array", Items: ref("CTLogSubmissionNote")},
	}, "capability", "queued", "logs")

	discoverySourceKinds := sourcecatalog.Kinds()
	// Responses also list the product-owned inventory weak-key audit source,
	// which an operator cannot register (so it is not in the request enum or
	// the capability catalog) but which reads back from the source list.
	discoverySourceResponseKinds := append(append([]string{}, discoverySourceKinds...), orchestrator.WeakKeyAuditSourceKind)
	sort.Strings(discoverySourceResponseKinds)
	discoverySource := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "kind": {Type: "string", Enum: discoverySourceResponseKinds},
		"name": str(), "config": {Type: "object"}, "preparation_authorized": {Type: "boolean"},
		"created_at": timestamp(), "updated_at": timestamp(),
	}, "id", "tenant_id", "kind", "name", "config", "created_at", "updated_at")
	discoverySourceReq := object(map[string]*Schema{
		"kind": {Type: "string", Enum: discoverySourceKinds}, "name": str(), "config": {Type: "object"},
	}, "kind", "name")
	discoveryCapabilityField := object(map[string]*Schema{
		"path": str(), "label": str(), "type": str(), "required": {Type: "boolean"},
		"secret_ref": {Type: "boolean"}, "advanced": {Type: "boolean"}, "description": str(),
	}, "path", "label", "type", "required", "description")
	discoveryCapabilityProvider := object(map[string]*Schema{
		"id": str(), "label": str(), "least_privilege": str(), "preferred_credential": str(),
		"fields": {Type: "array", Items: str()},
	}, "id", "label", "least_privilege", "preferred_credential", "fields")
	discoveryCapability := object(map[string]*Schema{
		"kind": {Type: "string", Enum: discoverySourceKinds}, "label": str(), "purpose": str(), "data_handling": str(),
		"tool": str(), "route": str(), "setup_surface": {Type: "string", Enum: []string{"source_wizard", "contextual"}},
		"permission": str(), "edition": str(), "execution": str(),
		"configuration": {Type: "array", Items: ref("DiscoveryCapabilityField")},
		"providers":     {Type: "array", Items: ref("DiscoveryCapabilityProvider")},
		"lifecycle":     {Type: "array", Items: str()}, "console_stages": {Type: "array", Items: str()}, "documentation_ref": str(),
	}, "kind", "label", "purpose", "data_handling", "tool", "route", "setup_surface", "permission", "edition", "execution", "configuration", "lifecycle", "console_stages", "documentation_ref")
	discoveryCapabilityCatalog := object(map[string]*Schema{
		"schema_version": {Type: "integer"}, "items": {Type: "array", Items: ref("DiscoveryCapability")},
	}, "schema_version", "items")
	discoveryPlanPreview := object(map[string]*Schema{
		"kind": {Type: "string", Enum: discoverySourceKinds}, "ready": {Type: "boolean"}, "execution": str(), "protocol": str(),
		"connection_origin": str(), "segment": str(),
		"normalized_targets": {Type: "array", Items: str()}, "normalized_target_count": {Type: "integer"},
		"preview_truncated": {Type: "boolean"}, "excluded_target_count": {Type: "integer"},
		"applied_exclusions": {Type: "array", Items: str()}, "child_job_count": {Type: "integer"},
		"concurrency": {Type: "integer"}, "queue_depth": {Type: "integer"}, "estimated_upper_seconds": {Type: "integer"},
		"permission": str(), "data_handling": str(), "side_effects": {Type: "boolean"},
		"blocked_reasons": {Type: "array", Items: str()},
	}, "kind", "execution", "connection_origin", "normalized_target_count", "preview_truncated", "excluded_target_count", "child_job_count", "concurrency", "queue_depth", "estimated_upper_seconds", "permission", "data_handling", "side_effects", "blocked_reasons")
	discoverySegmentReq := object(map[string]*Schema{
		"name": str(), "ranges": {Type: "array", Items: str()},
		"staleness_hours": {Type: "integer"}, "excluded": {Type: "boolean"},
		"exclusion_reason": str(),
	}, "name", "ranges")
	discoverySegment := object(map[string]*Schema{
		"id": uuid(), "name": str(), "ranges": {Type: "array", Items: str()},
		"staleness_hours": {Type: "integer"}, "excluded": {Type: "boolean"},
		"exclusion_reason": str(), "last_swept_at": timestamp(), "last_swept_by": str(),
		"last_found_count": {Type: "integer"}, "created_at": timestamp(),
	}, "id", "name", "ranges", "staleness_hours", "excluded", "last_found_count", "created_at")
	discoverySchedule := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "source_id": uuid(), "name": str(),
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		"retired_at": timestamp(), "created_at": timestamp(), "updated_at": timestamp(),
	}, "id", "tenant_id", "source_id", "name", "interval_seconds", "enabled")
	discoveryScheduleReq := object(map[string]*Schema{
		"source_id": uuid(), "name": str(), "interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
	}, "source_id", "name", "interval_seconds")
	discoveryRun := object(map[string]*Schema{
		"account_changes": object(map[string]*Schema{
			"status": {Type: "string", Enum: []string{"baseline", "compared", "unavailable"}}, "previous_run_id": uuid(), "next_after": str(),
			"items": {Type: "array", Items: object(map[string]*Schema{
				"order_id": str(), "status": {Type: "string", Enum: []string{"observed", "newly_reported", "no_longer_reported", "replaced", "unchanged"}},
				"previous_certificate_id": str(), "current_certificate_id": str(), "previous_fingerprint": str(), "current_fingerprint": str(),
			}, "order_id", "status")},
		}, "status", "items"),
		"id": uuid(), "tenant_id": uuid(), "source_id": uuid(), "schedule_id": uuid(),
		"retry_of_run_id": uuid(),
		"status":          {Type: "string", Enum: []string{"queued", "running", "succeeded", "partial", "failed"}},
		"dry_run":         {Type: "boolean"}, "requested_by": str(),
		"execution": {Type: "string", Enum: []string{"control_plane", "relay"}},
		"segment":   str(), "required_agent_role": str(), "required_agent_id": uuid(), "executed_by_agent_id": uuid(),
		"targets": {Type: "integer"}, "discovered": {Type: "integer"}, "failed": {Type: "integer"},
		"rejected": {Type: "integer"}, "blocked": {Type: "integer"}, "error": str(),
		"waiting_for":  {Type: "string", Description: "Present while a run waits for an agent to claim it: which agent, the flag to start it with, and whether one is online."},
		"started_at":   timestamp(),
		"completed_at": timestamp(), "created_at": timestamp(),
		"target_results": {Type: "array", Items: object(map[string]*Schema{
			"kind":   {Type: "string", Enum: []string{"network", "ssh", "cloud_provider", "k8s_tls_auto_issuance", "filesystem"}},
			"target": str(),
			"status": {Type: "string", Enum: []string{"succeeded", "failed", "blocked", "rejected", "not_delivered", "delivery_queued", "delivered"}},
			"error":  str(),
		}, "kind", "target", "status")},
	}, "id", "tenant_id", "source_id", "status", "dry_run", "execution", "targets", "discovered", "failed", "rejected", "blocked", "created_at", "target_results")
	discoveryRunReq := object(map[string]*Schema{
		"source_id": uuid(), "schedule_id": uuid(), "dry_run": {Type: "boolean"},
	}, "source_id")
	// P6: a leaked-secret finding moved into the native store, and the history
	// commits that still held its value (locations only, never the value).
	secretResidueLocation := object(map[string]*Schema{
		"rule_id": str(), "file": str(), "line": {Type: "integer"}, "commit": str(),
	}, "rule_id", "file", "line", "commit")
	discoveryFindingSecretMove := object(map[string]*Schema{
		"secret_name": str(), "secret_version": {Type: "integer"}, "reference": str(),
		"moved_by": str(), "moved_at": timestamp(), "history_residue": {Type: "array", Items: secretResidueLocation},
		"consumer_read_version": {Type: "integer"}, "consumer_reader": str(), "consumer_read_at": timestamp(),
		"history_residue_checked_at": {Type: "string", Format: "date-time", Description: "when a later completed scan of the repository last re-checked the history residue (P6-L5); absent until one has"},
		"history_residue_run_id":     {Type: "string", Format: "uuid", Description: "the scan run that last re-checked the history residue"},
	}, "secret_name", "secret_version", "reference", "moved_at", "history_residue")
	discoveryFinding := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "run_id": uuid(), "source_id": uuid(),
		"kind": str(), "ref": str(), "provenance": str(), "fingerprint": str(),
		"risk_score": {Type: "integer"}, "metadata": {Type: "object"}, "discovered_at": timestamp(),
		"triage_status":       {Type: "string", Enum: discoveryTriageStatusEnum},
		"managed_identity_id": uuid(), "triage_actor": str(), "triage_reason": str(), "triaged_at": timestamp(),
		"first_seen_at": timestamp(), "last_seen_at": timestamp(), "seen_count": {Type: "integer"},
		"triage_assignee": str(), "triage_due_at": timestamp(), "triage_evidence_ref": str(), "risk_accepted_until": timestamp(),
		"overdue": {Type: "boolean"}, "regressed": {Type: "boolean"}, "secret_move": discoveryFindingSecretMove,
		"removed_at":               {Type: "string", Format: "date-time", Description: "when a complete report confirmed absence from this source, including an MCP configuration or a filesystem scan of the same roots"},
		"same_certificate_sources": {Type: "array", Items: uuid(), Description: "The other discovery sources whose findings hold this same certificate at the same place. Each of those findings lists this source in turn."},
	}, "id", "tenant_id", "run_id", "source_id", "kind", "ref", "provenance", "fingerprint", "metadata", "discovered_at", "first_seen_at", "last_seen_at", "seen_count")
	discoveryFindingSecretMoveReq := object(map[string]*Schema{
		"secret_name": str(), "secret_version": {Type: "integer"},
		"history_residue": {Type: "array", Items: secretResidueLocation},
	}, "secret_name", "secret_version")
	discoveryFindingTriageReq := object(map[string]*Schema{
		"expected_run_id":     {Type: "string", Format: "uuid", Description: "For claims, bind a selected tenant identity and reason to this observation run. A changed finding or missing identity requires a new review."},
		"managed_identity_id": uuid(), "reason": str(), "owner": str(), "team": str(),
		"tags": {Type: "array", Items: str()},
	})
	discoveryFindingResolutionReq := object(map[string]*Schema{
		"action":       {Type: "string", Enum: []string{"investigate", "remediated", "accept_risk", "reopen"}},
		"reason":       str(),
		"assignee":     str(),
		"due_at":       timestamp(),
		"evidence_ref": str(),
		"expires_at":   timestamp(),
	}, "action", "reason")
	discoveryMonitoringSummary := object(map[string]*Schema{
		"source_count":                {Type: "integer"},
		"scheduled_source_count":      {Type: "integer"},
		"active_monitoring_count":     {Type: "integer"},
		"run_count":                   {Type: "integer"},
		"completed_run_count":         {Type: "integer"},
		"failed_run_count":            {Type: "integer"},
		"finding_count":               {Type: "integer"},
		"open_finding_count":          {Type: "integer"},
		"certificate_inventory_count": {Type: "integer"},
	}, "source_count", "scheduled_source_count", "active_monitoring_count", "run_count", "completed_run_count", "failed_run_count", "finding_count", "open_finding_count", "certificate_inventory_count")
	discoveryMonitoringSource := object(map[string]*Schema{
		"source_id":                   uuid(),
		"kind":                        {Type: "string", Enum: discoverySourceResponseKinds},
		"name":                        str(),
		"execution_ready":             {Type: "boolean"},
		"connection_origin":           str(),
		"blocked_reasons":             {Type: "array", Items: str()},
		"scheduled":                   {Type: "boolean"},
		"schedule_id":                 str(),
		"monitoring_interval_seconds": {Type: "integer"},
		"last_run_id":                 str(),
		"last_run_status":             str(),
		"last_run_error":              str(),
		"last_run_waiting_for":        {Type: "string", Description: "Present while the last run waits for an agent to claim it: which agent, the flag to start it with, and whether one is online."},
		"last_run_completed_at":       timestamp(),
		"last_discovery_at":           timestamp(),
		"run_count":                   {Type: "integer"},
		"completed_run_count":         {Type: "integer"},
		"failed_run_count":            {Type: "integer"},
		"finding_count":               {Type: "integer"},
		"open_finding_count":          {Type: "integer"},
		"certificate_inventory_count": {Type: "integer"},
		"repository_path":             str(),
		"findings_path":               str(),
		"updated_at":                  timestamp(),
	}, "source_id", "kind", "name", "scheduled", "schedule_id", "monitoring_interval_seconds", "last_run_id", "last_run_status", "last_run_error", "run_count", "completed_run_count", "failed_run_count", "finding_count", "open_finding_count", "certificate_inventory_count", "repository_path", "findings_path", "updated_at")
	discoveryMonitoring := object(map[string]*Schema{
		"repository_path": str(),
		"findings_path":   str(),
		"sources_path":    str(),
		"schedules_path":  str(),
		"runs_path":       str(),
		"summary":         ref("DiscoveryMonitoringSummary"),
		"sources":         {Type: "array", Items: ref("DiscoveryMonitoringSource")},
		"next_cursor":     str(),
		"summary_scope":   str(),
	}, "repository_path", "findings_path", "sources_path", "schedules_path", "runs_path", "summary", "sources", "next_cursor", "summary_scope")
	discoveryCoverageClass := object(map[string]*Schema{
		"class":            str(),
		"status":           str(),
		"source_kinds":     {Type: "array", Items: str()},
		"observed_by":      {Type: "array", Items: str()},
		"last_observed_at": timestamp(),
		"reason":           str(),
		"action":           str(),
	}, "class", "status")
	// C3: coverage measured against DECLARED segments, plus inventory
	// provenance and the register of named blind spots.
	discoverySegmentCoverage := object(map[string]*Schema{
		"name":             str(),
		"ranges":           {Type: "array", Items: str()},
		"status":           {Type: "string", Enum: []string{"swept", "stale", "never", "excluded"}},
		"staleness_hours":  {Type: "integer"},
		"last_swept_at":    timestamp(),
		"last_swept_by":    str(),
		"last_found_count": {Type: "integer"},
		"exclusion_reason": str(),
	}, "name", "ranges", "status", "staleness_hours")
	discoveryProvenanceSummary := object(map[string]*Schema{
		"total":             {Type: "integer"},
		"observed":          {Type: "integer"},
		"stale":             {Type: "integer"},
		"never_observed":    {Type: "integer"},
		"stale_after_hours": {Type: "integer"},
	}, "total", "observed", "stale", "never_observed", "stale_after_hours")
	discoveryUnknown := object(map[string]*Schema{
		"kind": {Type: "string", Enum: []string{
			"segment_never_swept", "segment_stale", "segment_excluded",
			"segment_read_failed", "class_unobservable", "inventory_unobserved",
			"addresses_outside_segments",
			coverage.GapNeverRun, coverage.GapFailed, coverage.GapStale, coverage.GapTimeConflict,
		}},
		"subject": str(),
		"detail":  str(),
		"action":  str(),
	}, "kind", "subject", "detail")
	// B7: when each upstream identifier last actually proved control, as
	// against when it last rode a reuse the install did not earn.
	acmeUpstreamAuthorization := object(map[string]*Schema{
		"identifier": str(), "issuer": str(), "challenge_type": str(),
		"last_validated_at": timestamp(), "last_reused_at": timestamp(),
		"expires_at":      timestamp(),
		"reuse_count":     {Type: "integer"},
		"validate_count":  {Type: "integer"},
		"never_validated": {Type: "boolean"},
	}, "identifier", "issuer", "reuse_count", "validate_count", "never_validated")
	acmeUpstreamAuthorizationList := object(map[string]*Schema{
		"items":                 {Type: "array", Items: ref("ACMEUpstreamAuthorization")},
		"never_validated_count": {Type: "integer"},
		"guidance":              str(),
	}, "items", "never_validated_count", "guidance")
	// D6: renewal success SLO and error-budget burn.
	renewalSLO := object(map[string]*Schema{
		"window_days": {Type: "integer"}, "target_percent": {Type: "number"},
		"total": {Type: "integer"}, "succeeded": {Type: "integer"}, "failed": {Type: "integer"},
		"observed_percent": {Type: "number"}, "budget_remaining_percent": {Type: "number"},
		"breached": {Type: "boolean"}, "guidance": str(),
	}, "window_days", "target_percent", "total", "succeeded", "failed",
		"observed_percent", "budget_remaining_percent", "breached", "guidance")
	// D3: issued / delivered / verified, counted separately.
	deploymentTriState := object(map[string]*Schema{
		"delivered": {Type: "integer"}, "verified": {Type: "integer"},
		"verify_failed": {Type: "integer"}, "unverified": {Type: "integer"},
		"verified_percent": {Type: "integer"},
	}, "delivered", "verified", "verify_failed", "unverified", "verified_percent")
	// D2: what each listener is actually serving, per vantage.
	endpointVerification := object(map[string]*Schema{
		"endpoint_id": str(), "address": str(),
		"vantage": {Type: "string", Enum: []string{"local", "relay"}},
		"status":  {Type: "string", Enum: []string{"verified", "diverged", "unreachable", "not_checked"}},
		"mismatch": {Type: "string", Enum: []string{
			"fingerprint", "sans", "chain", "expired", "not_yet_valid",
		}},
		"checked_sans": {Type: "boolean"}, "checked_chain": {Type: "boolean"},
		"expected_fingerprint": str(), "observed_fingerprint": str(),
		"not_after": timestamp(), "detail": str(),
		"evidence_digest": str(), "agent_common_name": str(),
		"last_checked_at": timestamp(), "last_good_at": timestamp(),
		"stale_for_seconds": {Type: "integer"},
		"traffic": {Type: "string", Enum: []string{"awaiting", "observed", "unobserved"},
			Description: "X3-L1: wire evidence for a replaced endpoint — an observer agent seeing new connections at it after the replacement went live; absent until the endpoint is replaced"},
		"replaced_fingerprint":     {Type: "string", Description: "the certificate the endpoint served before its replacement"},
		"replaced_at":              {Type: "string", Format: "date-time", Description: "when a verification first saw the replacement"},
		"traffic_observed_at":      {Type: "string", Format: "date-time", Description: "when the observer saw new connections presenting the replacement (on TLS 1.3, any new connection)"},
		"traffic_finding_id":       {Type: "string", Description: "the observer finding that is the evidence"},
		"traffic_unobserved_since": {Type: "string", Format: "date-time", Description: "the window passed without wire evidence; later evidence still closes it"},
	}, "endpoint_id", "address", "vantage", "status", "checked_sans", "checked_chain")
	endpointVerificationSummary := object(map[string]*Schema{
		"endpoints": {Type: "integer"}, "verified": {Type: "integer"},
		"diverged": {Type: "integer"}, "unreachable": {Type: "integer"}, "not_checked": {Type: "integer"},
		"verified_percent": {Type: "integer"},
	}, "endpoints", "verified", "diverged", "unreachable", "not_checked", "verified_percent")
	endpointVerificationList := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("EndpointVerification")},
		"summary":  ref("EndpointVerificationSummary"),
		"guidance": str(),
	}, "items", "summary", "guidance")
	// R1: signed CRL/OCSP endpoint evidence observed from a network relay.
	revocationEndpointHealth := object(map[string]*Schema{
		"target_key": str(), "protocol": {Type: "string", Enum: []string{"crl", "ocsp"}},
		"endpoint": str(), "issuer_subject": str(), "issuer_fingerprint": str(),
		"certificate_id": str(), "certificate_subject": str(), "certificate_fingerprint": str(),
		"certificate_serial": str(),
		"status":             {Type: "string", Enum: []string{"fresh", "expiring", "stale", "unreachable", "unparseable"}},
		"detail_code":        str(), "latency_ms": {Type: "integer"},
		"this_update": timestamp(), "next_update": timestamp(), "signature_verified": {Type: "boolean"},
		"revoked_count": {Type: "integer"}, "response_status": {Type: "string", Enum: []string{"good", "revoked", "unknown"}},
		"responder_subject": str(), "probe_id": str(), "observed_by_agent_id": str(),
		"observed_by_agent_name": str(), "evidence_digest": str(), "observed_at": timestamp(),
		"scope": {Type: "string", Enum: []string{"endpoint", "certificate"},
			Description: "endpoint: the endpoint's health, checked through a representative certificate. certificate: one certificate known only from a scan, checked for its own serial."},
		"certificate_listed": {Type: "boolean", Description: "Whether the signed CRL lists this certificate's serial. Absent for OCSP answers and for CRLs that could not be read."},
	}, "target_key", "protocol", "endpoint", "issuer_subject", "certificate_id", "certificate_subject",
		"certificate_fingerprint", "certificate_serial", "status", "detail_code", "latency_ms",
		"signature_verified", "probe_id", "observed_by_agent_id", "observed_by_agent_name", "evidence_digest", "observed_at")
	revocationHealthSummary := object(map[string]*Schema{
		"endpoints": {Type: "integer"}, "fresh": {Type: "integer"}, "expiring": {Type: "integer"},
		"stale": {Type: "integer"}, "unreachable": {Type: "integer"}, "unparseable": {Type: "integer"},
	}, "endpoints", "fresh", "expiring", "stale", "unreachable", "unparseable")
	revocationHealth := object(map[string]*Schema{
		"observed": {Type: "boolean"}, "items": {Type: "array", Items: ref("RevocationEndpointHealth")},
		"summary": ref("RevocationHealthSummary"), "guidance": str(),
	}, "observed", "items", "summary", "guidance")
	// R3: signed metadata-only relay-local cache posture.
	revocationCacheStatus := object(map[string]*Schema{
		"agent_id": str(), "agent_name": str(), "segment": str(), "cache_id": str(),
		"protocol":           {Type: "string", Enum: []string{"crl", "ocsp"}},
		"issuer_fingerprint": str(), "local_path": str(),
		"status":      {Type: "string", Enum: []string{"fresh", "stale", "empty", "error"}},
		"detail_code": str(), "cached_responses": {Type: "integer"}, "fresh": {Type: "boolean"},
		"signature_verified": {Type: "boolean"}, "metadata_only": {Type: "boolean"},
		"this_update": timestamp(), "next_update": timestamp(), "last_validated_at": timestamp(),
		"served_requests": {Type: "integer"}, "refused_requests": {Type: "integer"},
		"signer_fingerprint": str(), "reported_at": timestamp(),
	}, "agent_id", "agent_name", "segment", "cache_id", "protocol", "issuer_fingerprint", "local_path",
		"status", "cached_responses", "fresh", "signature_verified", "metadata_only", "served_requests",
		"refused_requests", "signer_fingerprint", "reported_at")
	revocationCacheSummary := object(map[string]*Schema{
		"caches": {Type: "integer"}, "fresh": {Type: "integer"}, "stale": {Type: "integer"},
		"empty": {Type: "integer"}, "error": {Type: "integer"},
	}, "caches", "fresh", "stale", "empty", "error")
	revocationCachePosture := object(map[string]*Schema{
		"observed": {Type: "boolean"}, "items": {Type: "array", Items: ref("RevocationCacheStatus")},
		"summary": ref("RevocationCacheSummary"), "guidance": str(),
	}, "observed", "items", "summary", "guidance")
	// B2: where each deployment target's private key is generated.
	endpointKeyCustody := object(map[string]*Schema{
		"target_id": str(), "name": str(), "connector": str(),
		"executor":                      {Type: "string", Enum: []string{"agent", "control_plane"}},
		"origin":                        {Type: "string", Enum: []string{"host_agent", "appliance", "control_plane"}},
		"key_bytes_leave_control_plane": {Type: "boolean"},
		"enabled":                       {Type: "boolean"},
		"detail":                        str(),
		"last_executed_by_agent":        str(),
		"last_executed_at":              timestamp(),
		"last_executed_outcome":         str(),
	}, "target_id", "name", "connector", "executor", "origin",
		"key_bytes_leave_control_plane", "enabled", "detail")
	endpointCustodySummary := object(map[string]*Schema{
		"targets": {Type: "integer"}, "host_generated": {Type: "integer"}, "appliance_generated": {Type: "integer"},
		"control_plane_generated": {Type: "integer"}, "migrated_percent": {Type: "integer"},
	}, "targets", "host_generated", "control_plane_generated", "migrated_percent")
	endpointKeyCustodyList := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("EndpointKeyCustody")},
		"summary":  ref("EndpointCustodySummary"),
		"guidance": str(),
	}, "items", "summary", "guidance")
	// R2: what each authority can actually do through trstctl.
	issuerCapability := object(map[string]*Schema{
		"issuer": str(), "discover": {Type: "boolean"}, "issue": {Type: "boolean"},
		"renew": {Type: "boolean"}, "revoke": {Type: "boolean"},
		"key_handling": {Type: "string", Enum: []string{"requester_csr", "authority_generated"}},
		"validation": {Type: "string", Enum: []string{
			"acme_challenge", "account_scoped", "organizational", "internal",
		}},
		"revoke_note": str(),
		// B7: can trstctl keep this authority validated with nobody in the loop.
		"unattended_dv":      {Type: "boolean"},
		"unattended_dv_note": str(),
		"issue_proven":       {Type: "boolean"},
		"evidence":           str(),
	}, "issuer", "discover", "issue", "renew", "revoke", "key_handling", "validation", "unattended_dv")
	issuerCapabilityMatrix := object(map[string]*Schema{
		"issuers":                     {Type: "array", Items: ref("IssuerCapability")},
		"revoke_capable_count":        {Type: "integer"},
		"unattended_dv_capable_count": {Type: "integer"},
		"guidance":                    str(),
	}, "issuers", "revoke_capable_count", "unattended_dv_capable_count", "guidance")
	coverageCandidate := object(map[string]*Schema{
		"address": str(), "sources": {Type: "array", Items: &Schema{Type: "string",
			Enum: []string{"certificate_location", "endpoint_verification", "external_observation", "verification_target"}}},
		"last_seen": timestamp(), "observations": {Type: "integer"},
	}, "address", "sources", "last_seen", "observations")
	coverageCandidates := object(map[string]*Schema{
		"items":       {Type: "array", Items: ref("CoverageCandidate")},
		"complete":    {Type: "boolean", Description: "Always false: an address no source has seen cannot appear."},
		"window_days": {Type: "integer"}, "note": str(),
	}, "items", "complete", "window_days", "note")
	discoveryCoverage := object(map[string]*Schema{
		"generated_at":              timestamp(),
		"observed":                  {Type: "integer"},
		"unobserved":                {Type: "integer"},
		"structurally_unobservable": {Type: "integer"},
		"classes":                   {Type: "array", Items: ref("DiscoveryCoverageClass")},
		"segments":                  {Type: "array", Items: ref("DiscoverySegmentCoverage")},
		"segment_coverage_percent":  {Type: "integer"},
		"provenance":                ref("DiscoveryProvenanceSummary"),
		"unknowns":                  {Type: "array", Items: ref("DiscoveryUnknown")},
	}, "generated_at", "observed", "unobserved", "structurally_unobservable", "classes",
		"segments", "segment_coverage_percent", "provenance", "unknowns")
	ctMonitoringReq := object(map[string]*Schema{
		"source_id":              uuid(),
		"name":                   str(),
		"logs":                   {Type: "array", Items: str()},
		"watched_domains":        {Type: "array", Items: str()},
		"max_batch":              {Type: "integer"},
		"run_now":                {Type: "boolean"},
		"dry_run":                {Type: "boolean"},
		"allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs":   {Type: "array", Items: str()},
		"ca_bundle_pem":          {Type: "string", Description: "PEM certificate of the CA that signed a log of your own, trusted beside the system roots."},
		"poll_interval_seconds":  {Type: "integer", Description: "How often the logs are read, 60 seconds to 7 days. A new source is read every 300 seconds."},
	}, "logs", "watched_domains")
	ctMonitoringLog := object(map[string]*Schema{
		"url":            str(),
		"next_index":     {Type: "integer"},
		"status":         {Type: "string", Enum: []string{"never", "succeeded", "failed"}},
		"last_error":     str(),
		"last_polled_at": timestamp(),
		"retired_at":     timestamp(),
	}, "url", "next_index", "status")
	ctMonitoringSummary := object(map[string]*Schema{
		"source_count":               {Type: "integer"},
		"watched_domain_count":       {Type: "integer"},
		"log_count":                  {Type: "integer"},
		"retired_log_count":          {Type: "integer"},
		"failed_log_count":           {Type: "integer"},
		"finding_count":              {Type: "integer"},
		"unexpected_issuance_count":  {Type: "integer"},
		"open_finding_count":         {Type: "integer"},
		"investigating_count":        {Type: "integer"},
		"managed_count":              {Type: "integer"},
		"dismissed_count":            {Type: "integer"},
		"remediated_count":           {Type: "integer"},
		"accepted_risk_count":        {Type: "integer"},
		"overdue_count":              {Type: "integer"},
		"regressed_count":            {Type: "integer"},
		"outbox_alert_channel_count": {Type: "integer"},
		"triage_counts":              {Type: "object", AdditionalProperties: &Schema{Type: "integer"}},
	}, "source_count", "watched_domain_count", "log_count", "retired_log_count", "failed_log_count", "finding_count", "unexpected_issuance_count", "open_finding_count", "investigating_count", "managed_count", "dismissed_count", "remediated_count", "accepted_risk_count", "overdue_count", "regressed_count", "outbox_alert_channel_count", "triage_counts")
	ctMonitoring := object(map[string]*Schema{
		"capability":               str(),
		"watchlist_path":           str(),
		"sources_path":             str(),
		"runs_path":                str(),
		"findings_path":            str(),
		"notification_destination": str(),
		"outbox_backed_alerts":     {Type: "boolean"},
		"poll_interval_seconds":    {Type: "integer"},
		"poll_paused":              {Type: "boolean"},
		"watched_domains":          {Type: "array", Items: str()},
		"logs":                     {Type: "array", Items: ref("CTMonitoringLog")},
		"retired_logs":             {Type: "array", Items: ref("CTMonitoringLog")},
		"summary":                  ref("CTMonitoringSummary"),
		"source":                   ref("DiscoverySource"),
		"run":                      ref("DiscoveryRun"),
		"findings":                 {Type: "array", Items: ref("DiscoveryFinding")},
		"next_cursor":              str(),
	}, "capability", "watchlist_path", "sources_path", "runs_path", "findings_path", "notification_destination", "outbox_backed_alerts", "watched_domains", "logs", "retired_logs", "summary", "findings", "poll_interval_seconds")
	driftRemediationDecisionReq := object(map[string]*Schema{
		"decision":            {Type: "string", Enum: []string{"investigate", "mark_managed", "dismiss"}},
		"managed_identity_id": uuid(),
		"reason":              str(),
		"owner":               str(),
		"team":                str(),
		"tags":                {Type: "array", Items: str()},
	}, "decision")
	driftRemediationSummary := object(map[string]*Schema{
		"source_count":               {Type: "integer"},
		"finding_count":              {Type: "integer"},
		"open_finding_count":         {Type: "integer"},
		"investigating_count":        {Type: "integer"},
		"remediated_count":           {Type: "integer"},
		"dismissed_count":            {Type: "integer"},
		"remediation_decision_count": {Type: "integer"},
		"deleted_count":              {Type: "integer"},
		"replaced_count":             {Type: "integer"},
		"relocated_count":            {Type: "integer"},
		"permission_changed_count":   {Type: "integer"},
		"certificate_count":          {Type: "integer"},
		"ssh_key_count":              {Type: "integer"},
		"secret_count":               {Type: "integer"},
		"accepted_risk_count":        {Type: "integer"},
		"overdue_count":              {Type: "integer"},
		"regressed_count":            {Type: "integer"},
		"triage_counts":              {Type: "object", AdditionalProperties: &Schema{Type: "integer"}},
	}, "source_count", "finding_count", "open_finding_count", "investigating_count", "remediated_count", "dismissed_count", "remediation_decision_count", "deleted_count", "replaced_count", "relocated_count", "permission_changed_count", "certificate_count", "ssh_key_count", "secret_count", "accepted_risk_count", "overdue_count", "regressed_count", "triage_counts")
	driftRemediationFinding := object(map[string]*Schema{
		"finding_id":          uuid(),
		"run_id":              uuid(),
		"source_id":           uuid(),
		"source_name":         str(),
		"ref":                 str(),
		"provenance":          str(),
		"fingerprint":         str(),
		"risk_score":          {Type: "integer"},
		"drift_type":          {Type: "string", Enum: []string{"deleted", "replaced", "relocated", "permission_changed", "unknown"}},
		"credential_class":    str(),
		"expected_mode":       str(),
		"actual_mode":         str(),
		"triage_status":       {Type: "string", Enum: discoveryTriageStatusEnum},
		"triage_actor":        str(),
		"triage_reason":       str(),
		"triaged_at":          timestamp(),
		"metadata":            {Type: "object"},
		"recommended_action":  str(),
		"available_decisions": {Type: "array", Items: str()},
		"evidence_refs":       {Type: "array", Items: str()},
		"triage_assignee":     str(),
		"triage_due_at":       timestamp(),
		"triage_evidence_ref": str(),
		"risk_accepted_until": timestamp(),
		"overdue":             {Type: "boolean"},
		"regressed":           {Type: "boolean"},
	}, "finding_id", "run_id", "source_id", "source_name", "ref", "provenance", "fingerprint", "risk_score", "drift_type", "credential_class", "triage_status", "metadata", "recommended_action", "available_decisions", "evidence_refs")
	driftRemediation := object(map[string]*Schema{
		"capability":     str(),
		"dashboard_path": str(),
		"sources_path":   str(),
		"runs_path":      str(),
		"findings_path":  str(),
		"summary":        ref("DriftRemediationSummary"),
		"findings":       {Type: "array", Items: ref("DriftRemediationFinding")},
		"next_cursor":    str(),
	}, "capability", "dashboard_path", "sources_path", "runs_path", "findings_path", "summary", "findings")
	driftRemediationDecision := object(map[string]*Schema{
		"decision":      str(),
		"evidence_refs": {Type: "array", Items: str()},
		"finding":       ref("DriftRemediationFinding"),
	}, "decision", "evidence_refs", "finding")
	nhiInventoryItem := object(map[string]*Schema{
		"id":           str(),
		"tenant_id":    uuid(),
		"kind":         str(),
		"source":       str(),
		"display_name": str(),
		"owner_id":     uuid(),
		"status":       str(),
		"ref":          str(),
		"provenance":   str(),
		"fingerprint":  str(),
		"risk_score":   {Type: "integer"},
		"metadata":     {Type: "object"},
		"not_before":   timestamp(),
		"not_after":    timestamp(),
		"may":          {Type: "array", Items: str()},
		"last_used":    str(),
		"last_used_at": timestamp(),
		"ends_by":      str(),
		"also_found": {Type: "array", Description: "The other records of this same object, found again by discovery.",
			Items: object(map[string]*Schema{"id": str(), "source": str(), "provenance": str()}, "id", "source")},
		"discovered_at": timestamp(),
		"created_at":    timestamp(),
	}, "id", "tenant_id", "kind", "source", "display_name", "status", "metadata", "created_at")
	nhiInventoryRecordSummary := object(map[string]*Schema{
		"counting_mode":              {Type: "string", Enum: []string{"durable_source_records_not_unique_credentials"}},
		"total_records":              {Type: "integer"},
		"managed_identity_records":   {Type: "integer"},
		"certificate_records":        {Type: "integer"},
		"api_token_records":          {Type: "integer"},
		"agent_records":              {Type: "integer"},
		"discovery_finding_records":  {Type: "integer"},
		"privileged_account_records": {Type: "integer", Description: "brokered accounts: privileged access targets (A276)"},
	}, "counting_mode", "total_records", "managed_identity_records", "certificate_records", "api_token_records", "agent_records", "discovery_finding_records")
	nhiInventory := object(map[string]*Schema{
		"generated_at":          timestamp(),
		"items":                 {Type: "array", Items: ref("NHIInventoryItem")},
		"summary":               {Type: "object"},
		"record_summary":        ref("NHIInventoryRecordSummary"),
		"coverage":              {Type: "array", Items: str()},
		"without_owner_by_kind": {Type: "object", Description: "the records of this inventory that name no owner, by kind", AdditionalProperties: &Schema{Type: "integer"}},
		"without_owner_scope":   {Type: "string", Description: "what without_owner_by_kind counts and which other views count fewer kinds of record"},
		"complete":              {Type: "boolean", Description: "false when a source holds more records than the inventory reads; the counts then cover the records read"},
		"truncated_sources":     {Type: "array", Items: str(), Description: "the sources that were cut at the limit"},
		"items_total":           {Type: "integer", Description: "the number of records the counts cover; items holds the first rows of them when limit is set"},
		"notice":                {Type: "string", Description: "says in words that the counts are not complete; absent when they are"},
	}, "generated_at", "items", "summary", "record_summary", "coverage")
	nhiShadowSummary := object(map[string]*Schema{
		"total_analyzed": {Type: "integer"},
		"findings":       {Type: "integer"},
		"unmanaged":      {Type: "integer"},
		"investigating":  {Type: "integer"},
		"remediated":     {Type: "integer"},
		"accepted_risk":  {Type: "integer"},
		"removed":        {Type: "integer", Description: "findings their source no longer lists, such as an MCP server whose configuration left the host"},
		"unregistered":   {Type: "integer"},
		"ownerless":      {Type: "integer"},
		"critical":       {Type: "integer"},
		"high":           {Type: "integer"},
		"medium":         {Type: "integer"},
		"low":            {Type: "integer"},
		"kind_counts":    {Type: "object"},
		"surface_counts": {Type: "object"},
	}, "total_analyzed", "findings", "unmanaged", "investigating", "remediated", "accepted_risk", "removed", "unregistered", "ownerless", "critical", "high", "medium", "low", "kind_counts", "surface_counts")
	nhiShadowFinding := object(map[string]*Schema{
		"finding_id":          uuid(),
		"source_id":           uuid(),
		"run_id":              uuid(),
		"kind":                str(),
		"ref":                 str(),
		"display_name":        str(),
		"surface":             str(),
		"system":              str(),
		"provenance":          str(),
		"fingerprint":         str(),
		"triage_status":       {Type: "string", Enum: []string{"unmanaged", "investigating"}},
		"managed_identity_id": uuid(),
		"owner_status":        {Type: "string", Enum: []string{"owned_metadata", "ownerless"}},
		"severity":            {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":          {Type: "integer"},
		"recommendation":      str(),
		"evidence_refs":       {Type: "array", Items: str()},
		"discovered_at":       timestamp(),
	}, "finding_id", "source_id", "run_id", "kind", "ref", "display_name", "provenance", "triage_status", "owner_status", "severity", "risk_score", "recommendation", "evidence_refs", "discovered_at")
	nhiShadowPosture := object(map[string]*Schema{
		"capability":          str(),
		"generated_at":        timestamp(),
		"coverage":            {Type: "array", Items: str()},
		"summary":             ref("NHIShadowSummary"),
		"findings":            {Type: "array", Items: ref("NHIShadowFinding")},
		"recommended_actions": {Type: "array", Items: str()},
		"evidence_refs":       {Type: "array", Items: str()},
	}, "capability", "generated_at", "coverage", "summary", "findings", "recommended_actions", "evidence_refs")
	nhiPolicyComplianceSummary := object(map[string]*Schema{
		"total_analyzed":           {Type: "integer"},
		"compliant":                {Type: "integer"},
		"violations":               {Type: "integer"},
		"rotation_violations":      {Type: "integer"},
		"scope_violations":         {Type: "integer"},
		"geo_violations":           {Type: "integer"},
		"expiry_violations":        {Type: "integer"},
		"business_purpose_missing": {Type: "integer"},
		"critical":                 {Type: "integer"},
		"high":                     {Type: "integer"},
		"medium":                   {Type: "integer"},
		"low":                      {Type: "integer"},
	}, "total_analyzed", "compliant", "violations", "rotation_violations", "scope_violations", "geo_violations", "expiry_violations", "business_purpose_missing", "critical", "high", "medium", "low")
	nhiPolicyComplianceFinding := object(map[string]*Schema{
		"inventory_id":          str(),
		"kind":                  str(),
		"source":                str(),
		"display_name":          str(),
		"owner_id":              uuid(),
		"status":                str(),
		"policy_status":         {Type: "string", Enum: []string{"compliant", "violating"}},
		"severity":              {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":            {Type: "integer"},
		"violation_types":       {Type: "array", Items: str()},
		"rotation_cadence_days": {Type: "integer"},
		"credential_age_days":   {Type: "integer"},
		"max_ttl_days":          {Type: "integer"},
		"remaining_ttl_days":    {Type: "integer"},
		"allowed_scopes":        {Type: "array", Items: str()},
		"granted_scopes":        {Type: "array", Items: str()},
		"disallowed_scopes":     {Type: "array", Items: str()},
		"allowed_geos":          {Type: "array", Items: str()},
		"observed_geos":         {Type: "array", Items: str()},
		"disallowed_geos":       {Type: "array", Items: str()},
		"business_purpose":      str(),
		"recommendation":        str(),
		"evidence_refs":         {Type: "array", Items: str()},
		"last_rotated_at":       timestamp(),
		"expires_at":            timestamp(),
	}, "inventory_id", "kind", "source", "display_name", "status", "policy_status", "severity", "risk_score", "violation_types", "recommendation", "evidence_refs")
	nhiPolicyCompliance := object(map[string]*Schema{
		"capability":          str(),
		"generated_at":        timestamp(),
		"coverage":            {Type: "array", Items: str()},
		"summary":             ref("NHIPolicyComplianceSummary"),
		"findings":            {Type: "array", Items: ref("NHIPolicyComplianceFinding")},
		"recommended_actions": {Type: "array", Items: str()},
		"evidence_refs":       {Type: "array", Items: str()},
	}, "capability", "generated_at", "coverage", "summary", "findings", "recommended_actions", "evidence_refs")
	nhiOverPrivilegeSummary := object(map[string]*Schema{
		"total_analyzed":        {Type: "integer"},
		"overprivileged":        {Type: "integer"},
		"critical":              {Type: "integer"},
		"high":                  {Type: "integer"},
		"medium":                {Type: "integer"},
		"low":                   {Type: "integer"},
		"least_privilege_plans": {Type: "integer"},
		"unused_grants":         {Type: "integer"},
		"wildcard_grants":       {Type: "integer"},
	}, "total_analyzed", "overprivileged", "critical", "high", "medium", "low", "least_privilege_plans", "unused_grants", "wildcard_grants")
	nhiOverPrivilegeFinding := object(map[string]*Schema{
		"inventory_id":       str(),
		"ref":                str(),
		"kind":               str(),
		"source":             str(),
		"display_name":       str(),
		"owner_id":           uuid(),
		"status":             str(),
		"severity":           {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":         {Type: "integer"},
		"finding_types":      {Type: "array", Items: str()},
		"granted_scopes":     {Type: "array", Items: str()},
		"used_scopes":        {Type: "array", Items: str()},
		"unused_scopes":      {Type: "array", Items: str()},
		"recommended_scopes": {Type: "array", Items: str()},
		"unused_ratio":       {Type: "number"},
		"recommendation":     str(),
		"evidence_refs":      {Type: "array", Items: str()},
		"last_used_at":       timestamp(),
	}, "inventory_id", "kind", "source", "display_name", "status", "severity", "risk_score", "finding_types", "granted_scopes", "used_scopes", "unused_scopes", "recommended_scopes", "unused_ratio", "recommendation", "evidence_refs")
	nhiOverPrivilegePosture := object(map[string]*Schema{
		"capability":   str(),
		"generated_at": timestamp(),
		"coverage":     {Type: "array", Items: str()},
		"summary":      ref("NHIOverPrivilegeSummary"),
		"findings":     {Type: "array", Items: ref("NHIOverPrivilegeFinding")},
	}, "capability", "generated_at", "coverage", "summary", "findings")
	nhiStaleThresholds := object(map[string]*Schema{
		"stale_activity_days":     {Type: "integer"},
		"dormant_activity_days":   {Type: "integer"},
		"unused_no_activity_days": {Type: "integer"},
	}, "stale_activity_days", "dormant_activity_days", "unused_no_activity_days")
	nhiStaleSummary := object(map[string]*Schema{
		"total_analyzed":  {Type: "integer"},
		"findings":        {Type: "integer"},
		"stale":           {Type: "integer"},
		"dormant":         {Type: "integer"},
		"unused":          {Type: "integer"},
		"orphaned":        {Type: "integer"},
		"critical":        {Type: "integer"},
		"high":            {Type: "integer"},
		"medium":          {Type: "integer"},
		"low":             {Type: "integer"},
		"recommendations": {Type: "integer"},
		"resolved":        {Type: "integer"},
	}, "total_analyzed", "findings", "stale", "dormant", "unused", "orphaned", "critical", "high", "medium", "low", "recommendations", "resolved")
	nhiStaleFinding := object(map[string]*Schema{
		"inventory_id":      str(),
		"ref":               str(),
		"kind":              str(),
		"source":            str(),
		"display_name":      str(),
		"owner_id":          uuid(),
		"owner_status":      {Type: "string", Enum: []string{"owned", "subject_bound", "orphaned"}},
		"status":            str(),
		"severity":          {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":        {Type: "integer"},
		"finding_types":     {Type: "array", Items: str()},
		"activity_age_days": {Type: "integer"},
		"created_age_days":  {Type: "integer"},
		"last_activity_at":  timestamp(),
		"last_seen_at":      timestamp(),
		"last_used_at":      timestamp(),
		"created_at":        timestamp(),
		"recommendation":    str(),
		"evidence_refs":     {Type: "array", Items: str()},
		"usage":             ref("NHIStaleUsage"),
	}, "inventory_id", "kind", "source", "display_name", "owner_status", "status", "severity", "risk_score", "finding_types", "activity_age_days", "created_age_days", "created_at", "recommendation", "evidence_refs")
	nhiStaleUsageSource := object(map[string]*Schema{
		"source_kind":   str(),
		"source":        {Type: "string", Description: "Where the credential was used from: a client network (/24 or /64) or an attested workload."},
		"days_seen":     {Type: "integer"},
		"first_seen_at": timestamp(),
		"last_seen_at":  timestamp(),
		"new":           {Type: "boolean", Description: "Used from here on fewer than three days while another source is established; flagged as new_source."},
	}, "source", "days_seen", "first_seen_at", "last_seen_at", "new")
	nhiStaleUsage := object(map[string]*Schema{
		"tracked_since":    timestamp(),
		"last_used_at":     timestamp(),
		"last_used_source": str(),
		"sources":          {Type: "array", Items: ref("NHIStaleUsageSource"), Description: "Newest first, at most 20."},
		"sources_omitted":  {Type: "integer", Description: "Sources past the 20 listed."},
	}, "sources")
	nhiStalePosture := object(map[string]*Schema{
		"capability":   str(),
		"generated_at": timestamp(),
		"coverage":     {Type: "array", Items: str()},
		"thresholds":   ref("NHIStaleThresholds"),
		"summary":      ref("NHIStaleSummary"),
		"findings":     {Type: "array", Items: ref("NHIStaleFinding")},
	}, "capability", "generated_at", "coverage", "thresholds", "summary", "findings")
	nhiStaticThresholds := object(map[string]*Schema{
		"long_lived_credential_days": {Type: "integer"},
		"rotation_overdue_days":      {Type: "integer"},
		"no_expiry_minimum_age_days": {Type: "integer"},
	}, "long_lived_credential_days", "rotation_overdue_days", "no_expiry_minimum_age_days")
	nhiStaticSummary := object(map[string]*Schema{
		"total_analyzed":     {Type: "integer"},
		"findings":           {Type: "integer"},
		"long_lived":         {Type: "integer"},
		"static_credentials": {Type: "integer"},
		"no_expiry":          {Type: "integer"},
		"rotation_overdue":   {Type: "integer"},
		"critical":           {Type: "integer"},
		"high":               {Type: "integer"},
		"medium":             {Type: "integer"},
		"low":                {Type: "integer"},
		"recommendations":    {Type: "integer"},
	}, "total_analyzed", "findings", "long_lived", "static_credentials", "no_expiry", "rotation_overdue", "critical", "high", "medium", "low", "recommendations")
	nhiStaticFinding := object(map[string]*Schema{
		"inventory_id":        str(),
		"ref":                 str(),
		"kind":                str(),
		"source":              str(),
		"display_name":        str(),
		"owner_id":            uuid(),
		"owner_status":        {Type: "string", Enum: []string{"owned", "subject_bound", "orphaned"}},
		"status":              str(),
		"severity":            {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":          {Type: "integer"},
		"finding_types":       {Type: "array", Items: str()},
		"credential_age_days": {Type: "integer"},
		"ttl_days":            {Type: "integer"},
		"rotation_age_days":   {Type: "integer"},
		"created_at":          timestamp(),
		"expires_at":          timestamp(),
		"last_rotated_at":     timestamp(),
		"recommendation":      str(),
		"evidence_refs":       {Type: "array", Items: str()},
	}, "inventory_id", "kind", "source", "display_name", "owner_status", "status", "severity", "risk_score", "finding_types", "credential_age_days", "ttl_days", "rotation_age_days", "created_at", "recommendation", "evidence_refs")
	nhiStaticPosture := object(map[string]*Schema{
		"capability":   str(),
		"generated_at": timestamp(),
		"coverage":     {Type: "array", Items: str()},
		"thresholds":   ref("NHIStaticThresholds"),
		"summary":      ref("NHIStaticSummary"),
		"findings":     {Type: "array", Items: ref("NHIStaticFinding")},
	}, "capability", "generated_at", "coverage", "thresholds", "summary", "findings")
	nhiExposureSummary := object(map[string]*Schema{
		"total_analyzed":         {Type: "integer"},
		"findings":               {Type: "integer"},
		"internet_exposed":       {Type: "integer"},
		"insecure_transport":     {Type: "integer"},
		"weak_authentication":    {Type: "integer"},
		"public_callbacks":       {Type: "integer"},
		"missing_network_policy": {Type: "integer"},
		"wildcard_reachability":  {Type: "integer"},
		"probed":                 {Type: "integer"},
		"live_reachable":         {Type: "integer"},
		"path_validated":         {Type: "integer"},
		"path_open":              {Type: "integer"},
		"critical":               {Type: "integer"},
		"high":                   {Type: "integer"},
		"medium":                 {Type: "integer"},
		"low":                    {Type: "integer"},
		"recommendations":        {Type: "integer"},
	}, "total_analyzed", "findings", "internet_exposed", "insecure_transport", "weak_authentication", "public_callbacks", "missing_network_policy", "wildcard_reachability", "probed", "live_reachable", "path_validated", "path_open", "critical", "high", "medium", "low", "recommendations")
	nhiExposureFinding := object(map[string]*Schema{
		"inventory_id":       str(),
		"ref":                str(),
		"kind":               str(),
		"source":             str(),
		"display_name":       str(),
		"owner_id":           uuid(),
		"owner_status":       {Type: "string", Enum: []string{"owned", "subject_bound", "orphaned"}},
		"status":             str(),
		"severity":           {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score":         {Type: "integer"},
		"finding_types":      {Type: "array", Items: str()},
		"exposure_level":     str(),
		"network_surface":    str(),
		"public_endpoints":   {Type: "array", Items: str()},
		"callback_urls":      {Type: "array", Items: str()},
		"transport_security": str(),
		"auth_mode":          str(),
		"environment":        str(),
		"recommendation":     str(),
		"evidence_refs":      {Type: "array", Items: str()},
		"reachability":       ref("NHIExposureReachability"),
		"attack_path":        ref("NHIExposureAttackPath"),
	}, "inventory_id", "kind", "source", "display_name", "owner_status", "status", "severity", "risk_score", "finding_types", "exposure_level", "network_surface", "public_endpoints", "callback_urls", "transport_security", "auth_mode", "recommendation", "evidence_refs")
	nhiExposureReachabilityProbe := object(map[string]*Schema{
		"address": str(), "server_name": str(),
		"outcome":   {Type: "string", Enum: []string{"tls_certificate", "unparseable_certificate", "listener_without_tls", "not_public", "unreachable"}},
		"reachable": {Type: "boolean"}, "observed_at": timestamp(), "observed_fingerprint": str(), "error": str(), "agent": str(),
	}, "address", "outcome", "reachable", "observed_at")
	nhiExposureReachability := object(map[string]*Schema{
		"status":    {Type: "string", Enum: []string{"reachable", "unreachable", "not_public"}},
		"probed_at": timestamp(), "endpoints": {Type: "array", Items: ref("NHIExposureReachabilityProbe")},
	}, "status", "probed_at", "endpoints")
	nhiExposureProbeRequest := object(map[string]*Schema{
		"inventory_ids": {Type: "array", Items: str(), MaxItems: orchestrator.MaxExposureProbeEndpoints},
	})
	nhiExposureProbeEndpoint := object(map[string]*Schema{
		"inventory_id": str(), "endpoint": str(), "address": str(), "server_name": str(),
	}, "inventory_id", "endpoint", "address")
	nhiExposureProbeResult := object(map[string]*Schema{
		"run_id": uuid(), "vantage": {Type: "string", Enum: []string{"relay"}},
		"endpoints": {Type: "array", Items: ref("NHIExposureProbeEndpoint")}, "omitted": {Type: "integer"},
		"requested_at": timestamp(),
	}, "run_id", "vantage", "endpoints", "omitted", "requested_at")
	attackPathStatus := []string{"open", "blocked", "not_in_account", "unknown"}
	nhiExposureAttackPathAddress := object(map[string]*Schema{
		"address": str(), "status": {Type: "string", Enum: attackPathStatus},
		"blocked_by": {Type: "string", Enum: []string{"route", "network_acl", "network_acl_return", "security_group", "firewall", "network_security_group", "public_ip", "listener", "nat_gateway"}},
		"resource":   str(), "rule": str(), "path": {Type: "array", Items: str()}, "reason": str(), "checked_at": timestamp(),
	}, "address", "status", "checked_at")
	nhiExposureAttackPath := object(map[string]*Schema{
		"status":     {Type: "string", Enum: attackPathStatus},
		"checked_at": timestamp(), "endpoints": {Type: "array", Items: ref("NHIExposureAttackPathAddress")},
	}, "status", "checked_at", "endpoints")
	nhiAttackPathRequest := object(map[string]*Schema{
		"source_id":     uuid(),
		"inventory_ids": {Type: "array", Items: str(), MaxItems: orchestrator.MaxAttackPathEndpoints},
	}, "source_id")
	nhiAttackPathResult := object(map[string]*Schema{
		"run_id": uuid(), "source_id": uuid(),
		"endpoints": {Type: "array", Items: ref("NHIExposureProbeEndpoint")}, "omitted": {Type: "integer"},
		"requested_at": timestamp(),
	}, "run_id", "source_id", "endpoints", "omitted", "requested_at")
	nhiExposurePosture := object(map[string]*Schema{
		"capability":   str(),
		"generated_at": timestamp(),
		"coverage":     {Type: "array", Items: str()},
		"summary":      ref("NHIExposureSummary"),
		"findings":     {Type: "array", Items: ref("NHIExposureFinding")},
	}, "capability", "generated_at", "coverage", "summary", "findings")
	nhiStaleHandoffRequest := object(map[string]*Schema{
		"owner_id": uuid(), "inventory_ids": {Type: "array", Items: str()}, "reason": str(),
	}, "owner_id", "inventory_ids", "reason")
	nhiStaleHandoffItem := object(map[string]*Schema{
		"inventory_id": str(), "display_name": str(), "kind": str(), "from_owner_id": str(),
		"from_owner_status": str(), "finding_types": {Type: "array", Items: str()},
	}, "inventory_id", "display_name", "kind", "from_owner_status", "finding_types")
	nhiStaleHandoffResult := object(map[string]*Schema{
		"owner_id": uuid(), "items": {Type: "array", Items: ref("NHIStaleHandoffItem")},
		"assigned_by": str(), "assigned_at": timestamp(), "notice_queued": {Type: "boolean"},
	}, "owner_id", "items", "assigned_by", "assigned_at", "notice_queued")
	nhiPostureAutomationSummary := object(map[string]*Schema{
		"violations": {Type: "integer"}, "revoke": {Type: "integer"}, "right_size": {Type: "integer"},
		"revoke_oauth_grant": {Type: "integer"}, "block_oauth_app": {Type: "integer"},
		"report_only": {Type: "integer"}, "not_applicable": {Type: "integer"},
	}, "violations", "revoke", "right_size", "revoke_oauth_grant", "block_oauth_app", "report_only", "not_applicable")
	nhiPostureAutomationRun := object(map[string]*Schema{
		"id": uuid(), "playbook_id": str(), "status": str(), "phase": str(), "created_at": timestamp(),
	}, "id", "playbook_id", "status", "phase", "created_at")
	nhiPostureAutomationItem := object(map[string]*Schema{
		"inventory_id": str(), "display_name": str(), "kind": str(), "status": str(),
		"posture": {Type: "array", Items: str()}, "rule": str(), "severity": str(), "reason": str(),
		"remediation": {Type: "string", Enum: []string{"revoke", "right_size", "revoke_oauth_grant", "block_oauth_app"}},
		"action": {Type: "string", Enum: []string{"revoke", "right_size", "revoke_oauth_grant", "block_oauth_app",
			"report_only", "not_applicable"}},
		"detail":   str(),
		"last_run": ref("NHIPostureAutomationRun"),
	}, "inventory_id", "display_name", "kind", "status", "posture", "rule", "action")
	nhiPostureAutomation := object(map[string]*Schema{
		"capability": str(), "generated_at": timestamp(), "coverage": {Type: "array", Items: str()},
		"policy_module_sha256": str(), "policy_evaluated": {Type: "integer"}, "policy_evaluation_errors": {Type: "integer"},
		"summary": ref("NHIPostureAutomationSummary"), "items": {Type: "array", Items: ref("NHIPostureAutomationItem")},
		"evidence_refs": {Type: "array", Items: str()}, "per_tenant_sweep_limit": {Type: "integer"},
	}, "capability", "generated_at", "coverage", "policy_evaluated", "policy_evaluation_errors", "summary", "items", "evidence_refs", "per_tenant_sweep_limit")
	nhiDecommissionSignal := object(map[string]*Schema{
		"type":            {Type: "string", Enum: []string{"departure", "vendor_term", "inactivity"}},
		"subject":         str(),
		"owner_id":        uuid(),
		"owner_name":      str(),
		"vendor_name":     str(),
		"identity_id":     uuid(),
		"inactive_before": timestamp(),
		"evidence_refs":   {Type: "array", Items: str()},
	}, "type")
	nhiDecommissionRequest := object(map[string]*Schema{
		"reason":            str(),
		"revocation_reason": str(),
		"signals":           {Type: "array", Items: ref("NHIDecommissionSignal")},
	}, "signals")
	nhiDecommissionSummary := object(map[string]*Schema{
		"total_matched": {Type: "integer"},
		"revoked":       {Type: "integer"},
		"retired":       {Type: "integer"},
		"skipped":       {Type: "integer"},
		"refused":       {Type: "integer"},
		"failed":        {Type: "integer"},
	}, "total_matched", "revoked", "retired", "skipped", "refused", "failed")
	nhiDecommissionItem := object(map[string]*Schema{
		"identity_id":   uuid(),
		"name":          str(),
		"kind":          str(),
		"owner_id":      uuid(),
		"signal_type":   {Type: "string", Enum: []string{"departure", "vendor_term", "inactivity"}},
		"action":        {Type: "string", Enum: []string{"revoked", "retired", "skipped", "refused", "failed"}},
		"from":          str(),
		"to":            str(),
		"evidence_refs": {Type: "array", Items: str()},
		"error":         str(),
	}, "identity_id", "name", "kind", "owner_id", "signal_type", "action", "from", "to")
	nhiDecommissionResponse := object(map[string]*Schema{
		"capability": str(),
		"coverage":   {Type: "array", Items: str()},
		"reason":     str(),
		"summary":    ref("NHIDecommissionSummary"),
		"items":      {Type: "array", Items: ref("NHIDecommissionItem")},
	}, "capability", "coverage", "reason", "summary", "items")
	ownershipAttributionOwner := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "kind": {Type: "string", Enum: []string{"user", "team", "workload", "service", "vendor"}},
		"name": str(), "email": str(),
	}, "id", "tenant_id", "kind", "name")
	ownershipAttributionItem := object(map[string]*Schema{
		"id": str(), "tenant_id": uuid(), "kind": str(), "source": str(),
		"display_name": str(), "ref": str(), "fingerprint": {Type: "string", Description: "SHA-256 fingerprint of the certificate this record describes; records that share it are one certificate in several places."}, "owner": ref("OwnershipAttributionOwner"),
		"attribution_status":   {Type: "string", Enum: []string{"attributed", "orphaned"}},
		"attribution_source":   str(),
		"attribution_evidence": {Type: "array", Items: str()},
		"places":               {Type: "array", Items: object(map[string]*Schema{"source": str(), "ref": str()}, "source"), Description: "The other records of the same certificate, where else it was found. One certificate is one record."},
		"created_at":           timestamp(),
		"discovered_at":        timestamp(),
	}, "id", "tenant_id", "kind", "source", "display_name", "attribution_status", "attribution_source", "attribution_evidence", "created_at")
	ownershipAttribution := object(map[string]*Schema{
		"generated_at":          timestamp(),
		"items":                 {Type: "array", Items: ref("OwnershipAttributionItem")},
		"summary":               {Type: "object"},
		"coverage":              {Type: "array", Items: str()},
		"without_owner_by_kind": {Type: "object", Description: "the records no owner could be attributed to, by kind", AdditionalProperties: &Schema{Type: "integer"}},
		"without_owner_scope":   {Type: "string", Description: "what without_owner_by_kind counts and which other views count fewer kinds of record"},
		"complete":              {Type: "boolean", Description: "false when a source holds more records than the inventory reads; the counts then cover the records read"},
		"truncated_sources":     {Type: "array", Items: str(), Description: "the sources that were cut at the limit"},
		"items_total":           {Type: "integer", Description: "the number of records the counts cover; items holds the first rows of them when limit is set"},
		"notice":                {Type: "string", Description: "says in words that the counts are not complete; absent when they are"},
	}, "generated_at", "items", "summary", "coverage")
	connectorCatalogItem := object(map[string]*Schema{
		"name": str(), "kind": str(), "delivery_mode": str(), "rollback": str(),
		// D4: whether trstctl can PERFORM that rollback or only describe it.
		"executes_rollback": {Type: "boolean"},
		// E1: whether this family's deploy is exercised against a faithful
		// double of its device API, not only the in-memory conformance suite.
		"device_proven": {Type: "boolean"},
		// E3: what this repository can truthfully attest about the family.
		"support": ref("ConnectorSupportRow"),
		// B-6: live sandbox facts from the connector registry.
		"native":        {Type: "boolean"},
		"capabilities":  {Type: "array", Items: str()},
		"replay_safety": {Type: "string", Enum: []string{"at-most-once", "reconciled"}},
		// A74/A75: who executes the family in this estate, and where its
		// declared grant was read from.
		"executor":     {Type: "string", Enum: []string{"host_agent", "network_relay", "control_plane", "none"}},
		"grant_source": {Type: "string", Enum: []string{"registry", "shipped", "none"}},
		// A153: how the executor runs the family's code.
		"isolation": {Type: "string", Enum: []string{"wasm_sandbox", "in_process"}},
		// A3: where this connector's deploy work executes, from the live census.
		"target_vantage": {Type: "string", Enum: []string{"control_plane", "host_agent", "network_relay"}},
		// A122: whether the family's appliance can generate the key and send
		// only a CSR (key_generation=appliance), from the appliance-key census.
		"appliance_key_generation": {Type: "boolean"},
		// E1: present for every family in the accepted 13-family denominator,
		// including host/cloud families whose network-relay path is unimplemented.
		"relay_parity": ref("ConnectorRelayParity"),
		// A242: how far the family is proven, on one ladder.
		"qualification": {Type: "string", Enum: []string{"discovered", "implemented", "served", "locally-proven", "vendor-qualified"},
			Description: "discovered: known, not implemented; implemented: the code ships but nothing here executes it; served: the product executes it, proven through its served path against a stand-in; locally-proven: also against the vendor's own software; vendor-qualified: also against the vendor's live service or hardware."},
	}, "name", "kind", "delivery_mode", "rollback", "native", "capabilities", "replay_safety", "target_vantage", "device_proven", "qualification")
	// E1: which per-family gates a family has cleared, and which hold it back.
	// Missing gates are named rather than counted: "two gates left" invites a
	// reader to assume the remaining two are small and alike.
	connectorRelayParity := object(map[string]*Schema{
		"met":            {Type: "array", Items: str()},
		"missing":        {Type: "array", Items: str()},
		"outstanding":    {Type: "array", Items: str()},
		"disposition":    {Type: "string", Enum: []string{"migrated", "architecture_exception", "unimplemented"}},
		"relay_migrated": {Type: "boolean"},
		// cp_retained is a compatibility field for an open architecture
		// exception; disposition is the authoritative closed classification.
		"cp_retained": {Type: "boolean"},
		"scope_note":  str(),
		"detail":      str(),
	}, "met", "missing", "outstanding", "relay_migrated", "detail")
	// E3: deliberately no firmware version field. A version range is a claim
	// about hardware nothing here runs, and a schema field for one would invite
	// somebody to fill it.
	connectorSupportRow := object(map[string]*Schema{
		"api_contract":      str(),
		"proven_operations": {Type: "array", Items: str()},
		"known_limits":      {Type: "array", Items: str()},
		"hardware_tested":   {Type: "boolean"},
		"detail":            str(),
	}, "api_contract", "proven_operations", "known_limits", "hardware_tested", "detail")
	// J2: whether this deployment's backup was last VERIFIED, not merely taken.
	drArtifactFailure := object(map[string]*Schema{
		"name": str(), "required": {Type: "boolean"}, "detail": str(),
	}, "name", "required", "detail")
	drDrill := object(map[string]*Schema{
		"id":           str(),
		"outcome":      {Type: "string", Enum: []string{"restored", "failed", "skipped"}},
		"ran_at":       timestamp(),
		"completed_at": timestamp(),
		"rpo_seconds":  {Type: "integer"}, "rto_seconds": {Type: "integer"},
		"events_restored":           {Type: "integer"},
		"postgres_records_restored": {Type: "integer"},
		"postgres_tables_restored":  {Type: "object", AdditionalProperties: &Schema{Type: "integer"}},
		"artifacts_restored":        {Type: "array", Items: str()},
		"full_set_restored":         {Type: "boolean"},
		"store_healthy":             {Type: "boolean"},
		"event_log_healthy":         {Type: "boolean"},
		"signer_healthy":            {Type: "boolean"},
		"server_healthy":            {Type: "boolean"},
		"detail":                    str(),
		"limitations":               {Type: "array", Items: str()},
		"signature_verified":        {Type: "boolean"},
		"signer_key_id":             str(),
		"signer_algorithm":          str(),
		"signature":                 str(),
		"verification_jwks":         {Type: "object", AdditionalProperties: &Schema{}},
		"signed_evidence":           {Type: "object", AdditionalProperties: &Schema{}},
	}, "outcome", "ran_at", "rpo_seconds", "rto_seconds", "events_restored",
		"postgres_records_restored", "postgres_tables_restored", "artifacts_restored",
		"full_set_restored", "store_healthy", "event_log_healthy", "signer_healthy", "server_healthy",
		"detail", "limitations")
	drPosture := object(map[string]*Schema{
		"backup_configured":      {Type: "boolean"},
		"last_backup_at":         timestamp(),
		"last_verified_at":       timestamp(),
		"verified":               {Type: "boolean"},
		"artifacts_checked":      {Type: "integer"},
		"artifacts_unverifiable": {Type: "integer"},
		"failures":               {Type: "array", Items: ref("DRArtifactFailure")},
		"detail":                 str(), "guidance": str(),
		// J2: absent until a drill has run, and absent is the point — an
		// always-present object would give a never-drilled deployment a
		// zero-valued drill that reads as a clean one.
		"last_drill":    ref("DRDrill"),
		"drill_history": {Type: "array", Items: ref("DRDrill")},
	}, "backup_configured", "verified", "artifacts_checked", "artifacts_unverifiable", "detail", "guidance")
	restoreNotice := object(map[string]*Schema{
		"pending":         {Type: "boolean"},
		"cut_at":          timestamp(),
		"restored_at":     timestamp(),
		"acknowledged_at": timestamp(),
		"acknowledged_by": str(),
		"guidance":        str(),
	}, "pending")
	// I4: recent enrollment refusals, classified.
	enrollmentDiagnostic := object(map[string]*Schema{
		"id":       str(),
		"protocol": {Type: "string", Enum: []string{"acme", "est", "scep", "cmp", "adcs"}},
		"step":     str(), "cause": str(), "summary": str(),
		"remediation": str(), "actionable": {Type: "boolean"},
		"observed_at": timestamp(), "count": {Type: "integer"},
		"operation_ref": str(), "identity_ref": str(), "endpoint_ref": str(),
		"verification_kind":    {Type: "string", Enum: []string{"endpoint.verify"}},
		"verification_address": str(), "verification_server_name": str(),
		"expected_fingerprint": str(), "verification_endpoint_id": str(),
		"verification_queued_at":       timestamp(),
		"verification_status":          {Type: "string", Enum: []string{"queued", "verified", "diverged", "unreachable"}},
		"verification_evidence_digest": str(), "verification_agent": str(),
		"verification_checked_at": timestamp(), "verification_result_path": str(),
	}, "id", "protocol", "step", "cause", "summary", "actionable", "observed_at", "count")
	enrollmentDiagnosticList := object(map[string]*Schema{
		"items":         {Type: "array", Items: ref("EnrollmentDiagnostic")},
		"unknown_count": {Type: "integer"},
		"guidance":      str(),
	}, "items", "unknown_count", "guidance")
	enrollmentDiagnosticVerification := object(map[string]*Schema{
		"diagnostic_id": str(), "verification_endpoint_id": str(),
		"status":    {Type: "string", Enum: []string{"queued"}},
		"queued_at": timestamp(), "result_path": str(),
	}, "diagnostic_id", "verification_endpoint_id", "status", "queued_at", "result_path")
	enrollmentDiagnosticSupportAggregate := object(map[string]*Schema{
		"protocol": {Type: "string", Enum: []string{"acme", "est", "scep", "cmp", "adcs"}},
		"cause":    str(), "actionable": {Type: "boolean"}, "count": {Type: "integer"},
	}, "protocol", "cause", "actionable", "count")
	enrollmentDiagnosticsSupportAddendum := object(map[string]*Schema{
		"schema_version": {Type: "integer"},
		"rows":           {Type: "array", Items: ref("EnrollmentDiagnosticSupportAggregate")},
		"unknown_count":  {Type: "integer"},
	}, "schema_version", "rows", "unknown_count")
	relayPluginGrant := object(map[string]*Schema{
		"capability":  {Type: "string", Enum: []string{"fs.read", "fs.write", "net.dial", "input.read", "net.http"}},
		"constraints": {Type: "array", Items: str()},
	}, "capability", "constraints")
	relayPluginEntry := object(map[string]*Schema{
		"name": str(), "digest": str(), "publisher": str(),
		"execution_context": {Type: "string", Enum: []string{"network_relay_wasm"}},
		"grants":            {Type: "array", Items: ref("RelayPluginGrant")},
		"module":            ref("RelayPluginModule"),
	}, "name", "digest", "publisher", "execution_context", "grants")
	relayPluginModuleInput := object(map[string]*Schema{
		"name": str(), "type": {Type: "string", Enum: []string{"string", "integer", "boolean"}},
		"required": {Type: "boolean"}, "secret": {Type: "boolean"}, "description": str(),
	}, "name", "type", "required", "secret")
	relayPluginModuleHealth := object(map[string]*Schema{
		"calls": {Type: "integer"}, "failures": {Type: "integer"}, "consecutive_failures": {Type: "integer"},
		"last_failure": str(),
	}, "calls", "failures", "consecutive_failures")
	relayPluginModule := object(map[string]*Schema{
		"version":      str(),
		"state":        {Type: "string", Enum: []string{"loaded", "awaiting-approval", "incompatible"}},
		"host_api_min": {Type: "integer"}, "host_api_max": {Type: "integer"},
		"actions":      {Type: "array", Items: &Schema{Type: "string", Enum: []string{"deploy", "test", "rollback", "readback", "revoke"}}},
		"idempotency":  {Type: "string", Enum: []string{"replace-by-name", "create-new", "read-before-write"}},
		"revocation":   {Type: "string", Enum: []string{"delete", "unbind", "none"}},
		"credentials":  {Type: "array", Items: str()},
		"inputs":       {Type: "array", Items: ref("RelayPluginModuleInput")},
		"memory_pages": {Type: "integer"}, "timeout_ms": {Type: "integer"},
		"pending_permissions": {Type: "array", Items: str()},
		"state_reason":        str(),
		"health":              ref("RelayPluginModuleHealth"),
	}, "version", "state", "host_api_min", "host_api_max", "actions", "idempotency", "revocation",
		"credentials", "inputs", "memory_pages", "timeout_ms", "pending_permissions", "health")
	relayPluginRuntime := object(map[string]*Schema{
		"agent_id": uuid(), "agent_name": str(), "agent_status": str(),
		"reported_at": timestamp(), "signer_fingerprint": str(),
		"signature_verified": {Type: "boolean"}, "metadata_only": {Type: "boolean"},
		"plugins": {Type: "array", Items: ref("RelayPluginEntry")},
	}, "agent_id", "agent_name", "agent_status", "reported_at", "signer_fingerprint",
		"signature_verified", "metadata_only", "plugins")
	connectorCatalog := object(map[string]*Schema{
		"items":                     {Type: "array", Items: ref("ConnectorCatalogItem")},
		"relay_plugins":             {Type: "array", Items: ref("RelayPluginRuntime")},
		"relay_plugins_next_cursor": str(),
	}, "items")
	acmeDNS01ProviderCatalogItem := object(map[string]*Schema{
		"name":                        str(),
		"display_name":                str(),
		"kind":                        str(),
		"served":                      {Type: "boolean"},
		"propagation_preflight":       {Type: "boolean"},
		"conformance":                 str(),
		"admission_state":             str(),
		"provenance":                  str(),
		"credential_reference_fields": {Type: "array", Items: str()},
		"secret_fields":               {Type: "array", Items: str()},
		"capabilities":                {Type: "array", Items: str()},
		"provider_package":            str(),
		"notes":                       str(),
	}, "name", "display_name", "kind", "served", "propagation_preflight", "conformance", "credential_reference_fields", "secret_fields", "capabilities", "provider_package")
	acmeDNS01ProviderCatalog := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("ACMEDNS01ProviderCatalogItem")},
	}, "items")
	acmeDNS01ProviderConfigReq := object(map[string]*Schema{
		"name": str(), "provider": str(), "zone": str(), "challenge_domain": str(),
		"delegation_target": str(), "credential_refs": {Type: "object"},
		"config": {Type: "object"}, "caa_issuer_domain": str(),
		"allowed_methods": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"http-01", "dns-01", "tls-alpn-01", "dns-persist-01"}}},
		"allow_wildcards": {Type: "boolean"}, "allow_upstream_dv": {Type: "boolean"},
		"allow_private_endpoint":    {Type: "boolean", Description: "Requires egress:private; private_egress_cidrs must fit the operator DNS-01 ceiling."},
		"private_egress_cidrs":      {Type: "array", Items: str()},
		"persist_delegation_target": {Type: "string", Description: "with delegation_target: the CNAME target of the config's _validation-persist names, when it is not delegation_target (P1-L4)"},
	}, "name", "provider")
	acmeDNS01ProviderConfig := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(), "provider": str(), "zone": str(),
		"challenge_domain": str(), "delegation_target": str(), "credential_refs": {Type: "object"},
		"config": {Type: "object"}, "caa_issuer_domain": str(),
		"allowed_methods": {Type: "array", Items: str()}, "allow_wildcards": {Type: "boolean"},
		"allow_upstream_dv":      {Type: "boolean"},
		"allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs":   {Type: "array", Items: str()},
		"secret_handling":        str(), "created_at": timestamp(), "updated_at": timestamp(),
		"persist_delegation_target": {Type: "string", Description: "the CNAME target of the config's _validation-persist names, when it is not delegation_target (P1-L4)"},
	}, "id", "tenant_id", "name", "provider", "credential_refs", "config", "allowed_methods", "secret_handling", "created_at", "updated_at")
	acmeDNS01ProviderConfigList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("ACMEDNS01ProviderConfig")},
	}, "items")
	acmeDNS01PreflightReq := object(map[string]*Schema{
		"config_id": uuid(), "domain": str(), "method_override": {Type: "string", Enum: []string{"http-01", "dns-01", "tls-alpn-01"}},
		"expected_txt": str(), "observed_txt": {Type: "array", Items: str()}, "observed_cname": str(),
		"port80_reachable": {Type: "boolean"},
	}, "config_id", "domain")
	acmeDNS01PreflightCheck := object(map[string]*Schema{
		"name": str(), "status": {Type: "string", Enum: []string{"pass", "fail", "skipped"}}, "detail": str(),
	}, "name", "status", "detail")
	acmeDNS01CAAPolicyRecord := object(map[string]*Schema{
		"flag": {Type: "integer"}, "tag": str(), "value": str(),
	}, "flag", "tag", "value")
	acmeDNS01CAAPolicyEvidence := object(map[string]*Schema{
		"status":            {Type: "string", Enum: []string{"not_configured", "unrestricted", "allowed", "denied", "lookup_failed"}},
		"source":            {Type: "string", Enum: []string{"authoritative_live_dns"}},
		"configured_issuer": str(), "governing_name": str(), "wildcard": {Type: "boolean"},
		"relevant_tag":        {Type: "string", Enum: []string{"issue", "issuewild"}},
		"records":             {Type: "array", Items: ref("ACMEDNS01CAAPolicyRecord")},
		"allowed_issuers":     {Type: "array", Items: str()},
		"recommended_records": {Type: "array", Items: str()},
		"recovery_steps":      {Type: "array", Items: str()},
		"fail_closed":         {Type: "boolean"},
	}, "status", "source", "wildcard", "relevant_tag", "records", "allowed_issuers", "recommended_records", "recovery_steps", "fail_closed")
	acmeDNS01Preflight := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "config_id": uuid(), "domain": str(), "record_name": str(),
		"selected_method": str(), "method_rationale": str(), "wildcard": {Type: "boolean"},
		"checks":        {Type: "array", Items: ref("ACMEDNS01PreflightCheck")},
		"failed_checks": {Type: "array", Items: str()},
		"caa_policy":    ref("ACMEDNS01CAAPolicyEvidence"),
		"txt_observation": object(map[string]*Schema{
			"source":      {Type: "string", Enum: []string{"caller_supplied", "live_dns", "none"}},
			"record_name": str(), "observed": {Type: "array", Items: str()}, "error": str(),
		}, "source", "record_name", "observed"),
	}, "ready", "config_id", "domain", "record_name", "selected_method", "wildcard", "checks", "failed_checks", "caa_policy", "txt_observation")
	acmeDNS01QualificationReq := object(map[string]*Schema{
		"domain": str(),
	}, "domain")
	acmeDNS01QualificationCheck := object(map[string]*Schema{
		"id": str(), "label": str(), "passed": {Type: "boolean"}, "detail": str(), "recovery": str(),
	}, "id", "label", "passed", "detail", "recovery")
	acmeDNS01QualificationPreview := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"config_id": uuid(), "config_name": str(), "provider": str(), "domain": str(),
		"record_name": str(), "wildcard": {Type: "boolean"},
		"credential_reference_fields": {Type: "array", Items: str()},
		"checks":                      {Type: "array", Items: ref("ACMEDNS01QualificationCheck")},
		"blockers":                    {Type: "array", Items: str()},
		"preview_writes":              {Type: "array", Items: str()},
		"preview_external_effects":    {Type: "array", Items: str()},
		"preview_signer_calls":        {Type: "array", Items: str()},
		"execute_writes":              {Type: "array", Items: str()},
		"execute_external_effects":    {Type: "array", Items: str()},
		"execute_signer_calls":        {Type: "array", Items: str()},
		"recovery_steps":              {Type: "array", Items: str()},
		"least_privilege_checklist":   {Type: "array", Items: str()},
		"secret_data_handling":        str(),
	}, "ready", "effect_free", "config_id", "config_name", "provider", "domain", "record_name", "wildcard",
		"credential_reference_fields", "checks", "blockers", "preview_writes", "preview_external_effects", "preview_signer_calls",
		"execute_writes", "execute_external_effects", "execute_signer_calls", "recovery_steps", "least_privilege_checklist", "secret_data_handling")
	acmeDNS01QualificationRun := object(map[string]*Schema{
		"id": uuid(), "config_id": uuid(), "config_name": str(), "provider": str(), "domain": str(), "record_name": str(),
		"status":             {Type: "string", Enum: []string{"running", "passed", "failed", "recovery_required"}},
		"stage":              {Type: "string", Enum: []string{"review", "publish", "propagation", "cleanup", "complete"}},
		"propagation_status": {Type: "string", Enum: []string{"not_run", "pending", "passed", "failed"}},
		"cleanup_status":     {Type: "string", Enum: []string{"not_needed", "pending", "delivered", "failed"}},
		"error_category":     str(), "attempts": {Type: "integer"}, "started_at": timestamp(), "completed_at": timestamp(),
		"looked_at":   str(),
		"duration_ms": {Type: "integer"}, "recovery_steps": {Type: "array", Items: str()}, "secret_data_handling": str(),
	}, "id", "config_id", "config_name", "provider", "domain", "record_name", "status", "stage", "propagation_status", "cleanup_status", "attempts", "started_at", "duration_ms", "recovery_steps", "secret_data_handling")
	acmeDNS01QualificationRunList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("ACMEDNS01QualificationRun")},
	}, "items")
	acmeARIWindow := object(map[string]*Schema{
		"start": timestamp(),
		"end":   timestamp(),
	}, "start", "end")
	acmeARIPostureSummary := object(map[string]*Schema{
		"affected_certificates": {Type: "integer"},
		"published":             {Type: "integer"},
		"scheduler_pending":     {Type: "integer"},
		"scheduler_consumed":    {Type: "integer"},
		"scheduler_failed":      {Type: "integer"},
	}, "affected_certificates", "published", "scheduler_pending", "scheduler_consumed", "scheduler_failed")
	acmeARICertificatePosture := object(map[string]*Schema{
		"certificate_id":     uuid(),
		"identity_id":        uuid(),
		"identity_name":      str(),
		"ari_certificate_id": str(),
		"certificate_status": {Type: "string", Enum: []string{"active", "superseded", "revoked"}},
		"publication_status": {Type: "string", Enum: []string{
			ACMEARICertificatePublished,
			ACMEARICertificateNotPublished,
			ACMEARICertificateIdentifierUnavailable,
		}},
		"suggested_window": ref("ACMEARIWindow"),
		"window_source": {Type: "string", Enum: []string{
			ACMEARIWindowServedACME, ACMEARIWindowUpstreamCA,
			ACMEARIWindowLocalEstimate, ACMEARIWindowNone,
		}},
		"upstream_authority_id": str(),
		"upstream_provenance":   {Type: "string", Enum: []string{ACMEARIProvenanceAuthenticatedIssuer, ACMEARIProvenanceIssuerKeyID}},
		"upstream_status": {Type: "string", Enum: []string{
			ACMEARIUpstreamNotRequested, ACMEARIUpstreamQueued, ACMEARIUpstreamReady,
			ACMEARIUpstreamError, ACMEARIUpstreamUnavailable,
		}},
		"upstream_error_class":     {Type: "string", Enum: []string{"not_advertised", "upstream_timeout", "upstream_unavailable"}},
		"upstream_fetched_at":      timestamp(),
		"upstream_next_poll_at":    timestamp(),
		"upstream_explanation_url": {Type: "string", Description: "The CA's own page about this window."},
		"scheduler_status": {Type: "string", Enum: []string{
			ACMEARIRunPending,
			ACMEARIRunRunning,
			ACMEARIRunSucceeded,
			ACMEARIRunFailed,
			ACMEARIRunNotApplicable,
		}},
		"scheduler_consumed": {Type: "boolean"},
		"scheduler_source": {Type: "string", Enum: []string{
			ACMEARISourceARI,
			ACMEARISourceFixedThreshold,
			ACMEARISourceManual,
			ACMEARISourceNone,
			ACMEARISourceUnknownScheduler,
		}},
		"rotation_run_id": uuid(),
		"consumed_at":     timestamp(),
	}, "certificate_id", "certificate_status", "publication_status", "window_source", "scheduler_status", "scheduler_consumed", "scheduler_source")
	acmeARIPosture := object(map[string]*Schema{
		"served":               {Type: "boolean"},
		"generated_at":         timestamp(),
		"publication_status":   {Type: "string", Enum: []string{ACMEARIPublicationServed, ACMEARIPublicationNotServed}},
		"publication_endpoint": str(),
		"scheduler_status":     {Type: "string", Enum: []string{ACMEARISchedulerEnabled, ACMEARISchedulerDisabled}},
		"summary":              ref("ACMEARIPostureSummary"),
		"items":                {Type: "array", Items: ref("ACMEARICertificatePosture")},
		"next_cursor":          str(),
	}, "served", "generated_at", "publication_status", "publication_endpoint", "scheduler_status", "summary", "items")
	mdmSCEPPolicyReq := object(map[string]*Schema{
		"name": str(), "provider": {Type: "string", Enum: []string{"intune", "jamf"}},
		"scep_profile": str(), "scep_endpoint": str(), "expected_audience": str(),
		"challenge_mode":    {Type: "string", Enum: []string{"intune-jws", "hmac-dynamic"}, Description: "intune-jws (intune provider) validates the MDM-signed challenge against trust_anchor_refs; hmac-dynamic serves per-device challenges at /scep/mscep_admin/{policy id} to the challenge_credential_ref credential and consumes each once."},
		"trust_anchor_refs": {Type: "object"}, "profile_guidance": {Type: "object"},
		"enabled":                  {Type: "boolean"},
		"challenge_credential_ref": {Type: "string", Description: "hmac-dynamic only: secret:// reference to the username:password the MDM uses to fetch challenges."},
	}, "name", "provider", "scep_profile", "scep_endpoint")
	mdmSCEPPolicy := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(), "provider": str(),
		"scep_profile": str(), "scep_endpoint": str(), "expected_audience": str(),
		"challenge_mode": str(), "trust_anchor_refs": {Type: "object"},
		"profile_guidance": {Type: "object"}, "enabled": {Type: "boolean"},
		"rotation_version": {Type: "integer"}, "last_rotated_at": timestamp(),
		"created_at": timestamp(), "updated_at": timestamp(),
		"challenge_credential_ref": str(), "challenge_path": str(),
	}, "id", "tenant_id", "name", "provider", "scep_profile", "scep_endpoint", "challenge_mode", "trust_anchor_refs", "profile_guidance", "enabled", "rotation_version", "created_at", "updated_at")
	mdmSCEPPolicyList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("MDMSCEPPolicy")},
	}, "items")
	mdmSCEPPolicyPreview := object(map[string]*Schema{
		"capability": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"operation": {Type: "string", Enum: []string{"create", "update"}}, "policy_id": uuid(),
		"name": str(), "provider": {Type: "string", Enum: []string{"intune", "jamf"}},
		"scep_profile": str(), "scep_endpoint": str(), "expected_audience": str(),
		"challenge_mode":                  {Type: "string", Enum: []string{"intune-jws", "hmac-dynamic"}},
		"enabled":                         {Type: "boolean"},
		"trust_anchor_reference_keys":     {Type: "array", Items: str()},
		"challenge_credential_configured": {Type: "boolean"},
		"challenge_path":                  str(),
		"profile_guidance":                {Type: "object"},
		"durable_writes":                  {Type: "array", Items: str()},
		"outside_calls":                   {Type: "array", Items: str()},
		"signer_calls":                    {Type: "integer"},
		"blockers":                        {Type: "array", Items: str()},
		"recovery_steps":                  {Type: "array", Items: str()},
		"secret_data_handling":            str(),
	}, "capability", "ready", "effect_free", "operation", "name", "provider", "scep_profile", "scep_endpoint", "challenge_mode", "enabled", "trust_anchor_reference_keys", "profile_guidance", "durable_writes", "outside_calls", "signer_calls", "blockers", "recovery_steps", "secret_data_handling")
	mdmSCEPTelemetry := object(map[string]*Schema{
		"allowed": {Type: "integer"}, "denied": {Type: "integer"}, "replay_rejected": {Type: "integer"},
		"last_failure_reason": str(), "last_transaction_id": str(), "last_event_timestamp": timestamp(),
	}, "allowed", "denied", "replay_rejected")
	mdmSCEPStatus := object(map[string]*Schema{
		"runtime_gate": str(), "runtime_note": str(), "telemetry": ref("MDMSCEPTelemetry"),
		"policies": {Type: "array", Items: ref("MDMSCEPPolicy")},
	}, "runtime_gate", "runtime_note", "telemetry", "policies")
	mdmSCEPChallengeRotated := object(map[string]*Schema{
		"policy": ref("MDMSCEPPolicy"),
	}, "policy")
	mdmSCEPChallengeRotationPreview := object(map[string]*Schema{
		"capability": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"policy_id": uuid(), "policy_name": str(),
		"current_version": {Type: "integer"}, "next_version": {Type: "integer"},
		"durable_writes":       {Type: "array", Items: str()},
		"outside_calls":        {Type: "array", Items: str()},
		"signer_calls":         {Type: "integer"},
		"blockers":             {Type: "array", Items: str()},
		"recovery_steps":       {Type: "array", Items: str()},
		"secret_data_handling": str(),
	}, "capability", "ready", "effect_free", "policy_id", "policy_name", "current_version", "next_version", "durable_writes", "outside_calls", "signer_calls", "blockers", "recovery_steps", "secret_data_handling")
	deploymentTargetReq := object(map[string]*Schema{
		"name": str(), "connector": str(), "config": {Type: "object"}, "enabled": {Type: "boolean"},
	}, "name", "connector")
	rollbackReadiness := object(map[string]*Schema{
		"model": {Type: "string", Enum: []string{"re-bind", "host", "none"}}, "ready": {Type: "boolean"}, "reason": str(),
		"identity_id": uuid(), "predecessor_fingerprint": str(), "predecessor_serial": str(), "predecessor_not_after": timestamp(),
	}, "model", "ready")
	softwareKeyPermission := object(map[string]*Schema{
		"allowed_by": str(), "approved_by": {Type: "array", Items: str()}, "reason": str(), "allowed_at": timestamp(),
	}, "allowed_by", "reason", "allowed_at")
	targetKeyStorage := object(map[string]*Schema{
		"storage": {Type: "string", Enum: []string{"software", "hardware", "unknown", "none"}, Description: "Where the device says the key in use lives. Absent until the device has been asked: test the destination."},
		"said":    {Type: "string", Enum: []string{"fips", "nethsm", "hsm"}},
		"why":     {Type: "string", Enum: []string{"forbidden", "not_found", "no_field", "unknown_word", "read_failed"}},
		"device":  str(), "binding": str(), "object": str(), "read_at": timestamp(),
		"stops":                   {Type: "string", Description: "Why nothing that carries a software key is delivered here, and what to do."},
		"software_key_permission": softwareKeyPermission,
	})
	deploymentTarget := object(map[string]*Schema{
		"rollback_readiness": rollbackReadiness,
		"key_storage":        targetKeyStorage,
		// B4-8: identities whose automatic renewal an operator rollback holds here.
		"renewal_paused_identities": {Type: "array", Items: uuid()},
		"id":                        uuid(), "revision_id": str(), "tenant_id": uuid(), "name": str(), "connector": str(), "config": {Type: "object"}, "enabled": {Type: "boolean"}, "created_at": timestamp(),
	}, "id", "revision_id", "tenant_id", "name", "connector", "config", "enabled", "created_at")
	identityConnectorTargetReq := object(map[string]*Schema{
		"target_id": uuid(),
	}, "target_id")
	endpointIssuer := object(map[string]*Schema{
		"source":       {Type: "string", Enum: []string{endpointIssuerPlatform, endpointIssuerPrivate, endpointIssuerExternal}},
		"id":           str(),
		"name":         str(),
		"type":         str(),
		"availability": str(),
	}, "source", "id")
	endpointBindingPlanReq := object(map[string]*Schema{
		"confirmed_certificate_sha256":       {Type: "string", Description: "Your answer to destination_certificate.question of the preview: the SHA-256 of that certificate, when it is yours. It counts for that certificate on that destination only, and the history keeps it with your name. A host that can prove the key still has to."},
		"wildcard_blast_radius_acknowledged": {Type: "boolean", Description: "Required true for a wildcard identity_name: the certificate and its key work for every host directly under the domain. A replacement, a move and an added server keep the acceptance of the identity they start from."},
		"pool_identity_id":                   {Type: "string", Format: "uuid", Description: "First server for this service. Add a different host with the same DNS name, owner, CA, profile and key algorithm. Requires target_id and separate review. Mutually exclusive with replace_identity_id."},
		"subject_key_algorithm":              {Type: "string", Enum: []string{"ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, Description: "Optional explicit certificate subject-key algorithm, retained for unattended renewal. ML-DSA requires a host-executed destination, a compatible CA/profile, host native TLS readback and compatible clients. The exact choice is bound by preview; no hybrid or classical substitution is authorized."},
		"profile_name":                       {Type: "string", Description: "Optional active certificate profile name in this tenant. Omit to keep an existing identity's policy or use the configured default for a new identity. An explicit choice is retained on a new or replacement identity; it cannot override a reused identity's policy. Preview binds the exact revision and approval requirement."},
		"owner_id":                           uuid(),
		"replace_identity_id":                uuid(),
		"identity_name":                      str(),
		"target_id":                          uuid(),
		"target":                             ref("DeploymentTargetRequest"),
		"issuer":                             ref("EndpointIssuer"),
		"reason":                             str(),
	}, "owner_id", "identity_name", "issuer")
	endpointBindingReq := object(map[string]*Schema{
		"confirmed_certificate_sha256":       {Type: "string", Description: "Your answer to destination_certificate.question of the preview: the SHA-256 of that certificate, when it is yours. It counts for that certificate on that destination only, and the history keeps it with your name. A host that can prove the key still has to."},
		"wildcard_blast_radius_acknowledged": {Type: "boolean", Description: "Required true for a wildcard identity_name: the certificate and its key work for every host directly under the domain. A replacement, a move and an added server keep the acceptance of the identity they start from."},
		"pool_identity_id":                   {Type: "string", Format: "uuid", Description: "First server for this service. Add a different host with the same DNS name, owner, CA, profile and key algorithm. Requires target_id and separate review. Mutually exclusive with replace_identity_id."},
		"subject_key_algorithm":              {Type: "string", Enum: []string{"ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, Description: "Optional explicit certificate subject-key algorithm, retained for unattended renewal. ML-DSA requires a host-executed destination, a compatible CA/profile, host native TLS readback and compatible clients. The exact choice is bound by preview; no hybrid or classical substitution is authorized."},
		"profile_name":                       {Type: "string", Description: "The same optional certificate profile name used for preview. Changing the choice or active revision requires a fresh preview and request key."},
		"owner_id":                           uuid(),
		"replace_identity_id":                uuid(),
		"identity_name":                      str(),
		"target_id":                          uuid(),
		"target":                             ref("DeploymentTargetRequest"),
		"issuer":                             ref("EndpointIssuer"),
		"reason":                             str(),
		"preview_fingerprint":                str(),
	}, "owner_id", "identity_name", "issuer", "preview_fingerprint")
	endpointBindingTarget := object(map[string]*Schema{
		"id": uuid(), "name": str(), "connector": str(), "config": {Type: "object"},
		"enabled": {Type: "boolean"}, "revision": str(),
	}, "name", "connector", "config", "enabled")
	endpointDestinationCertificate := object(map[string]*Schema{
		"host": str(), "path": str(), "certificate_sha256": str(), "names": {Type: "array", Items: str()}, "issuer": str(),
		"self_signed": {Type: "boolean"}, "authority_known": {Type: "boolean", Description: "An authority that you know signed the certificate."},
		"host_can_prove_key": {Type: "boolean", Description: "False when only your word can settle it."},
		"question":           str(), "confirmed": {Type: "boolean", Description: "The answer is given. Without it the preview is not ready and nothing is queued."},
	}, "host", "path", "certificate_sha256", "self_signed", "authority_known", "host_can_prove_key", "question", "confirmed")
	endpointBindingCustody := object(map[string]*Schema{
		"key_origin": str(), "private_key_enters_control_plane": {Type: "boolean"}, "detail": str(),
	}, "key_origin", "private_key_enters_control_plane", "detail")
	endpointBindingBatchReq := object(map[string]*Schema{
		"sites": {Type: "array", Description: "One endpoint binding request for each site, 1 to 100. Each is reviewed exactly like a single preview.", Items: ref("EndpointBindingPlanRequest")},
	}, "sites")
	endpointBindingBatchPreview := object(map[string]*Schema{
		"items": {Type: "array", Items: object(map[string]*Schema{
			"index": {Type: "integer"}, "identity_name": str(), "movable": {Type: "boolean"},
			"reason":   {Type: "string", Description: "Why the site cannot be moved, when movable is false."},
			"agent_id": str(), "agent_name": str(), "cert_path": str(), "key_path": str(),
			"current_key":      {Type: "string", Description: "The key the site has now, when the inventory knows it."},
			"new_key":          {Type: "string", Description: "The key the site gets."},
			"key_type_changes": {Type: "boolean", Description: "True when the new key is of another type than the current one."},
			"preview":          ref("EndpointBindingPreview"),
		}, "index", "movable")},
		"movable": {Type: "integer"}, "blocked": {Type: "integer"},
	}, "items", "movable", "blocked")
	endpointBindingPreview := object(map[string]*Schema{
		"wildcard_blast_radius_acknowledged": {Type: "boolean", Description: "The name is a wildcard and its reach was accepted."},
		"pool_identity_id":                   uuid(),
		"subject_key_algorithm":              {Type: "string", Enum: []string{"ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, Description: "Optional explicit certificate subject-key algorithm, retained for unattended renewal. ML-DSA requires a host-executed destination, a compatible CA/profile, host native TLS readback and compatible clients. The exact choice is bound by preview; no hybrid or classical substitution is authorized."},
		"issuance": object(map[string]*Schema{
			"profile_name": str(), "profile_id": uuid(), "profile_version": {Type: "integer"}, "profile_spec_digest": str(),
			"requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"},
		}, "requested_ttl_seconds", "effective_ttl_seconds"),
		"approval_required":         {Type: "boolean"},
		"existing_identity_version": {Type: "integer"},
		"current_key":               {Type: "string", Description: "The key the site has now, such as RSA 2048, when the inventory holds the certificate that the destination serves."},
		"new_key":                   {Type: "string", Description: "The key the site gets, such as ECDSA P-256. When its type differs from current_key, the changes say so."},
		"capability":                str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"request_fingerprint": str(), "owner_id": uuid(), "identity_name": str(),
		"existing_identity":         ref("Identity"),
		"replaced_identity":         ref("Identity"),
		"replaced_identity_version": {Type: "integer"},
		"recovery_readiness":        ref("EndpointRecoveryReadiness"),
		"destination_certificate":   ref("EndpointDestinationCertificate"),
		"issuer":                    ref("EndpointIssuer"), "target": ref("EndpointBindingTarget"), "custody": ref("EndpointBindingCustody"),
		"changes": {Type: "array", Items: str()}, "queued_lifecycle_intents": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()}, "verification_steps": {Type: "array", Items: str()},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()},
	}, "issuance", "approval_required", "capability", "ready", "effect_free", "request_fingerprint", "owner_id", "identity_name", "issuer", "target", "custody", "changes", "queued_lifecycle_intents", "recovery_steps", "verification_steps", "preview_writes", "preview_external_effects")
	endpointBinding := object(map[string]*Schema{
		"identity":                 ref("Identity"),
		"replaced_identity_id":     uuid(),
		"target":                   ref("DeploymentTarget"),
		"issuer":                   ref("EndpointIssuer"),
		"preview_fingerprint":      str(),
		"queued_lifecycle_intents": {Type: "array", Items: str()},
		"renewal_intent":           str(),
	}, "identity", "target", "issuer", "preview_fingerprint", "queued_lifecycle_intents", "renewal_intent")
	softwareKeyPermissionReq := object(map[string]*Schema{
		"reason": {Type: "string", Description: "Why this destination may take a software key although the device does not tell where the key in use lives. Kept in the history with your name."},
	}, "reason")
	connectorTargetActionReq := object(map[string]*Schema{
		"identity_id": uuid(), "reason": str(),
	}, "identity_id")
	endpointContainmentReq := object(map[string]*Schema{
		"target_revision": str(), "identity_id": uuid(),
		"expected_fingerprint": str(), "required_agent_id": uuid(),
		"preview_fingerprint": str(), "reason": str(),
	}, "target_revision", "identity_id", "expected_fingerprint", "required_agent_id", "preview_fingerprint", "reason")
	endpointContainmentPreview := object(map[string]*Schema{
		"capability": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"target_id": uuid(), "target_name": str(), "target_revision": str(),
		"connector": str(), "target_enabled": {Type: "boolean"},
		"identity_id": uuid(), "identity_name": str(), "identity_status": str(),
		"certificate_status": str(), "expected_fingerprint": str(),
		"required_agent_id":   uuid(),
		"preview_fingerprint": {Type: "string", Description: "Of the host containment alone. The key compromise command takes the preview_fingerprint at the top level of its own preview, not this one."},
		"required_permission": str(),
		"execution_effects":   {Type: "array", Items: str()},
		"verification_steps":  {Type: "array", Items: str()},
		"warnings":            {Type: "array", Items: str()},
		"host_readiness":      ref("EndpointHostReadiness"),
	}, "capability", "ready", "effect_free", "target_id", "target_name", "target_revision", "connector",
		"target_enabled", "identity_id", "identity_name", "identity_status", "certificate_status",
		"expected_fingerprint", "required_agent_id", "preview_fingerprint", "required_permission",
		"execution_effects", "verification_steps", "warnings")
	endpointHostReadiness := object(map[string]*Schema{
		"state": {Type: "string", Enum: []string{"can_stop_and_restore", "can_stop", "cannot_stop", "unchecked", "queued", "stale", "failed"},
			Description: "What the enrolled host last answered about this listener. cannot_stop means its profile has no containment binding for this target, so the stop would fail. unchecked and stale mean it has not been asked since the target last changed. It does not block the request: the host reads its profile again when it claims the job."},
		"detail": str(), "checked_at": timestamp(),
	}, "state", "detail")
	endpointRecoveryCheckReq := object(map[string]*Schema{
		"identity_id": {Type: "string", Format: "uuid", Description: "The identity whose certificate the target serves or was contained for. Its contained leaves are the ones the listener must not serve again."},
	}, "identity_id")
	endpointRecoveryCheck := object(map[string]*Schema{
		"check_id": uuid(), "target_id": uuid(), "target_revision": str(), "agent_id": uuid(),
		"requested_by": str(), "requested_at": timestamp(),
		"status": {Type: "string", Enum: []string{"queued", "checked", "failed"},
			Description: "queued until the target's enrolled host answers; checked once its signed job receipt is accepted; failed when the host could not complete the check."},
		"recovery": {Type: "string", Enum: []string{"pinned", "no_recovery_action", "no_binding"},
			Description: "What the host profile says about this listener: a pinned recovery action, none, or no containment binding for this target."},
		"recovery_action": str(),
		"executable_sha256": {Type: "string",
			Description: "SHA-256 of the recovery action's executable as the host read it. The host never reports the path."},
		"argv_sha256": {Type: "string",
			Description: "SHA-256 over the recovery action's pinned command line: executable path, fixed arguments, accepted connector arguments and whether it passes them on."},
		"listener": {Type: "string", Enum: []string{"none", "stopped", "serving", "serving_revoked", "unverified"},
			Description: "What one local TLS probe of the contained listener saw."},
		"serving_fingerprint": str(), "failure": str(), "job_id": {Type: "integer"}, "evidence_digest": str(),
		"checked_at": timestamp(),
	}, "check_id", "target_id", "target_revision", "agent_id", "requested_at", "status")
	installationCheckReq := object(map[string]*Schema{
		"target_id": {Type: "string", Format: "uuid", Description: "The destination where the certificate is installed. The certificate must already be bound to it."},
		"renewal_key": {Type: "string", Enum: []string{"unchanged", "host_generated"},
			Description: "unchanged keeps the requester's key and leaves automatic renewal off; host_generated lets the destination's host agent create a new key at each renewal and starts managed renewal once verified."},
		"review_sha256": {Type: "string", Description: "The review_sha256 from the preview. A changed certificate, destination or choice refuses the request."},
	}, "target_id", "renewal_key", "review_sha256")
	installationCheck := object(map[string]*Schema{
		"check_id": uuid(), "identity_id": uuid(), "certificate_id": uuid(), "fingerprint": str(),
		"target_id": uuid(), "target_revision": str(), "agent_id": uuid(), "connector": str(),
		"verify_address": str(), "server_name": str(),
		"renewal_key":  {Type: "string", Enum: []string{"unchanged", "host_generated"}},
		"requested_by": str(), "requested_at": timestamp(),
		"status": {Type: "string", Enum: []string{"queued", "verified", "failed"},
			Description: "queued until the destination's host agent answers; verified once its signed answer shows the installed leaf, its matching key and the served chain on three fresh connections; failed when it could not."},
		"observed_at": timestamp(), "evidence_digest": str(),
		"failure_code": {Type: "string", Enum: []string{"invalid_request", "unreadable_files", "material_mismatch", "listener_mismatch", "host_refused"}},
		"explanation":  str(), "next_step": str(),
		"managed_renewal": {Type: "boolean", Description: "true when the verified check started managed renewal of this certificate on the destination."},
	}, "check_id", "identity_id", "certificate_id", "fingerprint", "target_id", "target_revision", "agent_id",
		"connector", "verify_address", "server_name", "renewal_key", "requested_by", "requested_at", "status",
		"explanation", "managed_renewal")
	installationRenewalKeyOption := object(map[string]*Schema{
		"value": {Type: "string", Enum: []string{"unchanged", "host_generated"}}, "label": str(), "consequence": str(),
	}, "value", "label", "consequence")
	installationCheckPreview := object(map[string]*Schema{
		"ready":       {Type: "boolean", Description: "true when the host can be asked now; reasons explain anything that blocks it."},
		"reasons":     {Type: "array", Items: str()},
		"identity_id": uuid(), "identity_name": str(), "identity_status": str(), "certificate_id": uuid(),
		"fingerprint": str(), "serial": str(), "issuer": str(), "not_after": timestamp(),
		"key_origin": {Type: "string", Description: "Who created the active leaf's private key: requester, host_agent, device, appliance, control_plane or signer."},
		"target_id":  uuid(), "target_name": str(), "target_revision": str(), "connector": str(), "agent_id": uuid(),
		"verify_address": str(), "server_name": str(),
		"renewal_key":         {Type: "string", Enum: []string{"unchanged", "host_generated"}},
		"renewal_key_options": {Type: "array", Items: ref("InstallationRenewalKeyOption")},
		"review_sha256":       str(),
		"checks":              {Type: "array", Items: str()},
		"current":             ref("InstallationCheck"),
	}, "ready", "reasons", "identity_id", "target_id", "renewal_key", "renewal_key_options", "checks")
	endpointRecoveryReadiness := object(map[string]*Schema{
		"state": {Type: "string", Enum: []string{"ready", "not_ready", "unchecked", "queued", "stale", "failed"},
			Description: "ready only when a recovery check requested after the containment shows a pinned recovery action the connector runs while deploying and a listener that is not serving the contained leaf."},
		"reasons":               {Type: "array", Items: str()},
		"contained_at":          timestamp(),
		"contained_fingerprint": str(),
		"deploy_actions":        {Type: "array", Items: str()},
		"check":                 ref("EndpointRecoveryCheck"),
	}, "state", "reasons", "contained_at", "contained_fingerprint")
	rogueInstalledTarget := object(map[string]*Schema{
		"target_id": uuid(), "target_name": str(), "connector": str(),
		"model": {Type: "string", Enum: []string{"host_purge", "appliance_takedown", "none"}},
		"note":  str(),
	}, "target_id", "target_name", "connector", "model")
	rogueCertificateTakedownReq := object(map[string]*Schema{
		"fingerprint": str(), "target_id": uuid(), "reason": str(),
	}, "fingerprint", "target_id", "reason")
	connectorWorkCancellation := object(map[string]*Schema{
		"target_id":         uuid(),
		"withdrawn_job_ids": {Type: "array", Items: &Schema{Type: "integer"}},
		"recalled_job_ids":  {Type: "array", Items: &Schema{Type: "integer"}},
		"executing_job_ids": {Type: "array", Items: &Schema{Type: "integer"}},
		"receipts":          {Type: "array", Items: ref("ConnectorDelivery")},
	}, "target_id", "withdrawn_job_ids", "recalled_job_ids", "executing_job_ids", "receipts")
	hostDeliveryRetry := object(map[string]*Schema{
		"identity_id": uuid(), "target_id": uuid(), "target_revision": str(), "fingerprint": str(), "attempt": {Type: "integer"},
	}, "identity_id", "target_id", "target_revision", "fingerprint", "attempt")
	hostDeliveryRetry.Description = "Submit the unmodified retry object from the failed receipt. The enrolled host must still hold this exact certificate and key. A fresh signed listener check determines the outcome."
	connectorDelivery := object(map[string]*Schema{
		"retry": ref("HostDeliveryRetry"), "retry_pending": {Type: "boolean"},
		"id": uuid(), "tenant_id": uuid(), "outbox_id": {Type: "integer"}, "identity_id": uuid(),
		"destination": str(), "connector": str(), "target": str(), "fingerprint": str(),
		// Generated from the served status vocabulary so the published contract
		// cannot drift from what the code actually claims (internal/servedstatus).
		"status":   {Type: "string", Enum: servedstatus.ConnectorDelivery.Values()},
		"attempts": {Type: "integer"}, "reason": str(), "detail": str(), "rollback_ref": str(),
		"idempotency_key": str(), "created_at": timestamp(), "updated_at": timestamp(),
	}, "id", "tenant_id", "destination", "connector", "target", "status", "attempts", "created_at", "updated_at")
	keyCompromisePlanRequest := object(map[string]*Schema{
		"target_id": uuid(),
	}, "target_id")
	keyCompromiseCertificate := object(map[string]*Schema{
		"id": uuid(), "fingerprint": str(), "serial": str(), "authority": str(),
	}, "id", "fingerprint", "serial", "authority")
	keyCompromiseExcludedCertificate := object(map[string]*Schema{
		"id": uuid(), "fingerprint": str(), "serial": str(), "issuer": str(),
		"certificate_status": {Type: "string", Enum: []string{"active", "superseded", "revoked"}},
		"reason":             {Type: "string", Description: "Why this bound leaf is not sent to any CA: a superseded predecessor whose managed issuing CA key was destroyed by signed retirement or revoked."},
	}, "id", "fingerprint", "serial", "issuer", "certificate_status", "reason")
	keyCompromisePlan := object(map[string]*Schema{
		"capability": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"identity_id": uuid(), "expected_version": {Type: "integer"},
		"target":                ref("EndpointContainmentPreview"),
		"certificates":          {Type: "array", Items: ref("KeyCompromiseCertificate")},
		"excluded_certificates": {Type: "array", Items: ref("KeyCompromiseExcludedCertificate")},
		"warnings":              {Type: "array", Items: str()},
		"preview_fingerprint":   {Type: "string", Description: "Of the whole plan. Send this value, not the preview_fingerprint inside target, as preview_fingerprint of the command."},
		"required_permissions":  {Type: "array", Items: str()},
		"execution_effects":     {Type: "array", Items: str()},
		"verification_steps":    {Type: "array", Items: str()},
	}, "capability", "ready", "effect_free", "identity_id", "expected_version", "target", "certificates", "excluded_certificates", "warnings", "preview_fingerprint", "required_permissions", "execution_effects", "verification_steps")
	keyCompromiseExecutionRequest := object(map[string]*Schema{
		"target_id": uuid(), "target_revision": str(), "target_name": str(),
		"connector": str(), "identity_id": uuid(), "expected_fingerprint": str(),
		"required_agent_id": uuid(), "expected_version": {Type: "integer"},
		"preview_fingerprint": {Type: "string", Description: "The preview_fingerprint at the top level of the compromise preview. The one inside its target belongs to the host containment alone and is refused."},
	}, "target_id", "target_revision", "target_name", "connector", "identity_id", "expected_fingerprint", "required_agent_id", "expected_version", "preview_fingerprint")
	keyCompromiseResult := object(map[string]*Schema{
		"identity": ref("Identity"), "revocation": ref("KeyCompromiseRevocationAttempt"), "containment": ref("ConnectorDelivery"),
	}, "identity", "revocation", "containment")
	keyCompromiseRetryRequest := object(map[string]*Schema{
		"request_key": {Type: "string", Description: "The original compromise command's Idempotency-Key; the retry binds to that retained command."},
		"effect":      {Type: "string", Enum: []string{"host", "ca"}, Description: "host re-queues the exact reviewed host containment after a containment_failed or containment_unverified receipt; ca re-arms a dead-lettered revocation.publish command."},
	}, "request_key", "effect")
	keyCompromiseRevocationAttempt := object(map[string]*Schema{
		"id": {Type: "integer"}, "destination": str(), "status": {Type: "string", Description: "Outbox status or delivered from the exact retained CA worker receipt after outbox cleanup. evidence_unavailable means a historical row expired without that receipt; CA outcome is unknown and must be checked at the issuing authority."},
		"attempts": {Type: "integer"}, "last_error": str(), "delivered_at": timestamp(),
	}, "id", "destination", "status", "attempts")
	alertRecipient := object(map[string]*Schema{
		"kind": str(), "subject": str(), "display_name": str(), "email": str(),
		"roles": {Type: "array", Items: str()},
	}, "kind", "subject")
	notificationDelivery := object(map[string]*Schema{
		"id": str(), "channel": str(), "attempts": {Type: "integer"}, "delivered_at": timestamp(),
		"routing_source":    {Type: "string", Enum: []string{"explicit_policy", "inherited_policy", "default_policy", "all_channels", "channel_test", "report_schedule", "named_recipient"}, Description: "Selection used by this successful channel. Absent on historical receipts that did not retain routing evidence."},
		"routing_policy_id": str(), "routing_policy_scope": str(), "routing_policy_digest": str(),
	}, "id", "channel", "attempts", "delivered_at")
	notificationList := list("Notification")
	notificationList.Properties["next_reply"] = ref("Notification")
	expiryResolutionRequest := object(map[string]*Schema{
		"shared_evidence_sha256": {Type: "string", Description: "Required for a shared warning. Use the digest returned by shared_recovery and the first application's identity, successor, review and fingerprint from the same ordered response. A changed observation requires a fresh review."},
		"identity_id":            str(), "successor_id": str(), "review_id": str(), "expected_fingerprint": str(), "previous_version": {Type: "string", Description: "For a reopened incident, supply its most recent recovery version."},
	}, "identity_id", "successor_id", "review_id", "expected_fingerprint")
	expiryResponse := object(map[string]*Schema{
		"shared_recovery": object(map[string]*Schema{
			"evidence_sha256": str(), "valid_until": timestamp(), "servers": {Type: "integer"},
			"applications": {Type: "array", Items: object(map[string]*Schema{
				"identity_id": str(), "name": str(), "successor_id": str(), "review_id": str(), "current_fingerprint": str(), "servers": {Type: "integer"}, "renewals": {Type: "integer"},
			}, "identity_id", "name", "successor_id", "review_id", "current_fingerprint", "servers", "renewals")},
		}, "evidence_sha256", "valid_until", "servers", "applications"),
		"renewal_path": object(map[string]*Schema{
			"identity_id": str(), "successor_id": str(), "review_id": str(), "original_fingerprint": str(), "previous_fingerprint": str(), "current_fingerprint": str(), "renewals": {Type: "integer", Description: "Number of recorded replacements. Links do not establish deployment."},
		}, "identity_id", "successor_id", "review_id", "original_fingerprint", "previous_fingerprint", "current_fingerprint", "renewals"),
		"recovery": object(map[string]*Schema{
			"state": {Type: "string", Enum: []string{"resolved", "reopened"}}, "version": str(), "servers": {Type: "integer"}, "evidence_sha256": str(), "resolved_at": timestamp(), "reopened_at": timestamp(),
		}, "state", "version", "servers", "evidence_sha256", "resolved_at"),
		"state":  {Type: "string", Enum: []string{"waiting", "accepted", "escalated", "handed_off", "exhausted", "changed"}},
		"due_at": timestamp(), "decided_at": timestamp(), "actor": str(), "responder": str(), "assigned_to_you": {Type: "boolean"}, "next_id": str(), "accepted_at": timestamp(),
	}, "state", "due_at")
	notification := object(map[string]*Schema{
		"approval": object(map[string]*Schema{
			"request_id": uuid(), "status": {Type: "string", Enum: []string{"pending", "approved", "denied", "expired", "superseded", "consumed"}},
			"expires_at": timestamp(), "resource_id": str(), "resource_kind": str(), "action": str(), "resource_name": str(), "operation": str(),
		}, "request_id", "status", "expires_at", "resource_id", "resource_kind", "action"),
		"response": ref("ExpiryResponse"),
		"id":       str(), "tenant_id": uuid(), "destination": str(), "kind": str(),
		"identity_id": uuid(), "operation_id": str(),
		"rotation_run_id": uuid(), "renewal_job_id": {Type: "integer", Format: "int64"}, "renewal_attempt": {Type: "integer", Description: "Historical failed host-job attempt; separate from notification delivery attempts."},
		"certificate_fingerprint": str(), "deployment_receipt_id": uuid(),
		"deployment_recorded_at": {Type: "string", Format: "date-time", Description: "Historical completion receipt captured with the alert. Certificate expiry describes this deployment or rollback, not a fresh listener probe."},
		"certificate_id":         str(), "subject": str(), "serial": str(), "not_after": timestamp(),
		"detail": str(), "severity": {Type: "string", Enum: []string{"low", "informational", "warning", "critical"}},
		"routing_policy_id": str(), "threshold_days": {Type: "integer"},
		"owner_id": uuid(), "owner_name": str(), "owner_email": str(),
		"escalation_recipients": {Type: "array", Items: ref("AlertRecipient")},
		"has_retry_history":     {Type: "boolean", Description: "A manual retry was recorded for this notification. Reviewing the event requires audit:read. This does not confirm delivery."},
		"status":                {Type: "string", Enum: []string{"pending", "sent", "dead", "read", "canceled"}, Description: "canceled: not sent on purpose, for example because the approval it asked for was answered first."},
		"attempts":              {Type: "integer", Description: "Delivery attempts. A notice that waits for a channel shows 0: nothing was tried."},
		"waiting_for_channel":   {Type: "boolean", Description: "The notice is pending because this installation has no notification channel. It goes out once a channel is set up under Notifications."},
		"last_error":            str(), "idempotency_key": str(),
		"failure_channel": {Type: "string", Description: "The channel that failed on the last attempt."},
		"failure_target":  {Type: "string", Description: "The host and port the installation is set to use for that channel. Never an address with a path, a token or an answer body."},
		"failure_detail":  {Type: "string", Description: "The short code the receiver answered with, such as SMTP 550 or HTTP 503."},
		"created_at":      timestamp(), "delivered_at": timestamp(), "read_at": timestamp(),
		"site_closed":         {Type: "boolean", Description: "A warning about a site that was taken out of service. Nothing more is asked or sent about it, and it stays in the history."},
		"certificate_renewed": {Type: "boolean", Description: "An expiry notice whose certificate a newer certificate has replaced. It no longer needs attention."},
		"recovered":           {Type: "boolean", Description: "A renewal-failure notice whose identity was deployed again after it. The incident ended: it no longer needs attention and stays in the history."},
		"deliveries":          {Type: "array", Items: ref("NotificationDelivery"), Description: "Successful channel receipts for this exact command, included on notification detail reads. Current policy changes do not rewrite historical receipts."},
	}, "id", "tenant_id", "destination", "status", "attempts", "created_at")
	notificationChannel := object(map[string]*Schema{
		"updated_at":                 timestamp(),
		"id":                         str(),
		"channel_type":               str(),
		"label":                      str(),
		"category":                   str(),
		"configured":                 {Type: "boolean"},
		"enabled":                    {Type: "boolean"},
		"delivery":                   str(),
		"description":                str(),
		"source":                     str(),
		"endpoint_configured":        {Type: "boolean"},
		"server_fallback_configured": {Type: "boolean", Description: "For workspace channels, whether deleting this override would restore a server-configured destination of the same family. No destination address is disclosed."},
		"credential_ref":             str(),
		"secret_handling":            str(),
		"delivery_problem": object(map[string]*Schema{
			"class":             {Type: "string", Description: "Where the exchange stopped: a closed class such as notification_mail_unreachable."},
			"target":            {Type: "string", Description: "The host and port the installation is set to use. Never an address with a path, a token or an answer body."},
			"detail":            {Type: "string", Description: "The short code the receiver answered with, such as SMTP 550 or HTTP 503."},
			"since":             timestamp(),
			"failures":          {Type: "integer", Description: "The most attempts any waiting notice has had."},
			"waiting":           {Type: "integer", Description: "How many notices wait for this channel."},
			"last_delivered_at": timestamp(),
		}, "class", "since", "failures", "waiting"),
	}, "id", "label", "category", "configured", "enabled", "delivery")
	homeCount := object(map[string]*Schema{
		"count":         {Type: "integer"},
		"first_ends_at": timestamp(),
	}, "count")
	homeAttention := object(map[string]*Schema{
		"ended_served":            ref("HomeCount"),
		"renewals_failed":         {Type: "integer", Description: "Sites whose renewal failed."},
		"renewals_held":           {Type: "integer", Description: "Sites whose renewal is on hold."},
		"revocation_lists_failed": {Type: "integer", Description: "Certificate authorities whose newest revocation list could not be published and will not be tried again."},
		"refused_certificates":    {Type: "array", Description: "Identities whose CA sent a certificate that the rule refuses, waiting for a person.", Items: object(map[string]*Schema{"identity_id": uuid(), "detail": str()}, "identity_id", "detail")},
		"installations_refused": {Type: "array", Description: "Sites whose certificate an agent could not install, the longest waiting first.", Items: object(map[string]*Schema{
			"identity_id": uuid(), "name": str(), "destination": str(), "renewal": {Type: "boolean"}, "detail": str(), "at": timestamp(),
			"ended": {Type: "boolean"}, "next_attempt_at": timestamp(), "question": {Type: "boolean"}, "destination_certificate": ref("EndpointDestinationCertificate"),
			"not_signed": {Type: "boolean"}, "unavailable_ca": str(),
		}, "identity_id", "name", "destination", "renewal", "detail", "at", "ended")},
		"installations_unconfirmed": {Type: "integer", Description: "Sites whose installed certificate no check has found at its listener yet."},
		"deliveries_failed":         {Type: "integer", Description: "Sites whose first delivery to their destination failed, so nothing is installed."},
		"revoked_served":            {Type: "integer", Description: "Sites that still serve a revoked certificate that needs replacing."},
		"renewals_waiting":          {Type: "array", Description: "Sites whose certificate is queued or running and waits for an agent that does not answer or will not install it.", Items: ref("RenewalWait")},
		"agents_to_replace": {Type: "array", Description: "Sites whose renewal keeps failing until the old agent on their host is replaced, the certificate that ends first before the others.", Items: object(map[string]*Schema{
			"identity_id": uuid(), "name": str(), "agent_name": str(), "agent_release": str(), "ends_at": timestamp(),
		}, "identity_id", "name", "agent_name", "agent_release", "ends_at")},
		"old_agents": object(map[string]*Schema{
			"count": {Type: "integer"}, "names": {Type: "array", Items: str(), Description: "The first of them, by name."},
			"ends_at": {Type: "string", Format: "date-time", Description: "When their agent CA certificate ends."},
		}, "count", "names", "ends_at"),
		"owners_lapsed": {Type: "integer", Description: "Owner records whose confirmation ended. Left out when the reader may not read owners."},
		"lapsed_sites":  {Type: "integer", Description: "Sites in service that those owner records stand for."},
		"rules_ending": {Type: "array", Description: "Certificate rules that end within 14 days, the soonest first, with the identities in service that follow each. Left out when the reader may not read rules.", Items: object(map[string]*Schema{
			"name": str(), "ends_at": timestamp(), "identities": {Type: "integer"},
		}, "name", "ends_at", "identities")},
		"ownership_lapse_stops_renewal": {Type: "boolean", Description: "Whether nothing of a lapsed owner record's sites is renewed, or they renew and a person is asked again."},
	}, "ownership_lapse_stops_renewal")
	notificationChannelReq := object(map[string]*Schema{
		"id":             {Type: "string", Enum: tenantFamilies(), Description: "The channel's family. A tenant has one channel per family, so the id is the family and equals channel_type."},
		"channel_type":   {Type: "string", Enum: tenantFamilies(), Description: "The channel's family. It equals id."},
		"label":          str(),
		"endpoint_url":   str(),
		"credential_ref": str(),
		"enabled":        {Type: "boolean"},
	})
	notificationRoutingPolicyReq := object(map[string]*Schema{
		"id":                      uuid(),
		"name":                    str(),
		"scope_kind":              {Type: "string", Enum: []string{"manual", "global", "workspace", "owner", "asset"}},
		"scope_ref":               str(),
		"channels_by_severity":    {Type: "object"},
		"default_channels":        {Type: "array", Items: str()},
		"owner_ref":               str(),
		"owner_email":             str(),
		"digest_interval_seconds": {Type: "integer"},
		"digest_timezone":         str(),
	}, "name")
	notificationDigestPreview := object(map[string]*Schema{
		"interval_seconds": {Type: "integer"},
		"timezone":         str(),
		"next_run_at":      timestamp(),
	}, "interval_seconds", "timezone", "next_run_at")
	notificationRoutingPolicy := object(map[string]*Schema{
		"id":                      uuid(),
		"tenant_id":               uuid(),
		"name":                    str(),
		"scope_kind":              {Type: "string", Enum: []string{"manual", "global", "workspace", "owner", "asset"}},
		"scope_ref":               str(),
		"channels_by_severity":    {Type: "object"},
		"default_channels":        {Type: "array", Items: str()},
		"owner_ref":               str(),
		"owner_email":             str(),
		"digest_interval_seconds": {Type: "integer"},
		"digest_timezone":         str(),
		"digest_preview":          ref("NotificationDigestPreview"),
		"created_at":              timestamp(),
		"updated_at":              timestamp(),
	}, "id", "tenant_id", "name", "scope_kind", "channels_by_severity", "default_channels", "digest_interval_seconds", "digest_timezone", "digest_preview", "created_at", "updated_at")
	notificationRoutingPreview := object(map[string]*Schema{
		"resolution_order":   {Type: "array", Items: str()},
		"matched_policy":     ref("NotificationRoutingPolicy"),
		"effective_channels": {Type: "array", Items: str()},
		"missing_channels":   {Type: "array", Items: str()},
		"delivery_ready":     {Type: "boolean"},
		"explanation":        str(),
	}, "resolution_order", "effective_channels", "missing_channels", "delivery_ready", "explanation")
	notificationRoutingPolicyPreview := object(map[string]*Schema{
		"capability":               str(),
		"operation":                str(),
		"ready":                    {Type: "boolean"},
		"effect_free":              {Type: "boolean"},
		"request_fingerprint":      str(),
		"name":                     str(),
		"scope_kind":               {Type: "string", Enum: []string{"manual", "global", "workspace", "owner", "asset"}},
		"scope_ref":                str(),
		"channels_by_severity":     {Type: "object"},
		"default_channels":         {Type: "array", Items: str()},
		"owner_ref":                str(),
		"owner_email":              str(),
		"digest_interval_seconds":  {Type: "integer"},
		"digest_timezone":          str(),
		"configured_channels":      {Type: "array", Items: str()},
		"missing_channels":         {Type: "array", Items: str()},
		"blockers":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"secret_data_handling":     str(),
	}, "capability", "operation", "ready", "effect_free", "request_fingerprint", "name", "scope_kind", "channels_by_severity", "default_channels", "digest_interval_seconds", "digest_timezone", "configured_channels", "missing_channels", "blockers", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "secret_data_handling")
	notificationChannelTestReq := object(map[string]*Schema{
		"subject":           str(),
		"severity":          {Type: "string", Enum: []string{"low", "informational", "warning", "critical"}},
		"detail":            str(),
		"routing_policy_id": uuid(),
		"credential_ref":    str(),
		"owner_email":       str(),
	})
	notificationChannelTest := object(map[string]*Schema{
		"channel_id":      str(),
		"destination":     str(),
		"outbox_id":       {Type: "integer"},
		"status":          {Type: "string", Enum: []string{"queued"}},
		"credential_ref":  str(),
		"secret_handling": str(),
		"idempotency_key": str(),
		"queued_at":       timestamp(),
	}, "channel_id", "destination", "outbox_id", "status", "secret_handling", "idempotency_key", "queued_at")
	policyDryRunReq := object(map[string]*Schema{
		"kind":        {Type: "string", Enum: []string{"lifecycle", "abac"}},
		"module":      str(),
		"input":       {Type: "object"},
		"trace_limit": {Type: "integer"},
	})
	policyDryRunTrace := object(map[string]*Schema{
		"op":        str(),
		"query_id":  {Type: "integer"},
		"parent_id": {Type: "integer"},
		"location":  str(),
		"node":      str(),
		"message":   str(),
	}, "op", "query_id")
	policyDryRunInputSummary := object(map[string]*Schema{
		"action": str(), "permission": str(), "profile": str(), "subject": str(), "actor": str(), "tenant_id": uuid(),
	}, "tenant_id")
	policyDryRun := object(map[string]*Schema{
		"kind":            {Type: "string", Enum: []string{"lifecycle", "abac"}},
		"valid":           {Type: "boolean"},
		"module_sha256":   str(),
		"package":         str(),
		"query":           str(),
		"allow":           {Type: "boolean"},
		"deny":            {Type: "boolean"},
		"reason":          str(),
		"error":           str(),
		"trace":           {Type: "array", Items: ref("PolicyDryRunTrace")},
		"input_summary":   ref("PolicyDryRunInputSummary"),
		"audit_event":     str(),
		"idempotency_key": str(),
	}, "kind", "valid", "module_sha256", "package", "query", "allow", "deny", "trace", "input_summary", "audit_event", "idempotency_key")
	policyVersionReq := object(map[string]*Schema{
		"id":            uuid(),
		"kind":          {Type: "string", Enum: []string{"lifecycle"}},
		"module":        str(),
		"description":   str(),
		"change_ref":    str(),
		"evidence_refs": {Type: "array", Items: str()},
	}, "module")
	policyVersionActionReq := object(map[string]*Schema{
		"reason":        str(),
		"evidence_refs": {Type: "array", Items: str()},
	}, "reason")
	policyVersion := object(map[string]*Schema{
		"id":                 uuid(),
		"tenant_id":          uuid(),
		"kind":               {Type: "string", Enum: []string{"lifecycle"}},
		"module":             str(),
		"module_sha256":      str(),
		"package":            str(),
		"query":              str(),
		"description":        str(),
		"change_ref":         str(),
		"evidence_refs":      {Type: "array", Items: str()},
		"status":             {Type: "string", Enum: []string{"draft", "active", "inactive", "rolled_back"}},
		"active":             {Type: "boolean"},
		"created_by":         str(),
		"activated_by":       str(),
		"created_at":         timestamp(),
		"activated_at":       timestamp(),
		"updated_at":         timestamp(),
		"rolled_back_at":     timestamp(),
		"rollback_available": {Type: "boolean", Description: "This active version has a recorded predecessor that the rollback operation can restore. Authorization and runtime enforcement are checked separately. Older idempotent responses may omit this field; treat absence as unknown and refresh the version list."},
		"rollback_from_id":   uuid(),
		"rollback_to_id":     uuid(),
		"audit_event":        str(),
		"idempotency_key":    str(),
	}, "id", "tenant_id", "kind", "module_sha256", "package", "query", "evidence_refs", "status", "active")
	policyVersionListSummary := object(map[string]*Schema{
		"total":       {Type: "integer"},
		"active":      {Type: "integer"},
		"draft":       {Type: "integer"},
		"inactive":    {Type: "integer"},
		"rolled_back": {Type: "integer"},
	}, "total", "active", "draft", "inactive", "rolled_back")
	policyVersionList := object(map[string]*Schema{
		"items":  {Type: "array", Items: ref("PolicyVersion")},
		"active": ref("PolicyVersion"),
		"counts": ref("PolicyVersionListSummary"),
		"enforcement": object(map[string]*Schema{
			"enabled":       {Type: "boolean"},
			"module_sha256": str(),
		}, "enabled"),
	}, "items", "counts", "enforcement")
	outboxCircuit := object(map[string]*Schema{
		"tenant_id": uuid(), "destination": str(),
		"state":      {Type: "string", Enum: []string{"closed", "open", "half-open"}},
		"failures":   {Type: "integer"},
		"open_until": timestamp(), "updated_at": timestamp(), "last_error": str(),
	}, "tenant_id", "destination", "state", "failures", "updated_at")
	// B-4: signing operations with transparency-log verification state.
	codeSigningIdentity := object(map[string]*Schema{
		"operation_id": str(), "mode": {Type: "string", Enum: []string{"managed", "keyless"}},
		"status": str(), "request_hash": str(),
		"transparency":       {Type: "string", Enum: []string{"verified", "pending", "failed", "not-published", "not_logged"}},
		"transparency_error": str(), "transparency_hint": str(), "last_error": str(),
		"key_id": str(), "artifact_type": str(), "algorithm": str(), "digest": {Type: "string", Description: "the signed digest in hex"},
		"requested_by": str(), "approved_by": {Type: "array", Items: str()}, "approved_at": timestamp(), "artifact_name": str(), "certificate_serial": str(),
		"created_at": timestamp(), "updated_at": timestamp(),
	}, "operation_id", "mode", "status", "request_hash", "transparency", "created_at", "updated_at")
	// P9-L2: a signing operation's recorded Rekor entry and its cosign bundle.
	codeSigningRekorBundle := object(map[string]*Schema{
		"operation_id": str(), "entry_uuid": str(), "log_index": {Type: "integer", Format: "int64"},
		"log_id": str(), "integrated_time": {Type: "integer", Format: "int64"}, "recorded_at": timestamp(),
		"cosign_bundle": {Type: "string", Description: "the bundle document stock cosign reads: the signature and its Rekor bundle (cosign attach signature --rekor-response, cosign verify-blob --bundle)"},
	}, "operation_id", "entry_uuid", "log_index", "log_id", "integrated_time", "recorded_at", "cosign_bundle")
	codeSigningIdentityList := object(map[string]*Schema{
		"enabled": {Type: "boolean", Description: "False while code signing is off in the server's settings, so that nothing can be signed."},
		"items":   {Type: "array", Items: ref("CodeSigningIdentity")},
		"total":   {Type: "integer"}, "verified_count": {Type: "integer"},
		"not_published_count": {Type: "integer"},
		"failed_count":        {Type: "integer", Description: "Operations that failed or whose transparency entry failed, counted over every operation."},
	}, "enabled", "items", "total", "verified_count", "not_published_count", "failed_count")
	// B-2: observed SSH key locations and standing grants. Key inventory does
	// not prove whether a host trusts or serves a CA-signed certificate.
	sshFleetHost := object(map[string]*Schema{
		"location": str(), "keys": {Type: "integer"},
		"standing_keys": {Type: "integer"}, "orphaned_keys": {Type: "integer"},
		"key_types": {Type: "array", Items: str()}, "sources": {Type: "array", Items: str()},
		"first_observed": timestamp(), "last_observed": timestamp(),
	}, "location", "keys", "standing_keys", "orphaned_keys", "key_types", "sources", "first_observed", "last_observed")
	// A115: each reporting host's sshd posture judged against the tenant's SSH
	// CA and served KRL. A judgment also takes a file's read failure as its value.
	readFailures := []string{"missing", "unreadable", "relative_path", "invalid"}
	judgment := func(values ...string) *Schema {
		return &Schema{Type: "string", Enum: append(append([]string{}, values...), readFailures...)}
	}
	sshHostCertificateJudgment := judgment("tenant_ca", "expiring", "expired", "not_yet_valid", "other_ca", "unverified", "not_host", "none")
	sshHostCertificate := object(map[string]*Schema{
		"path": str(), "judgment": sshHostCertificateJudgment, "ca_fingerprint": str(),
		"signature_verified": {Type: "boolean"}, "key_fingerprint": str(), "key_id": str(),
		"serial":      {Type: "integer", Format: "int64"},
		"principals":  {Type: "array", Items: str()},
		"valid_after": str(), "valid_before": {Type: "string", Description: "RFC 3339, or \"forever\""},
	}, "path", "judgment", "signature_verified", "principals")
	sshHostTrust := object(map[string]*Schema{
		"collection_mode": {Type: "string", Enum: []string{"agentless"}}, "target_address": str(), "source_id": uuid(), "coverage": str(),
		"agent_id": str(), "agent": str(), "sshd_config": str(),
		"config_read":             {Type: "string", Enum: []string{"read", "missing", "unreadable"}},
		"user_ca":                 judgment("tenant_ca", "tenant_ca_and_other", "other_ca", "none"),
		"trusted_ca_fingerprints": {Type: "array", Items: str()},
		"host_certificate":        sshHostCertificateJudgment,
		"host_certificates":       {Type: "array", Items: ref("SSHHostCertificate")},
		"revocation_list":         judgment("served", "not_served", "key_list", "none"),
		"krl_version":             {Type: "integer", Format: "int64"},
		"revoked_keys_sha256":     str(),
		"standing_keys":           judgment("off", "on"),
		"authorized_keys_file":    {Type: "array", Items: str()},
		"match_blocks":            {Type: "integer"},
		"first_observed":          timestamp(), "last_observed": timestamp(),
	}, "agent_id", "agent", "sshd_config", "config_read", "user_ca", "trusted_ca_fingerprints", "host_certificate",
		"host_certificates", "revocation_list", "standing_keys", "authorized_keys_file", "match_blocks", "first_observed", "last_observed")
	sshHostTrustSummary := object(map[string]*Schema{
		"hosts": {Type: "integer"}, "tenant_ca_configured": {Type: "boolean"},
		"tenant_ca_fingerprint": str(), "served_krl_sha256": str(),
		"trusts_tenant_ca": {Type: "integer"}, "trusts_other_ca_only": {Type: "integer"}, "no_user_ca": {Type: "integer"},
		"tenant_host_certificate": {Type: "integer"}, "enforces_served_krl": {Type: "integer"}, "standing_keys_on": {Type: "integer"},
	}, "hosts", "tenant_ca_configured", "trusts_tenant_ca", "trusts_other_ca_only", "no_user_ca", "tenant_host_certificate",
		"enforces_served_krl", "standing_keys_on")
	sshHostTrustView := object(map[string]*Schema{
		"hosts":   {Type: "array", Items: ref("SSHHostTrust")},
		"summary": ref("SSHHostTrustSummary"),
	}, "hosts", "summary")
	sshFleetInventory := object(map[string]*Schema{
		"hosts":      {Type: "array", Items: ref("SSHFleetHost")},
		"host_count": {Type: "integer"}, "key_count": {Type: "integer"},
		"standing_key_count": {Type: "integer"}, "orphaned_key_count": {Type: "integer"},
		"host_trust": ref("SSHHostTrustView"),
	}, "hosts", "host_count", "key_count", "standing_key_count", "orphaned_key_count", "host_trust")
	// B-5: running build, uptime, signer topology, and spine reachability.
	systemDependency := object(map[string]*Schema{
		"name": str(), "ready": {Type: "boolean"}, "error": str(),
		"state": {Type: "string", Enum: []string{"ok", "degraded", "failed"}, Description: "Only failed takes the server out of rotation."},
		"since": timestamp(), "title": str(), "stops": str(), "advice": str(), "guide": str(),
		"in_readiness": {Type: "boolean", Description: "Whether the check is part of the answer that a load balancer reads."},
	}, "name", "ready", "in_readiness")
	systemExtension := object(map[string]*Schema{
		"name": str(), "kind": {Type: "string", Enum: []string{ExtensionConnector, ExtensionCertificateAuthority, ExtensionDNS}},
		"version": str(), "digest": str(), "publisher": str(),
		"rights": {Type: "array", Items: str()}, "limits": {Type: "array", Items: str()},
	}, "name", "kind", "version", "digest", "publisher", "rights")
	systemRegionPeer := object(map[string]*Schema{
		"id": str(), "region": str(), "reachable": {Type: "boolean"},
		"behind_records": {Type: "integer"}, "behind_seconds": {Type: "integer"},
		"last_import_at": timestamp(), "problem": str(), "problem_since": timestamp(),
		"held": {Type: "array", Items: object(map[string]*Schema{"tenant_id": str(), "reason": str(), "since": timestamp(), "from_record": {Type: "integer"}},
			"tenant_id", "reason", "from_record")},
	}, "id", "reachable", "behind_records", "behind_seconds", "held")
	idempotencyResultProtection := object(map[string]*Schema{
		"state":       {Type: "string", Enum: []string{"unavailable", "empty", "ready_for_ratchet", "partial", "failed", "recovery_required", "complete"}},
		"fleet_ready": {Type: "boolean"}, "sealed_only_floor": {Type: "boolean"},
		"raw_v0_remaining": {Type: "integer"}, "legacy_dynamic_remaining": {Type: "integer"},
		"sealed_results": {Type: "integer"}, "pending_results": {Type: "integer"},
		"indeterminate_results": {Type: "integer"}, "failure": str(), "recovery": str(),
	}, "state", "fleet_ready", "sealed_only_floor", "raw_v0_remaining", "legacy_dynamic_remaining", "sealed_results", "pending_results", "indeterminate_results", "recovery")
	certificateKeyAttestation := object(map[string]*Schema{
		"certificate_id": uuid(), "fingerprint": str(),
		"source":            {Type: "string", Enum: []string{"acme_device_attest", "host_agent_tpm"}, Description: "acme_device_attest: an ACME device-attest-01 order's device made the key; host_agent_tpm: a host agent's TPM made it for a host renewal (TPM-O1)"},
		"format":            {Type: "string", Enum: []string{"tpm-webauthn"}},
		"credential":        {Type: "string", Format: "byte", Description: "The device's WebAuthn TPM attestation, exactly as verified."},
		"binding":           {Type: "string", Format: "byte", Description: "The canonical binding whose SHA-256 is the challenge the attestation signed."},
		"public_key_sha256": {Type: "string", Format: "byte"}, "attestation_certificate_sha256": {Type: "string", Format: "byte"},
		"trusted_roots_sha256": {Type: "string", Format: "byte"}, "verified_at": timestamp(),
		"certificate_pem": str(), "verify": str(),
	}, "certificate_id", "fingerprint", "source", "format", "credential", "binding", "public_key_sha256", "attestation_certificate_sha256", "trusted_roots_sha256", "verified_at", "certificate_pem", "verify")
	tenantKeyDomainMigrateRequest := object(map[string]*Schema{
		"wrapper_kind": {Type: "string", Enum: []string{"local_file", "pkcs11", "kms"}},
		"wrapper_id":   str(),
	}, "wrapper_id")
	tenantKeyDomainRotateRequest := object(map[string]*Schema{
		"wrapper_kind": {Type: "string", Enum: []string{"local_file", "pkcs11", "kms"}, Description: "Omit with wrapper_id to keep the current wrapper."},
		"wrapper_id":   str(),
	})
	deploymentKEKRotateRequest := object(map[string]*Schema{
		"wrapper_kind": {Type: "string", Enum: []string{"local_file", "pkcs11", "kms"}},
		"wrapper_id":   str(),
	}, "wrapper_kind", "wrapper_id")
	deploymentKEKRotation := object(map[string]*Schema{
		"operation_id": str(), "status": {Type: "string", Enum: []string{"running", "failed", "completed"}},
		"stage":             {Type: "string", Enum: []string{"settling", "hot_state", "history", "files", "verify", "completed"}},
		"next_generation":   {Type: "integer"},
		"next_wrapper_kind": str(), "next_wrapper_id": str(),
		"started_at": timestamp(), "verified_at": timestamp(),
		"tenants_total": {Type: "integer"}, "tenants_done": {Type: "integer"},
		"containers_rewrapped":     {Type: "integer", Description: "Stored data keys moved to the next generation."},
		"history_events_rewrapped": {Type: "integer", Description: "Event-history records whose data keys moved to the next generation."},
		"files_rewrapped":          {Type: "integer", Description: "Deployment-scoped sealed files moved to the next generation."},
		"containers_verified":      {Type: "integer", Description: "Deployment KEK containers read back by the verify pass."},
		"verify_passes":            {Type: "integer", Description: "Verify passes that found a data key still under a previous generation."},
		"failure_code":             str(), "failure": str(),
	}, "operation_id", "status", "stage", "tenants_total", "tenants_done", "containers_rewrapped",
		"history_events_rewrapped", "files_rewrapped", "containers_verified", "verify_passes")
	deploymentKEKStatus := object(map[string]*Schema{
		"served":       {Type: "boolean"},
		"generation":   {Type: "integer", Description: "0 is the local key file (secrets.kek_file)."},
		"custody":      {Type: "string", Enum: []string{"key_file", "local_file", "pkcs11"}},
		"wrapper_kind": str(), "wrapper_id": str(),
		"previous_generation": {Type: "integer"}, "rotated_at": timestamp(),
		"rotation":           ref("DeploymentKEKRotation"),
		"rotation_authority": {Type: "string", Enum: []string{"operator_tenant", "another_tenant", "not_configured"}},
		"can_rotate":         {Type: "boolean"},
		"detail":             str(),
	}, "served", "generation", "custody", "rotation_authority", "can_rotate", "detail")
	tenantKeyDomainSealReceipt := object(map[string]*Schema{
		"accepted": {Type: "boolean"}, "operation_id": uuid(),
		"state": str(), "status_url": str(),
	}, "accepted", "operation_id", "state", "status_url")
	tenantKeyDomainStatus := object(map[string]*Schema{
		"served": {Type: "boolean"}, "protection_mode": str(), "state": str(),
		"domain_id": uuid(), "generation": {Type: "integer"},
		"wrapper_kind": str(), "wrapper_id": str(), "operation_id": uuid(),
		"next_generation":   {Type: "integer", Description: "The generation a running rotation moves to; absent outside a rotation."},
		"next_wrapper_kind": str(), "next_wrapper_id": str(), "rotated_at": timestamp(),
		"operation_kind": str(), "operation_status": str(), "migration_stage": str(),
		"progress_completed": {Type: "integer"}, "progress_total": {Type: "integer"},
		"retryable": {Type: "boolean"}, "failure_code": str(), "failure": str(),
		"legacy_history_exposure": str(), "last_transition_type": str(),
		"last_transition_actor": str(), "last_transition_at": timestamp(),
		"last_transition_evidence_refs": {Type: "array", Items: str()},
		"local_wrapper_zero_egress":     {Type: "boolean"}, "remote_wrapper_state": str(),
		"recovery": str(),
	}, "served", "protection_mode", "state", "progress_completed", "progress_total", "retryable", "legacy_history_exposure", "last_transition_evidence_refs", "local_wrapper_zero_egress", "remote_wrapper_state", "recovery")
	systemReadout := object(map[string]*Schema{
		"recording_notices": {Type: "array", Items: str()}, "version": str(), "commit": str(), "build_date": str(), "go_version": str(),
		"started_at": timestamp(), "uptime_seconds": {Type: "integer"},
		"signer_mode":           {Type: "string", Enum: []string{"child", "external", "none"}},
		"deployment_key_loaded": {Type: "boolean", Description: "Whether this control plane opened a deployment encryption key wrapper."},
		"ready":                 {Type: "boolean", Description: "What GET /readyz answers now. Absent when it could not be found out."},
		"own_organization_only": {Type: "boolean", Description: "The installation serves other organizations too, and their state is left out."},
		"region":                {Type: "array", Description: "The installations that this one copies records from.", Items: ref("SystemRegionPeer")},
		"extensions":            {Type: "array", Description: "The modules that this server admitted at its start.", Items: ref("SystemExtension")},
		"fips_module_active":    {Type: "boolean"},
		"dependencies":          {Type: "array", Items: ref("SystemDependency")},
		"idempotency_results":   ref("IdempotencyResultProtectionReadout"),
		"deployment":            ref("DeploymentTriState"),
		"replica":               ref("SystemReplica"),
		"connections":           {Type: "array", Description: "The control plane's own connections (web and API, agents, signer), how each is protected and when its certificates end.", Items: ref("SystemConnection")},
		"unbounded_logins": {Type: "array", Description: "Machine login methods that accept every subject of their issuer. Set bound_subjects or bound_claims on them.",
			Items: object(map[string]*Schema{"method": str(), "issuer": str()}, "method", "issuer")},
		"approver_gaps": {Type: "array", Items: str(), Description: "Where a second person decides: the requests for which the organization has too few people, one sentence each."},
		"silent_sign_ins": {Type: "object", Description: "Open sessions whose identity provider or directory gives no answer, and since when. Absent while every source answers.",
			Properties: map[string]*Schema{"sessions": {Type: "integer"}, "since": timestamp()}, Required: []string{"sessions", "since"}},
	}, "version", "commit", "build_date", "go_version", "started_at", "uptime_seconds", "signer_mode", "fips_module_active", "dependencies", "idempotency_results")
	systemConnection := object(map[string]*Schema{
		"name":                   {Type: "string", Enum: []string{ConnectionAPI, ConnectionAgents, ConnectionSigner}},
		"protection":             {Type: "string", Enum: []string{ProtectionTLS, ProtectionMutualTLS, ProtectionLocalSocket, ProtectionNone, ProtectionOff}, Description: "none means plain text; off means this deployment does not serve the connection."},
		"minimum_version":        {Type: "string", Description: "Lowest TLS version the web and API listener accepts."},
		"certificate_source":     {Type: "string", Enum: []string{CertificateBuiltIn, CertificateFromFiles}},
		"issuer":                 {Type: "string", Description: "Name on the certificate authority behind the connection."},
		"certificate_expires_at": timestamp(),
		"issuer_expires_at":      timestamp(),
	}, "name", "protection")
	systemReplica := object(map[string]*Schema{
		"name":            {Type: "string", Description: "The control plane that answered: its host name and listener port."},
		"leads":           {Type: "boolean", Description: "Whether it runs the scheduled and background work now. Every replica serves requests."},
		"leader_election": {Type: "boolean", Description: "Whether the replicas of this deployment elect a leader."},
		"leader":          {Type: "string", Description: "The replica that leads. Absent for a few seconds after a leader stopped."},
		"leader_since":    timestamp(),
	}, "name", "leads", "leader_election")
	// B-1: bounded worker-pool pressure (AN-7) as served telemetry.
	bulkheadPool := object(map[string]*Schema{
		"name": str(), "workers": {Type: "integer"}, "capacity": {Type: "integer"},
		"queued": {Type: "integer"}, "submitted": {Type: "integer"}, "completed": {Type: "integer"},
		"rejected": {Type: "integer"}, "panicked": {Type: "integer"}, "saturation_percent": {Type: "integer"},
	}, "name", "workers", "capacity", "queued", "submitted", "completed", "rejected", "panicked", "saturation_percent")
	bulkheadStats := object(map[string]*Schema{
		"served": {Type: "boolean"},
		"pools":  {Type: "array", Items: ref("BulkheadPool")},
	}, "served", "pools")
	rotationRun := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "identity_id": uuid(), "outbox_id": {Type: "integer"},
		"status":  {Type: "string", Enum: []string{"running", "succeeded", "failed", "waiting", "cancelled"}, Description: "Waiting means the new certificate is not at its destination yet and is delivered again by itself. Canceled means retained identity revocation or retirement stopped queued issuance work; it does not undo an external effect."},
		"trigger": str(), "reason": str(), "predecessor_fingerprint": str(),
		"successor_fingerprint": str(), "rollback_ref": str(), "error": str(),
		"idempotency_key": str(), "created_at": timestamp(), "updated_at": timestamp(),
		"completed_at": timestamp(),
		"host_job": object(map[string]*Schema{
			"id": {Type: "integer", Format: "int64"}, "status": str(), "attempts": {Type: "integer"}, "completed_at": timestamp(),
		}, "id", "status", "attempts"),
	}, "id", "tenant_id", "identity_id", "status", "trigger", "created_at", "updated_at")
	lifecycleAutomationScheduler := object(map[string]*Schema{
		"status":       {Type: "string", Enum: []string{"running", "deferred", "disabled"}},
		"renew_before": str(), "renew_before_seconds": {Type: "integer"},
		"alert_before": str(), "alert_before_seconds": {Type: "integer"},
		"interval": str(), "interval_seconds": {Type: "integer"},
		"ari_first":                 {Type: "boolean"},
		"maintenance_window_status": {Type: "string", Enum: []string{"open", "closed"}},
		"maintenance_deferral":      str(), "next_open": timestamp(),
	}, "status", "renew_before", "renew_before_seconds", "alert_before", "alert_before_seconds", "interval", "interval_seconds", "ari_first", "maintenance_window_status")
	lifecycleAutomationSummary := object(map[string]*Schema{
		"monitored": {Type: "integer"}, "due_now": {Type: "integer"}, "renewal_failed": {Type: "integer"},
		"installations_unconfirmed": {Type: "integer", Description: "Sites whose installed certificate no check has found, other than failed renewals."},
		"deliveries_failed":         {Type: "integer", Description: "Sites whose first delivery to their destination failed, so nothing is installed."},
		"outbox_pending":            {Type: "integer"}, "outbox_processing": {Type: "integer"}, "outbox_failed": {Type: "integer"},
	}, "monitored", "due_now", "renewal_failed", "installations_unconfirmed", "deliveries_failed", "outbox_pending", "outbox_processing", "outbox_failed")
	lifecycleAutomationItem := object(map[string]*Schema{
		"identity_id": uuid(), "identity_name": str(), "identity_status": str(),
		"owner_id": uuid(), "owner_name": str(), "certificate_id": uuid(), "not_after": timestamp(),
		"due": {Type: "boolean"}, "renewal_source": {Type: "string", Enum: []string{"ari", "fixed_deadline", "revoked", "not_due", "in_flight", "target_conflict", "unverified_delivery", "delivery_waiting", "paused_by_operator_rollback"}},
		"reason": str(), "rule_name": str(), "rule_ends_at": {Type: "string", Format: "date-time"}, "rule_ends_before_renewal": {Type: "boolean"},
		"planned_renewal_at": timestamp(), "planned_renewal_because": str(), "next_attempt_at": timestamp(),
		"latest_run_id": uuid(), "latest_run_status": str(), "rollback_ref": str(),
		"blockers": {Type: "array", Items: str()},
	}, "identity_id", "identity_name", "identity_status", "owner_id", "owner_name", "certificate_id", "due", "renewal_source", "reason", "blockers")
	lifecycleAutomationControl := object(map[string]*Schema{
		"action": {Type: "string", Enum: []string{"start", "pause", "resume", "retry", "cancel", "rollback"}},
		"state":  {Type: "string", Enum: []string{"available", "configuration_only", "automatic", "conditional", "unavailable_after_enqueue"}},
		"detail": str(),
	}, "action", "state", "detail")
	lifecycleAutomationPlan := object(map[string]*Schema{
		"capability": str(), "ready": {Type: "boolean"}, "generated_at": timestamp(),
		"scheduler": ref("LifecycleAutomationScheduler"), "summary": ref("LifecycleAutomationSummary"),
		"items":                      {Type: "array", Items: ref("LifecycleAutomationItem")},
		"controls":                   {Type: "array", Items: ref("LifecycleAutomationControl")},
		"preview_writes":             {Type: "array", Items: str()},
		"preview_external_effects":   {Type: "array", Items: str()},
		"execution_writes":           {Type: "array", Items: str()},
		"execution_external_effects": {Type: "array", Items: str()},
		"verification_steps":         {Type: "array", Items: str()},
	}, "capability", "ready", "generated_at", "scheduler", "summary", "items", "controls", "preview_writes", "preview_external_effects", "execution_writes", "execution_external_effects", "verification_steps")
	date := func() *Schema { return &Schema{Type: "string", Format: "date"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	boolean := func() *Schema { return &Schema{Type: "boolean"} }
	validityRequirements := object(map[string]*Schema{
		"name": str(), "version": str(), "published": date(), "section": str(), "url": str(),
	}, "name", "version", "published", "section", "url")
	validityScheduler := object(map[string]*Schema{
		"enabled": boolean(), "renew_before": str(), "renew_before_seconds": integer(),
	}, "enabled", "renew_before", "renew_before_seconds")
	validityStep := object(map[string]*Schema{
		"effective": date(), "should_days": integer(), "max_days": integer(), "in_effect": boolean(),
		"renews": integer(), "at_risk": integer(), "manual": integer(),
		"public_tls": integer(), "public_tls_at_risk": integer(), "public_tls_manual": integer(),
		"manual_renewals_per_year": {Type: "integer", Description: "Hand renewals a year the public TLS certificates nothing renews need at this step's maximum lifetime"},
		"flagged_profiles":         integer(),
	}, "effective", "should_days", "max_days", "in_effect", "renews", "at_risk", "manual", "public_tls", "public_tls_at_risk", "public_tls_manual", "manual_renewals_per_year", "flagged_profiles")
	validityCertificateStep := object(map[string]*Schema{
		"effective": date(), "max_days": integer(),
		"verdict": {Type: "string", Enum: []string{"renews", "at_risk", "manual"}},
		"reasons": {Type: "array", Items: &Schema{Type: "string", Enum: []string{
			"scheduler_disabled", "no_automated_renewal", "client_renewal_unobserved", "renewal_failed",
			"renewal_paused", "target_conflict", "delivery_failed", "deployment_unverified",
			"no_automated_deployment", "approval_required", "profile_unavailable", "renewal_lifetime_exceeds_maximum",
		}}},
	}, "effective", "max_days", "verdict", "reasons")
	validityCertificate := object(map[string]*Schema{
		"certificate_id": uuid(), "subject": str(), "issuer": str(),
		"not_before": timestamp(), "not_after": timestamp(), "validity_days": integer(),
		"scope":                       {Type: "string", Enum: []string{"public_tls", "private_tls", "not_tls_server", "ca_certificate", "unknown"}},
		"max_days_at_issuance":        integer(),
		"exceeds_maximum_at_issuance": boolean(),
		"automation":                  {Type: "string", Enum: []string{"scheduled", "client", "none"}},
		"identity_id":                 uuid(), "identity_name": str(),
		"deployment":            {Type: "string", Enum: []string{"verified", "delivered", "failed", "none", "not_applicable"}},
		"renewal_lifetime_days": integer(), "renewal_lead_days": integer(),
		"steps": {Type: "array", Items: ref("ValidityReadinessCertificateStep")},
	}, "certificate_id", "subject", "issuer", "not_before", "not_after", "validity_days", "scope", "max_days_at_issuance", "exceeds_maximum_at_issuance", "automation", "deployment", "steps")
	validityProfileStep := object(map[string]*Schema{
		"effective": date(), "max_days": integer(), "flagged": boolean(),
		"reason": {Type: "string", Enum: []string{"no_validity_ceiling", "requested_validity_exceeds_maximum", "default_validity_exceeds_maximum"}},
	}, "effective", "max_days", "flagged")
	validityProfile := object(map[string]*Schema{
		"name": str(), "version": integer(), "public_tls": boolean(), "server_auth": boolean(),
		"max_validity": str(), "requested_days": integer(),
		"default_validity": {Type: "string", Description: "The lifetime a request that names none gets, as written; omitted when the profile sets none."},
		"default_days":     {Type: "integer", Description: "default_validity in days; omitted when the profile sets none."},
		"steps":            {Type: "array", Items: ref("ValidityReadinessProfileStep")},
	}, "name", "version", "public_tls", "server_auth", "max_validity", "requested_days", "steps")
	validityReport := object(map[string]*Schema{
		"requirements": ref("ValidityReadinessRequirements"), "generated_at": timestamp(),
		"scheduler":    ref("ValidityReadinessScheduler"),
		"steps":        {Type: "array", Items: ref("ValidityReadinessStep")},
		"profiles":     {Type: "array", Items: ref("ValidityReadinessProfile")},
		"certificates": {Type: "array", Items: ref("ValidityReadinessCertificate")},
		"truncated":    boolean(), "limit": integer(),
	}, "requirements", "generated_at", "scheduler", "steps", "profiles", "certificates", "truncated", "limit")
	cryptoRiskDeadline := object(map[string]*Schema{
		"source":           {Type: "string", Description: "Where the deadline comes from: NIST IR 8547, cited as the initial public draft of November 2024."},
		"rule":             str(),
		"security_bits":    {Type: "integer"},
		"deprecated_after": {Type: "integer", Description: "The year after which the key is deprecated (112-bit strength); absent when none applies."},
		"disallowed_after": {Type: "integer", Description: "The year after which the key is disallowed; absent when none applies."},
		"status":           {Type: "string", Enum: []string{"replace_now", "deprecated", "upcoming", "none"}, Description: "replace_now: a weak or distrusted key, one below 112-bit strength, or a passed disallow year; deprecated: past the deprecation year; upcoming: its dates are ahead; none: no IR 8547 transition applies."},
		"assumed":          {Type: "string", Description: "What the rule had to assume, such as an unknown key size."},
	}, "source", "rule", "status")
	cryptoRiskPlanAction := object(map[string]*Schema{
		"campaign_id": str(), "name": str(), "wave": str(), "deadline": timestamp(), "stale": boolean(),
		"status": {Type: "string", Description: "The migration campaign's status, as the campaign recorded it."},
	}, "campaign_id", "name", "status", "deadline", "stale")
	cryptoRiskItem := object(map[string]*Schema{
		"key":       {Type: "string", Description: "certificate:<id> or crypto:<asset id>; stable across reports."},
		"kind":      {Type: "string", Enum: []string{"certificate", "crypto_asset"}},
		"subject":   str(),
		"algorithm": str(),
		"key_bits":  {Type: "integer"},
		"exposures": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"distrusted", "weak", "quantum_vulnerable", "out_of_policy", "unknown_algorithm"}}},
		"reasons":   {Type: "array", Items: str()},
		"distrust":  object(map[string]*Schema{"entry": str(), "how": str()}, "entry", "how"),
		"dependents": object(map[string]*Schema{
			"count": {Type: "integer"}, "by_kind": {Type: "object", AdditionalProperties: &Schema{Type: "integer"}},
			"names":  {Type: "array", Items: str()},
			"source": {Type: "string", Enum: []string{"crypto_readiness", "blast_radius"}},
		}, "count", "by_kind", "names", "source"),
		"owners":   {Type: "array", Items: str()},
		"deadline": ref("CryptoRiskDeadline"),
		"plan": object(map[string]*Schema{
			"actions":     {Type: "array", Items: ref("CryptoRiskPlanAction")},
			"recommended": str(),
		}, "actions"),
		"priority":        {Type: "integer", Description: "1 is the key to act on first."},
		"priority_reason": str(),
		"evidence_ids":    {Type: "array", Items: str()},
	}, "key", "kind", "subject", "algorithm", "exposures", "dependents", "owners", "deadline", "plan", "priority", "priority_reason", "evidence_ids")
	cryptoRiskChange := object(map[string]*Schema{"key": str(), "from": str(), "to": str()}, "key", "from", "to")
	cryptoRiskReport := object(map[string]*Schema{
		"format": str(), "tenant_id": uuid(), "generated_at": timestamp(),
		"sources":  {Type: "array", Items: str()},
		"coverage": {Type: "string", Description: "What the report can and cannot see."},
		"cnsa_2_0": {Type: "string", Description: "What the report does not encode for national security systems."},
		"summary": object(map[string]*Schema{
			"items": {Type: "integer"}, "distrusted": {Type: "integer"}, "weak": {Type: "integer"}, "quantum_vulnerable": {Type: "integer"},
			"unknown_algorithm": {Type: "integer", Description: "Keys whose algorithm could not be read; not counted as quantum-vulnerable or weak."},
			"replace_now":       {Type: "integer"}, "deprecated": {Type: "integer"}, "upcoming": {Type: "integer"},
			"with_plan": {Type: "integer"}, "without_plan": {Type: "integer"},
		}, "items", "distrusted", "weak", "quantum_vulnerable", "unknown_algorithm", "replace_now", "deprecated", "upcoming", "with_plan", "without_plan"),
		"items":       {Type: "array", Items: ref("CryptoRiskItem")},
		"truncated":   {Type: "boolean", Description: "More keys qualified than the report lists; the summary and changes count every key."},
		"input_limit": {Type: "string", Description: "Which inputs were read only in part."},
		"changes": object(map[string]*Schema{
			"comparable":            boolean(),
			"note":                  str(),
			"previous_generated_at": timestamp(),
			"added":                 {Type: "array", Items: str()},
			"resolved":              {Type: "array", Items: str()},
			"priority_changed":      {Type: "array", Items: ref("CryptoRiskChange")},
			"deadline_changed":      {Type: "array", Items: ref("CryptoRiskChange")},
			"plan_changed":          {Type: "array", Items: ref("CryptoRiskChange")},
		}, "comparable", "added", "resolved", "priority_changed", "deadline_changed", "plan_changed"),
	}, "format", "tenant_id", "generated_at", "sources", "coverage", "cnsa_2_0", "summary", "items", "changes")
	cryptoRiskExport := object(map[string]*Schema{
		"filename": str(), "content_type": str(), "generated_at": timestamp(), "truncated": boolean(), "csv": str(),
	}, "filename", "content_type", "generated_at", "truncated", "csv")
	validityExport := object(map[string]*Schema{
		"filename": str(), "content_type": str(), "requirements": ref("ValidityReadinessRequirements"),
		"generated_at": timestamp(), "truncated": boolean(), "csv": str(),
	}, "filename", "content_type", "requirements", "generated_at", "truncated", "csv")
	basis := func() *Schema {
		return &Schema{Type: "string", Enum: []string{"recorded", "observed", "signed_observation"}, Description: "recorded: trstctl's record of its own action; observed: read from outside that record; signed_observation: observed by an agent or relay whose signed receipt the server verified"}
	}
	stageList := func() *Schema {
		return &Schema{Type: "array", Items: &Schema{Type: "string", Enum: []string{"discovery", "owner", "issuance", "deployment", "verification", "renewal", "revocation"}}}
	}
	assuranceCredential := object(map[string]*Schema{
		"certificate_id": uuid(), "fingerprint": str(), "serial": str(), "subject": str(),
		"sans": {Type: "array", Items: str()}, "issuer": str(), "not_before": timestamp(), "not_after": timestamp(),
		"status": str(), "identity_ids": {Type: "array", Items: uuid()},
	}, "certificate_id", "fingerprint", "serial", "subject", "sans", "issuer", "status", "identity_ids")
	assuranceDiscovery := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "source": str(), "source_kind": str(), "location": str(),
		"provenance": str(), "observed_at": timestamp(),
	}, "evidence_id", "basis", "source", "source_kind", "location", "observed_at")
	assuranceOwner := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "owner_id": uuid(), "name": str(), "kind": str(),
	}, "evidence_id", "basis", "owner_id", "name", "kind")
	assuranceProfile := object(map[string]*Schema{
		"evidence_id": str(), "name": str(), "version": {Type: "integer"}, "spec_digest": str(),
	}, "evidence_id", "name", "version", "spec_digest")
	assuranceApproval := object(map[string]*Schema{
		"evidence_id": str(), "request_id": str(), "intent_digest": str(), "requester": str(), "required_approvals": {Type: "integer"},
	}, "evidence_id", "request_id", "intent_digest", "requester", "required_approvals")
	assuranceIssuance := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "issued_by_trstctl": {Type: "boolean"}, "source": str(), "ca": str(),
		"external_ca_id": str(), "issued_at": timestamp(), "key_origin": str(),
		"profile": ref("AssuranceProfile"), "approval": ref("AssuranceApproval"),
	}, "evidence_id", "basis", "issued_by_trstctl", "source", "ca")
	assuranceDeployment := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "identity_id": uuid(), "destination": str(), "connector": str(),
		"target": str(), "status": str(), "reason": str(), "rollback_ref": str(), "at": timestamp(),
	}, "evidence_id", "basis", "destination", "connector", "target", "status", "at")
	assuranceVerification := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(),
		"vantage": {Type: "string", Enum: []string{"local", "relay", "agent", "connector"}},
		"agent":   str(), "endpoint": str(), "address": str(), "target": str(),
		"outcome":              {Type: "string", Enum: []string{"verified", "verify_failed", "mismatch", "unreachable"}},
		"expected_fingerprint": str(), "served_fingerprint": str(), "mismatch": str(),
		"checked_sans": {Type: "boolean"}, "checked_chain": {Type: "boolean"},
		"transcript_digest": str(), "signer_fingerprint": str(), "at": timestamp(),
	}, "evidence_id", "basis", "vantage", "outcome", "expected_fingerprint", "checked_sans", "checked_chain", "at")
	assuranceExternalObservation := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "observer": str(), "vantage": str(), "endpoint": str(),
		"reachable":          {Type: "boolean"},
		"health":             {Type: "string", Enum: []string{"healthy", "degraded", "unhealthy", "unknown"}},
		"served_fingerprint": str(), "expected_fingerprint": str(),
		"verdict": {Type: "string", Enum: []string{"match", "mismatch", "unreachable", "unexpected"}},
		"at":      timestamp(),
	}, "evidence_id", "basis", "observer", "endpoint", "reachable", "health", "verdict", "at")
	assuranceLink := object(map[string]*Schema{
		"certificate_id": uuid(), "fingerprint": str(), "status": str(), "not_after": timestamp(),
	}, "certificate_id", "fingerprint", "status")
	assuranceRenewalRun := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "identity_id": uuid(),
		"role":   {Type: "string", Enum: []string{"predecessor", "successor"}},
		"status": str(), "trigger": str(), "predecessor_fingerprint": str(), "successor_fingerprint": str(),
		"started_at": timestamp(), "completed_at": timestamp(),
	}, "evidence_id", "basis", "identity_id", "role", "status", "trigger", "predecessor_fingerprint", "successor_fingerprint", "started_at")
	assuranceRenewals := object(map[string]*Schema{
		"predecessor": ref("AssuranceLink"),
		"successors":  {Type: "array", Items: ref("AssuranceLink")},
		"runs":        {Type: "array", Items: ref("AssuranceRenewalRun")},
	}, "successors", "runs")
	assuranceRevocation := object(map[string]*Schema{
		"evidence_id": str(), "basis": basis(), "revoked_at": timestamp(), "reason": str(),
	}, "evidence_id", "basis", "revoked_at", "reason")
	assuranceAuditReference := object(map[string]*Schema{
		"sequence": {Type: "integer"}, "event_id": str(), "type": str(), "at": timestamp(), "hash": str(),
	}, "sequence", "event_id", "type", "at", "hash")
	assuranceRecord := object(map[string]*Schema{
		"format": {Type: "string", Enum: []string{"trstctl.credential-assurance-record/v1"}}, "tenant_id": uuid(), "generated_at": timestamp(),
		"credential":            ref("AssuranceCredential"),
		"discovery":             {Type: "array", Items: ref("AssuranceDiscovery")},
		"owner":                 {OneOf: []*Schema{ref("AssuranceOwner"), {Type: "null"}}, Description: "null when the certificate has no recorded owner"},
		"issuance":              ref("AssuranceIssuance"),
		"deployments":           {Type: "array", Items: ref("AssuranceDeployment")},
		"verifications":         {Type: "array", Items: ref("AssuranceVerification")},
		"external_observations": {Type: "array", Items: ref("AssuranceExternalObservation")},
		"renewals":              ref("AssuranceRenewals"),
		"revocation":            {OneOf: []*Schema{ref("AssuranceRevocation"), {Type: "null"}}, Description: "null while the certificate is not revoked"},
		"audit":                 {Type: "array", Items: ref("AssuranceAuditReference")},
		"ordered_rollouts": {Type: "array", Description: "The runs of ordered rollouts that this certificate is part of, newest first.", Items: object(map[string]*Schema{
			"evidence_id": str(), "basis": basis(), "run_id": str(), "rollout": str(), "as": {Type: "string", Enum: []string{"new", "old"}},
			"step": str(), "status": str(), "started_at": timestamp(), "ended_at": timestamp(), "key_copies": {Type: "integer"},
		}, "evidence_id", "basis", "run_id", "as", "step", "status", "started_at")},
		"independently_observed": stageList(), "recorded_only": stageList(), "absent": stageList(),
		"truncated": {Type: "array", Items: str()},
	}, "format", "tenant_id", "generated_at", "credential", "discovery", "issuance", "deployments", "verifications", "external_observations", "renewals", "audit", "independently_observed", "recorded_only", "absent", "truncated")
	assuranceRecord.signedAsIs = true
	certificateAssuranceRecord := object(map[string]*Schema{
		"record":        ref("AssuranceRecord"),
		"signed_record": {Type: "string", Description: "Compact JWS over the record's exact bytes under the trstctl.audit-evidence/credential-assurance-record/v1 artifact domain; verify it with the audit JWK set you pinned"},
		"record_sha256": str(),
		"public_jwks":   {Type: "object", Description: "The signer's public JWK set, for convenience; an offline verifier pins its own copy"},
		"rendering":     {Type: "string", Description: "Markdown rendering of the signed record"},
		"requester":     {Type: "string", Description: "Who asked for the issuance that was approved, for a reader; it repeats record.issuance.approval.requester outside the signed record"},
	}, "record", "signed_record", "record_sha256", "public_jwks", "rendering")
	observerRequest := object(map[string]*Schema{
		"name":           {Type: "string", Description: "letters, digits, spaces, dots, dashes or underscores; unique in the tenant"},
		"events_url":     {Type: "string", Description: "https URL without credentials that receives rotation and rollback events; omit to receive none"},
		"credential_ref": {Type: "string", Description: "secret:// reference to the tenant secret whose value signs each event (HMAC-SHA256, X-Trstctl-Signature); omit to send unsigned"},
		"enabled":        {Type: "boolean", Description: "default true"},
	}, "name")
	observer := object(map[string]*Schema{
		"id": uuid(), "name": str(), "events_url": str(), "credential_ref": str(), "enabled": {Type: "boolean"},
		"created_at": timestamp(), "updated_at": timestamp(),
	}, "id", "name", "events_url", "credential_ref", "enabled", "created_at", "updated_at")
	observationRequest := object(map[string]*Schema{
		"observer_id":        uuid(),
		"endpoint":           {Type: "string", Description: "host:port as the observer dialed it"},
		"vantage":            {Type: "string", Description: "where the observer stood, for example a region or site"},
		"observed_at":        timestamp(),
		"reachable":          {Type: "boolean"},
		"health":             {Type: "string", Enum: []string{"healthy", "degraded", "unhealthy", "unknown"}},
		"served_fingerprint": {Type: "string", Description: "lowercase hex SHA-256 of the served leaf's DER; empty when unreachable"},
		"chain_fingerprints": {Type: "array", Items: str()},
		"detail":             str(),
	}, "observer_id", "endpoint", "observed_at", "reachable")
	observation := object(map[string]*Schema{
		"id": uuid(), "observer_id": uuid(), "observer_name": str(), "endpoint": str(), "vantage": str(),
		"observed_at": timestamp(), "reachable": {Type: "boolean"},
		"health":             {Type: "string", Enum: []string{"healthy", "degraded", "unhealthy", "unknown"}},
		"served_fingerprint": str(), "chain_fingerprints": {Type: "array", Items: str()}, "detail": str(),
		"expected_fingerprint": {Type: "string", Description: "what trstctl expected the endpoint to serve when the observation arrived; empty when nothing it verifies names the endpoint"},
		"verdict":              {Type: "string", Enum: []string{"match", "mismatch", "unreachable", "unexpected"}},
		"recorded_at":          timestamp(),
	}, "id", "observer_id", "observer_name", "endpoint", "vantage", "observed_at", "reachable", "health", "served_fingerprint", "chain_fingerprints", "detail", "expected_fingerprint", "verdict", "recorded_at")
	incidentExecutionReq := object(map[string]*Schema{
		"identity_id": uuid(), "reason": str(), "replacement_name": str(),
		"connector": str(), "target": str(), "delivery_rollback_ref": str(),
	}, "identity_id")
	remediationPlaybook := object(map[string]*Schema{
		"id": str(), "name": str(), "action": str(), "status": str(), "capability": str(),
		"summary": str(), "external_effect": str(),
		"required_inputs":  {Type: "array", Items: str()},
		"evidence_sources": {Type: "array", Items: str()},
	}, "id", "name", "action", "status", "capability", "summary", "external_effect", "required_inputs", "evidence_sources")
	remediationPlaybookCatalog := object(map[string]*Schema{
		"capability": str(), "status": str(), "generated_at": timestamp(),
		"items": {Type: "array", Items: ref("RemediationPlaybook")},
	}, "capability", "status", "generated_at", "items")
	remediationPlaybookRunReq := object(map[string]*Schema{
		"target_identity_id": uuid(), "inventory_id": str(), "reason": str(),
		"connector":                    {Type: "string", Description: "nhi-right-size uses least-privilege by default; another connector requires connectors:write. credential-rotate uses the original identity's deployment connector"},
		"target":                       {Type: "string", Description: "nhi-right-size always uses the current finding ref or inventory id; a supplied target must match it. credential-rotate uses the original identity's deployment target"},
		"replacement_name":             str(),
		"remove_scopes":                {Type: "array", Items: str()},
		"recommended_scopes":           {Type: "array", Items: str()},
		"rollback_ref":                 str(),
		"revocation_reason":            {Type: "string", Description: "RFC 5280 reason the identity-revoke (default unspecified) and credential-rotate (default superseded) playbooks revoke with; keyCompromise goes through the identity transition"},
		"verification_timeout_seconds": {Type: "integer", Description: "credential-rotate: how long the run waits for the replacement's signed, verified delivery before it keeps the original valid and raises a finding (300 to 604800, default 3600)"},
	})
	remediationPlaybookRun := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "playbook_id": str(),
		"target_identity_id": str(), "inventory_id": str(),
		"status": str(), "phase": str(), "action": str(), "reason": str(),
		"connector": str(), "target": str(), "outbox_id": {Type: "integer"},
		"connector_delivery_id": uuid(), "scope_delta": {Type: "object"},
		"evidence_refs": {Type: "array", Items: str()}, "rollback_refs": {Type: "array", Items: str()},
		"idempotency_key": str(), "created_by": str(), "created_at": timestamp(), "updated_at": timestamp(),
		"connector_delivery": ref("ConnectorDelivery"),
	}, "id", "tenant_id", "playbook_id", "status", "phase", "action", "scope_delta", "evidence_refs", "rollback_refs", "created_at", "updated_at")
	ownerRemediationSummary := object(map[string]*Schema{
		"total": {Type: "integer"}, "open": {Type: "integer"}, "accepted": {Type: "integer"},
		"critical": {Type: "integer"}, "high": {Type: "integer"}, "medium": {Type: "integer"}, "low": {Type: "integer"},
	}, "total", "open", "accepted", "critical", "high", "medium", "low")
	ownerRemediationAction := object(map[string]*Schema{
		"id": str(), "owner_id": uuid(), "owner_name": str(), "owner_email": str(),
		"inventory_id": str(), "target_identity_id": str(), "display_name": str(),
		"kind": str(), "source": str(), "playbook_id": str(), "action": str(), "status": str(),
		"severity":   {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"risk_score": {Type: "integer"}, "connector": str(), "target": str(), "reason": str(),
		"recommendation": str(), "remove_scopes": {Type: "array", Items: str()},
		"recommended_scopes": {Type: "array", Items: str()}, "evidence_refs": {Type: "array", Items: str()},
		"rollback_ref": str(), "remediation_run_id": uuid(), "connector_delivery_id": uuid(),
	}, "id", "owner_id", "owner_name", "inventory_id", "display_name", "kind", "source", "playbook_id", "action", "status", "severity", "risk_score", "connector", "target", "reason", "recommendation", "remove_scopes", "recommended_scopes", "evidence_refs", "rollback_ref")
	ownerRemediationQueue := object(map[string]*Schema{
		"capability": str(), "status": str(), "generated_at": timestamp(),
		"summary":       ref("OwnerRemediationSummary"),
		"items":         {Type: "array", Items: ref("OwnerRemediationAction")},
		"evidence_refs": {Type: "array", Items: str()},
	}, "capability", "status", "generated_at", "summary", "items", "evidence_refs")
	ownerRemediationAcceptReq := object(map[string]*Schema{
		"reason": str(), "connector": {Type: "string", Description: "Optional; when supplied, must equal the current owner action connector."}, "target": {Type: "string", Description: "Optional; when supplied, must equal the current finding target. The recorded run always uses the finding target."},
		"remove_scopes":      {Type: "array", Items: str()},
		"recommended_scopes": {Type: "array", Items: str()},
		"rollback_ref":       str(),
	})
	ownerRemediationRun := object(map[string]*Schema{
		"capability":      str(),
		"status":          str(),
		"action":          ref("OwnerRemediationAction"),
		"remediation_run": ref("RemediationPlaybookRun"),
	}, "capability", "status", "action", "remediation_run")
	// Legacy D6 rows retain open operator gates. H3 rows use the same response
	// shape, but their verdicts come only from H2's signed trust/live receipts and
	// the exact predecessor-revocation receipt.
	fleetHealthGate := object(map[string]*Schema{
		"name": str(), "status": str(),
	}, "name", "status")
	fleetBatch := object(map[string]*Schema{
		"index": {Type: "integer"}, "status": {Type: "string", Enum: servedstatus.FleetBatch.Values()},
		"identity_ids":             {Type: "array", Items: uuid()},
		"replacement_identity_ids": {Type: "array", Items: uuid()},
		"health_gate":              str(),
	}, "index", "status", "identity_ids", "replacement_identity_ids")
	fleetReissuanceReq := object(map[string]*Schema{
		"issuer_id": uuid(), "replacement_authority_id": uuid(),
		"mode":   {Type: "string", Enum: []string{"live", "game_day"}},
		"reason": str(), "cohorts": {Type: "array", Items: ref("MigrationRunStartWave")},
		"rollback_ref":                  str(),
		"group_by":                      {Type: "string", Enum: []string{groupByHost, groupByOwner}, Description: "for an own CA without cohorts: propose one group for each host or owner"},
		"first_identity_ids":            {Type: "array", Items: uuid(), Description: "for an own CA without cohorts: the services of the first group; one service when left out"},
		"confirm_groups":                {Type: "boolean", Description: "for an own CA without cohorts: hold every proposed group after the first until a person resumes the run"},
		"trust_anchor_path":             {Type: "string", Description: "for an own CA: where a host that does not trust the new root yet writes it"},
		"accept_untrusted_hosts_reason": {Type: "string", Description: "for an own CA: why the run starts although a listed host does not trust the new root; without it such a run is refused"},
		"sites_after":                   {Type: "string", Description: "for a preview: list sites after this one, as next_sites_after answered"},
		"unmovable_after":               {Type: "string", Description: "for a preview: list certificates that cannot move after this one"},
		"trusting_after":                {Type: "string", Description: "for a preview: list hosts that trust the CA after this one"},
	}, "issuer_id", "replacement_authority_id", "mode")
	fleetCAReferenceSchema := object(map[string]*Schema{"id": uuid(), "name": str(), "status": str()}, "id", "name", "status")
	fleetSiteSchema := object(map[string]*Schema{
		"identity_id": uuid(), "name": str(), "owner_id": uuid(), "owner_name": str(), "agent_id": uuid(), "host_name": str(),
		"service": str(), "serial": str(), "ca_name": str(), "movable": {Type: "boolean"}, "reason": str(),
	}, "identity_id", "name", "service", "serial", "ca_name", "movable")
	fleetUnmovableSchema := object(map[string]*Schema{
		"certificate_id": uuid(), "names": {Type: "array", Items: str()}, "serial": str(), "ca_name": str(), "where": str(), "action": str(),
	}, "certificate_id", "names", "serial", "ca_name", "action")
	fleetRunSiteSchema := object(map[string]*Schema{
		"identity_id": uuid(), "name": str(), "service": str(), "group": str(),
		"state": {Type: "string", Enum: []string{fleetSiteWaiting, fleetSiteMoving, fleetSiteMoved, fleetSiteFailed,
			fleetSiteGoingBack, fleetSiteTakenBack, fleetSiteRestored, fleetSiteRevoked}},
		"moved_at": timestamp(), "taken_back_at": timestamp(), "revoked_at": timestamp(),
		"can_take_back": {Type: "boolean"}, "cannot_take_back": str(),
	}, "identity_id", "name", "service", "group", "state", "can_take_back")
	fleetReissuancePreview := object(map[string]*Schema{
		"capability": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"blockers":                  {Type: "array", Items: str()},
		"exact_trust_store_ids":     {Type: "array", Items: str()},
		"exact_trust_hosts":         {Type: "array", Items: str()},
		"candidate_trust_store_ids": {Type: "array", Items: str()},
		"candidate_trust_hosts":     {Type: "array", Items: str()},
		"affected_identity_ids":     {Type: "array", Items: uuid()},
		"outside_calls":             {Type: "array", Items: str()},
		"signer_calls":              {Type: "integer"},
		"durable_writes":            {Type: "array", Items: str()},
		"compromised_ca":            fleetCAReferenceSchema,
		"authorities_below":         {Type: "array", Items: fleetCAReferenceSchema},
		"sites":                     {Type: "array", Items: fleetSiteSchema},
		"unmovable_certificates":    {Type: "array", Items: fleetUnmovableSchema},
		"trusting_hosts":            {Type: "array", Items: str()},
		"host_trust": {Type: "array", Description: "Each host whose inventory shows the old CA or the new root, and whether it trusts the new root.", Items: object(map[string]*Schema{
			"agent_id": uuid(), "host_name": str(), "holds_new_root": {Type: "boolean"},
			"path":    {Type: "string", Description: "The file that holds the old CA, on a host that does not trust the new root."},
			"command": {Type: "string", Description: "The command that adds the new root, saved as new-root.pem on that host."},
		}, "agent_id", "host_name", "holds_new_root")},
		"new_root_pem": {Type: "string", Description: "The new CA's root certificate, to add to a host by hand."},
		"cohorts":      {Type: "array", Items: ref("MigrationRunStartWave")},
		"counts": object(map[string]*Schema{
			"certificates": {Type: "integer"}, "sites": {Type: "integer"}, "movable_sites": {Type: "integer"},
			"hosts": {Type: "integer"}, "trusting_hosts": {Type: "integer"}, "unmovable_certificates": {Type: "integer"},
		}, "certificates", "sites", "movable_sites", "hosts", "trusting_hosts", "unmovable_certificates"),
		"sites_per_run":             {Type: "integer", Description: "how many services one run carries"},
		"sites_left_for_later_runs": {Type: "integer"},
		"next_sites_after":          str(), "next_unmovable_after": str(), "next_trusting_after": str(),
	}, "capability", "ready", "effect_free", "blockers", "exact_trust_store_ids", "exact_trust_hosts", "affected_identity_ids", "outside_calls", "signer_calls", "durable_writes")
	fleetReissuanceActionReq := object(map[string]*Schema{
		"reason": str(), "rollback_ref": str(),
	})
	fleetReissuanceTakeBackReq := object(map[string]*Schema{
		"reason": str(), "rollback_ref": str(),
		"identity_ids": {Type: "array", Items: uuid(), Description: "the services to take back; or name a group"},
		"group":        {Type: "string", Description: "take back every moved service of this group"},
	})
	serviceNowTicketReq := object(map[string]*Schema{
		"instance_url":           str(),
		"table":                  {Type: "string", Enum: []string{"incident", "change_request", "sc_task"}},
		"token_ref":              str(),
		"short_description":      str(),
		"description":            str(),
		"category":               str(),
		"urgency":                str(),
		"impact":                 str(),
		"correlation_id":         str(),
		"allow_private_endpoint": {Type: "boolean"},
		"certificate_id":         {Type: "string", Description: "the certificate the ticket is about; the console shows the ticket there"},
		"incident_id":            {Type: "string", Description: "the incident the ticket is about"},
	}, "instance_url", "token_ref", "short_description")
	serviceNowTicketCloseReq := object(map[string]*Schema{
		"close_notes": {Type: "string", Description: "What to write on the ticket when it is resolved. The instance, table and credential are those the ticket was opened with."},
	}, "close_notes")
	responseIntegrationDestinationReq := object(map[string]*Schema{
		"id":                     str(),
		"provider":               {Type: "string", Enum: []string{"splunk", "jira", "slack", "servicenow"}},
		"endpoint_url":           str(),
		"instance_url":           str(),
		"token_ref":              str(),
		"project_key":            str(),
		"issue_type":             str(),
		"table":                  {Type: "string", Enum: []string{"incident", "change_request", "sc_task"}},
		"channel":                str(),
		"allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs":   {Type: "array", Items: str()},
	}, "provider")
	responseIntegrationDispatchReq := object(map[string]*Schema{
		"certificate_id":     {Type: "string", Description: "the certificate the dispatch is about; its tickets show there"},
		"incident_id":        str(),
		"remediation_run_id": str(),
		"title":              str(),
		"summary":            str(),
		"severity":           {Type: "string", Enum: []string{"low", "informational", "warning", "critical"}},
		"correlation_id":     str(),
		"evidence_refs":      {Type: "array", Items: str()},
		"destinations":       {Type: "array", Items: ref("ResponseIntegrationDestinationRequest")},
	}, "title", "destinations")
	responseIntegrationQueuedDestination := object(map[string]*Schema{
		"id":              str(),
		"provider":        str(),
		"destination":     str(),
		"status":          str(),
		"outbox_id":       {Type: "integer"},
		"idempotency_key": str(),
		"ticket_id":       {Type: "string", Description: "the ticket a ServiceNow or Jira destination opens; close it by this ID"},
	}, "id", "provider", "destination", "status", "outbox_id", "idempotency_key")
	responseIntegrationDispatch := object(map[string]*Schema{
		"id":              str(),
		"tenant_id":       uuid(),
		"status":          str(),
		"idempotency_key": str(),
		"created_at":      timestamp(),
		"destinations":    {Type: "array", Items: ref("ResponseIntegrationQueuedDestination")},
	}, "id", "tenant_id", "status", "idempotency_key", "created_at", "destinations")
	role := object(map[string]*Schema{
		"name": str(), "permissions": {Type: "array", Items: str()},
		"description": str(), "custom": {Type: "boolean", Description: "true for a role the tenant defined"},
		"holders": {Type: "integer", Description: "For a custom role: how many members hold it now."},
	}, "name", "permissions")
	tenantCustomRoleRequest := object(map[string]*Schema{
		"reason":      {Type: "string", Description: "Why, where a second person decides a change that lets the holders of the role decide requests or administer."},
		"description": {Type: "string", Description: "at most 512 characters"},
		"permissions": {Type: "array", Items: str(), Description: "one or more permissions you hold, from the custom role vocabulary"},
	}, "permissions")
	oidcTenantMapping := object(map[string]*Schema{
		"subject": str(), "claim": str(), "group": str(), "tenant_id": uuid(),
		"roles": {Type: "array", Items: str()},
	}, "tenant_id")
	oidcMappingStatus := object(map[string]*Schema{
		"enabled": {Type: "boolean"}, "tenant_claim": str(), "groups_claim": str(),
		"claim_is_tenant": {Type: "boolean"}, "default_roles": {Type: "array", Items: str()},
		"default_tenant": uuid(), "allow_default_tenant": {Type: "boolean"},
		"tenant_mappings": {Type: "array", Items: ref("OIDCTenantMapping")},
	}, "enabled", "claim_is_tenant", "allow_default_tenant", "tenant_mappings")
	scimMemberBinding := object(map[string]*Schema{
		"user_name": str(), "external_id": str(),
		"subject_attribute": {Type: "string", Enum: []string{"userName", "externalId"}},
	}, "user_name", "subject_attribute")
	member := object(map[string]*Schema{
		"tenant_id": uuid(), "subject": str(), "display_name": str(), "email": str(),
		"roles": {Type: "array", Items: str()}, "source": str(), "scim_identity": scimMemberBinding,
		"status":     {Type: "string", Enum: []string{"active", "offboarded"}},
		"created_at": timestamp(), "updated_at": timestamp(), "offboarded_at": timestamp(),
		"offboarded_by": str(), "offboard_reason": str(),
		"last_sign_in_at": {Type: "string", Format: "date-time", Description: "the member's last recorded browser sign-in (M1-L2): recorded " +
			"per client network, at most once an hour plus doubling counts; absent when none is recorded (the list only)"},
		"last_sign_in_network": {Type: "string", Description: "the client network (/24 or /64) of that sign-in (M1-L2)"},
		"last_sign_in_seeded": {Type: "boolean", Description: "the last sign-in was read once from the browser session store when usage began, " +
			"not observed from a network (M1-L4)"},
	}, "tenant_id", "subject", "roles", "source", "status", "created_at", "updated_at")
	memberReq := object(map[string]*Schema{
		"display_name": str(), "email": str(), "roles": {Type: "array", Items: str()}, "source": str(),
		"scim_identity": {Type: "object", Description: "Required when source is scim: an operator-verified binding whose selected userName or externalId exactly equals the member subject; SCIM cannot adopt a local member itself.",
			Properties: scimMemberBinding.Properties, Required: scimMemberBinding.Required},
		"reason": {Type: "string", Description: "Why the roles change. Required where a second person decides the grant of a role that decides requests or administers."},
	}, "roles")
	memberProfileReq := object(map[string]*Schema{
		"display_name": str(), "email": {Type: "string", Description: "one plain mail address, or empty to remove it"},
	}, "display_name", "email")
	ssoPerson := object(map[string]*Schema{
		"subject": str(), "display_name": str(), "email": str(),
		"method":             {Type: "string", Description: "How the person signed in: oidc, saml, ldap, kerberos or ntlm."},
		"roles":              {Type: "array", Items: str(), Description: "The roles of the last sign-in."},
		"roles_from":         {Type: "string", Enum: []string{"group_rule", "member_record"}, Description: "Whether the roles came from a group rule or from a member record."},
		"first_signed_in_at": timestamp(), "last_signed_in_at": timestamp(),
		"has_open_session":  {Type: "boolean", Description: "Whether the person has a browser session that is still open."},
		"access_removed":    {Type: "boolean", Description: "Whether an administrator removed the person's access; they then hold no roles when they sign in again."},
		"provider_asked_at": {Type: "string", Format: "date-time", Description: "When the identity provider or directory was last asked about the person. Absent for somebody nobody has asked about."},
		"provider_answer":   {Type: "string", Enum: []string{"yes", "refused", "expired", "silent", "not_possible"}, Description: "What it said: yes; refused (deleted, switched off, session ended or no access); expired (the sign-in there reached its own end); silent (no answer, which is not a no); not_possible (it cannot be asked)."},
		"provider_detail":   {Type: "string", Description: "A sentence about an answer that is not yes."},
	}, "subject", "display_name", "email", "method", "roles", "roles_from", "first_signed_in_at", "last_signed_in_at", "has_open_session", "access_removed")
	ssoSessionsEnded := object(map[string]*Schema{"subject": str()}, "subject")
	offboardMemberReq := object(map[string]*Schema{"reason": str()})
	offboardMemberResp := object(map[string]*Schema{
		"member": ref("Member"), "revoked_token_count": {Type: "integer"}, "rotation_evidence": str(),
		"ended": object(map[string]*Schema{
			"pam_sessions":         {Type: "integer", Description: "Open privileged sessions this call ended."},
			"ssh_certificates":     {Type: "integer", Description: "Unexpired SSH user certificates this call added to the key revocation list."},
			"ssh_reach":            ref("SSHRevocationReach"),
			"approval_requests":    {Type: "integer", Description: "Waiting or approved-but-unused requests this call withdrew."},
			"emergency_responders": {Type: "integer", Description: "Emergency responder entries this call removed."},
			"secret_projects":      {Type: "integer", Description: "Memberships of secrets projects this call ended."},
			"certificate_requests": {Type: "array", Description: "The person's open certificate requests, which this call canceled.", Items: object(map[string]*Schema{"id": str(), "subject": str()}, "id", "subject")},
		}, "pam_sessions", "ssh_certificates", "approval_requests", "emergency_responders", "secret_projects"),
	}, "member", "revoked_token_count", "rotation_evidence", "ended")
	apiTokenEndsSoon := &Schema{Type: "boolean", Description: "Replace the token now: it ends within 14 days, or a quarter of its life if that is shorter. False for a token that was made for less than a week. The answer to a request that uses such a token carries its end in the Trstctl-Token-Expires header."}
	apiToken := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "subject": str(), "minted_by": str(), "made_on_host_by": {Type: "string", Description: "The operating-system user who ran the host command that made the token; empty for a token made any other way."}, "made_on_host": {Type: "string", Description: "The host name where that command ran."}, "origin": {Type: "string", Enum: []string{"api", "host_cli"}, Description: "Where the token was minted: api (the served API) or host_cli (trstctl token create on the deployment host, or a token minted by one)."}, "scopes": {Type: "array", Items: str()},
		"effective_scopes": {Type: "array", Items: str(), Description: "What of the scopes the key can use now; present only when the roles of its person give less, or the key rests."},
		"rests_because":    {Type: "string", Enum: []string{"sign_in_too_old", "access_ended", "change_pending"}, Description: "Why the key can do nothing now. sign_in_too_old: its person's last sign-in is older than the rule allows, and the key works again after the next one. access_ended: its person's access ended. change_pending: a change to its person's roles is not finished."},
		"authority_id":     {Type: "string", Description: "The one certificate authority that the token may issue from. Empty for a token without a limit."}, "profile_name": {Type: "string", Description: "The one certificate rule that the token issues under: a request that names no rule gets this one, and a request that names another is refused. Empty for a token without a limit."},
		"expires_at": timestamp(), "created_at": timestamp(), "revoked_at": timestamp(),
		"ends_soon":  apiTokenEndsSoon,
		"revoked_by": str(), "revocation_reason": str(),
		"assistant": {Type: "boolean", Description: "A key for an AI assistant: the assistant interface accepts it and nothing else does."}, "owner_id": {Type: "string", Format: "uuid", Description: "The owner record of the team or person that answers for an assistant key. Empty when the key names none; minted_by is who made it."},
	}, "id", "tenant_id", "subject", "minted_by", "scopes", "created_at", "ends_soon")
	apiTokenCreateReq := object(map[string]*Schema{
		"subject": str(), "scopes": {Type: "array", Items: str()}, "expires_at": timestamp(),
		"authority_id": {Type: "string", Description: "Limit the token to this certificate authority. Needs profile_name, and the scopes must be exactly certs:issue."},
		"profile_name": {Type: "string", Description: "Limit the token to issue under this certificate rule. Needs authority_id, and the scopes must be exactly certs:issue."},
		"assistant":    {Type: "boolean", Description: "Make a key for an AI assistant. Only the assistant interface accepts it: it reads no secret, key or token, decides no approval and changes nothing by itself. subject names the assistant and is recorded as assistant:<subject>. Without expires_at it lasts 90 days."},
		"owner_id":     {Type: "string", Format: "uuid", Description: "With assistant: the owner record of the team or person that answers for the key."},
	}, "subject", "scopes")
	apiTokenCreateResp := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "subject": str(), "minted_by": str(), "made_on_host_by": str(), "made_on_host": str(), "origin": {Type: "string", Enum: []string{"api", "host_cli"}}, "scopes": {Type: "array", Items: str()},
		"authority_id": str(), "profile_name": str(), "assistant": {Type: "boolean"}, "owner_id": uuid(),
		"expires_at": timestamp(), "ends_soon": apiTokenEndsSoon, "created_at": timestamp(), "token": str(),
	}, "id", "tenant_id", "subject", "minted_by", "scopes", "created_at", "ends_soon", "token")
	apiTokenRevokeReq := object(map[string]*Schema{"reason": str()})
	honeyToken := object(map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"native"}}, "name": str(), "placement": str(), "state": {Type: "string", Enum: []string{"active", "triggered", "revoked"}},
		"created_at": timestamp(), "triggered_at": timestamp(), "trigger_method": str(), "trigger_path": str(), "revoked_at": timestamp(),
	}, "id", "kind", "name", "placement", "state", "created_at")
	honeyTokenCreateReq := object(map[string]*Schema{"name": str(), "placement": str()}, "name", "placement")
	// Q6: a stored application secret registered as a decoy.
	decoySecret := object(map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"secret"}}, "name": str(), "placement": str(),
		"secret_name": str(), "state": {Type: "string", Enum: []string{"active", "triggered", "revoked"}},
		"created_at": timestamp(), "triggered_at": timestamp(), "trigger_method": str(), "trigger_path": str(),
		"trigger_subject": {Type: "string", Description: "the first principal that read the decoy's value"},
		"revoked_at":      timestamp(),
		"readers":         {Type: "integer", Description: "Q6-L1: how many distinct principals read the decoy's value; each alerts once, however often it reads"},
		"reads":           {Type: "integer", Description: "Q6-L1: how many value reads those principals made in all"},
		"last_read_at":    {Type: "string", Format: "date-time", Description: "Q6-L1: when the decoy's value was last read"},
	}, "id", "kind", "name", "placement", "secret_name", "state", "created_at")
	// Q6: a decoy PostgreSQL login minted by a tenant's dynamic-secret provider.
	databaseDecoyFields := map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"database"}}, "name": str(), "placement": str(),
		"db_provider_id": str(), "db_lease_id": str(),
		"db_role":    {Type: "string", Description: "the login role; its own database is the role name followed by _db"},
		"state":      {Type: "string", Enum: []string{"active", "triggered", "revoked"}},
		"created_at": timestamp(), "triggered_at": timestamp(), "trigger_method": str(), "trigger_path": str(),
		"revoked_at":       timestamp(),
		"watch_gap_since":  {Type: "string", Format: "date-time", Description: "Q6-L10: since when the watcher has not been able to read this decoy; absent while it is watched"},
		"watch_gap_reason": {Type: "string", Description: "Q6-L10: why the watcher cannot read this decoy"},
	}
	databaseDecoy := object(databaseDecoyFields, "id", "kind", "name", "placement", "db_provider_id", "db_lease_id", "db_role", "state", "created_at")
	// Q6-O1: a decoy SSH key a host agent planted; each opening program is a reader.
	decoyFile := object(map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"file"}}, "name": str(), "placement": str(),
		"file_host":            {Type: "string", Description: "the host: the planting agent's certificate name"},
		"file_path":            {Type: "string", Description: "the decoy file's absolute path on that host"},
		"file_key_fingerprint": {Type: "string", Description: "the SHA-256 fingerprint of the decoy key's public half"},
		"state":                {Type: "string", Enum: []string{"active", "triggered", "revoked"}},
		"created_at":           timestamp(), "triggered_at": timestamp(),
		"trigger_method":  {Type: "string", Description: "how the first open was seen: its pid when known and the watcher (fanotify or inotify)"},
		"trigger_path":    str(),
		"trigger_subject": {Type: "string", Description: "the first program that opened the file, with its host"},
		"revoked_at":      timestamp(),
		"readers":         {Type: "integer", Description: "how many distinct programs opened the file; each alerts once"},
		"reads":           {Type: "integer", Description: "how many opens those programs made in all"},
		"last_read_at":    {Type: "string", Format: "date-time", Description: "when the file was last opened"},
	}, "id", "kind", "name", "placement", "file_host", "file_path", "file_key_fingerprint", "state", "created_at")
	// Q6-O2: a Kubernetes service account token decoy; its cluster's audit
	// events name each reader.
	kubernetesDecoyFields := map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"kubernetes"}}, "name": str(), "placement": str(),
		"k8s_cluster":         {Type: "string", Description: "the cluster, as its audit webhook's URL names it"},
		"k8s_namespace":       str(),
		"k8s_service_account": {Type: "string", Description: "the decoy service account; bound to nothing"},
		"k8s_secret":          {Type: "string", Description: "the Secret holding the service account's token"},
		"state":               {Type: "string", Enum: []string{"active", "triggered", "revoked"}},
		"created_at":          timestamp(), "triggered_at": timestamp(),
		"trigger_method":  {Type: "string", Description: "the first read or use: token Secret read or token used, the verb and the response code"},
		"trigger_path":    {Type: "string", Description: "the first read or use's request URI"},
		"trigger_subject": {Type: "string", Description: "the first reader: the principal that read the Secret, or the client that used the token, with its address"},
		"revoked_at":      timestamp(),
		"readers":         {Type: "integer", Description: "how many distinct readers read the Secret or used the token; each alerts once"},
		"reads":           {Type: "integer", Description: "how many reads and uses they made in all"},
		"last_read_at":    {Type: "string", Format: "date-time", Description: "when the decoy was last read or used"},
	}
	kubernetesDecoy := object(kubernetesDecoyFields, "id", "kind", "name", "placement", "k8s_cluster", "k8s_namespace", "k8s_service_account", "k8s_secret", "state", "created_at")
	kubernetesDecoyRegistrationFields := map[string]*Schema{
		"manifest":     {Type: "string", Description: "the ServiceAccount and token Secret to apply (kubectl apply -f -); nothing in it says decoy"},
		"audit_policy": {Type: "string", Description: "the audit policy rules the cluster needs, ahead of any rule that drops these requests"},
	}
	for k, v := range kubernetesDecoyFields {
		kubernetesDecoyRegistrationFields[k] = v
	}
	kubernetesDecoyRegistration := object(kubernetesDecoyRegistrationFields, "id", "kind", "name", "placement", "k8s_cluster", "k8s_namespace", "k8s_service_account", "k8s_secret", "state", "created_at", "manifest", "audit_policy")
	kubernetesDecoyRegisterReq := object(map[string]*Schema{
		"cluster":         {Type: "string", Description: "a name for the cluster, used again at the end of its audit webhook's URL"},
		"namespace":       str(),
		"service_account": {Type: "string", Description: "the decoy service account's name; make it look like one a thief would want"},
		"secret_name":     {Type: "string", Description: "the token Secret's name (default: the service account's name followed by -token)"},
		"name":            str(), "placement": str(),
	}, "cluster", "namespace", "service_account", "name", "placement")
	kubernetesAuditEventList := &Schema{Type: "object", Description: "an audit.k8s.io/v1 EventList, as the API server's audit webhook sends it; only items' stage, verb, user, sourceIPs, userAgent, objectRef, requestURI and responseStatus are read",
		Properties: map[string]*Schema{"items": {Type: "array", Items: &Schema{Type: "object"}}}, Required: []string{"items"}}
	kubernetesAuditReport := object(map[string]*Schema{
		"events":   {Type: "integer", Description: "events in the batch"},
		"matched":  {Type: "integer", Description: "events that read a decoy's Secret or used its token"},
		"recorded": {Type: "integer", Description: "matched events recorded against their decoy"},
	}, "events", "matched", "recorded")
	databaseDecoyCreateRespFields := map[string]*Schema{
		"database": str(),
		"dsn":      {Type: "string", Description: "the decoy login's connection string, revealed once"},
	}
	for k, v := range databaseDecoyFields {
		databaseDecoyCreateRespFields[k] = v
	}
	databaseDecoyCreateResp := object(databaseDecoyCreateRespFields, "id", "kind", "name", "placement", "db_provider_id", "db_lease_id", "db_role", "state", "created_at", "database", "dsn")
	databaseDecoyCreateReq := object(map[string]*Schema{
		"provider": {Type: "string", Description: "a PostgreSQL dynamic-secret provider whose allowed roles include decoy"},
		"name":     str(), "placement": str(),
		"ttl_seconds": {Type: "integer", Description: "the decoy login's lifetime, within the provider's maximum"},
	}, "provider", "name", "placement", "ttl_seconds")
	decoySecretRegisterReq := object(map[string]*Schema{
		"secret_name": {Type: "string", Description: "an existing application secret, written through the normal create path"},
		"name":        str(), "placement": str(),
	}, "secret_name", "name", "placement")
	honeyTokenCreateResp := object(map[string]*Schema{
		"id": uuid(), "kind": str(), "name": str(), "placement": str(), "state": str(), "created_at": timestamp(), "token": str(),
	}, "id", "kind", "name", "placement", "state", "created_at", "token")
	awsHoneyTrailRead := object(map[string]*Schema{
		"objects": {Type: "integer", Description: "log files read in the retained window (four days)"},
		"records": {Type: "integer"}, "uses": {Type: "integer", Description: "decoy-key records found in them"},
		"refused":        {Type: "integer", Description: "files recorded unread: larger than the bound, or not a CloudTrail log file"},
		"last_object_at": timestamp(),
	}, "objects", "records", "uses", "refused")
	awsHoneyAccount := object(map[string]*Schema{
		"id": str(), "account_id": str(), "regions": {Type: "array", Items: str()},
		"max_ttl_seconds": {Type: "integer"}, "poll_interval_seconds": {Type: "integer"},
		"trail": {Type: "object", Description: "N4: the CloudTrail trail whose S3 log files the account's decoys are also looked for in — every account of an organization trail, and data events when the trail logs them. accounts empty means every account the bucket holds; read is on the catalog only.",
			Properties: map[string]*Schema{"bucket": str(), "organization_id": str(), "accounts": {Type: "array", Items: str()}, "read": awsHoneyTrailRead},
			Required:   []string{"bucket", "accounts"}},
	}, "id", "account_id", "regions", "max_ttl_seconds", "poll_interval_seconds")
	awsHoneyAccountCatalog := object(map[string]*Schema{
		"accounts": {Type: "array", Items: ref("AWSHoneyAccount")}, "detection_scope": str(),
	}, "accounts", "detection_scope")
	awsHoneyToken := object(map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"aws"}}, "name": str(), "placement": str(),
		"state":      {Type: "string", Enum: []string{"active", "triggered", "retiring", "retirement_failed", "revoked", "failed"}},
		"created_at": timestamp(), "triggered_at": timestamp(), "trigger_method": str(), "trigger_path": str(),
		"aws_account_config_id": str(), "aws_account_id": str(), "aws_access_key_id": str(),
		"aws_lease_id": str(), "aws_regions": {Type: "array", Items: str()},
		"aws_poll_interval_seconds": {Type: "integer"},
		"alarm_generation":          {Type: "integer"},
	}, "id", "kind", "name", "placement", "state", "created_at", "aws_account_config_id", "aws_account_id", "aws_access_key_id", "aws_lease_id", "aws_regions", "aws_poll_interval_seconds")
	awsHoneyTokenCreateReq := object(map[string]*Schema{
		"account_id": str(), "name": str(), "placement": str(), "ttl_seconds": {Type: "integer"},
		"preview_fingerprint": {Type: "string", Description: "Optional request/caller/account fingerprint from the effect-free AWSHoneyTokenPreview; when supplied, a changed review is rejected before IAM effects."},
	}, "account_id", "name", "placement", "ttl_seconds")
	awsHoneyTokenPreview := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "effect_free": {Type: "boolean"}, "remote_authority_checked": {Type: "boolean"},
		"account_attachment_id": str(), "aws_account_id": str(), "name": str(), "placement": str(),
		"ttl_seconds": {Type: "integer"}, "regions": {Type: "array", Items: str()},
		"iam_actions": {Type: "array", Items: str()}, "detection_scope": str(),
		"recovery": str(), "verification": str(), "preview_fingerprint": str(),
	}, "ready", "effect_free", "remote_authority_checked", "account_attachment_id", "aws_account_id", "name", "placement", "ttl_seconds", "regions", "iam_actions", "detection_scope", "recovery", "verification", "preview_fingerprint")
	awsHoneyTokenCreateResp := object(map[string]*Schema{
		"id": uuid(), "kind": str(), "name": str(), "placement": str(), "state": str(),
		"created_at": timestamp(), "aws_account_config_id": str(), "aws_account_id": str(),
		"aws_access_key_id": str(), "aws_lease_id": str(), "aws_regions": {Type: "array", Items: str()},
		"aws_poll_interval_seconds": {Type: "integer"}, "access_key_id": str(),
		"alarm_generation":  {Type: "integer"},
		"secret_access_key": {Type: "string", Description: "Reveal once; a secret AWS IAM decoy value, never present on metadata reads or in the event log."},
	}, "id", "kind", "name", "placement", "state", "created_at", "aws_account_config_id", "aws_account_id", "aws_access_key_id", "aws_lease_id", "aws_regions", "aws_poll_interval_seconds", "access_key_id", "secret_access_key")
	awsHoneyScan := object(map[string]*Schema{
		"honey_id": uuid(), "region": str(), "cycle": {Type: "integer"}, "page": {Type: "integer"},
		"window_start": timestamp(), "window_end": timestamp(), "watermark": timestamp(),
		"last_success_at": timestamp(), "gap_since": timestamp(),
		"delivery_status": str(), "delivery_attempts": {Type: "integer"}, "delivery_error": str(),
	}, "honey_id", "region", "cycle", "page", "watermark")
	awsHoneyUse := object(map[string]*Schema{
		"event_id": str(), "region": str(), "event_source": str(), "event_name": str(),
		"source_ip_address": str(), "user_agent": str(), "error_code": str(),
		"event_time": timestamp(), "detected_at": timestamp(),
		"account_id":           {Type: "string", Description: "the account whose credentials made the call (the decoy's own); empty on uses recorded before N4"},
		"recipient_account_id": {Type: "string", Description: "the account whose trail logged the event: the decoy's own, or another whose resource the key reached; empty on uses recorded before N4"},
		"event_category":       {Type: "string", Description: "CloudTrail's Management or Data; LookupEvents finds Management only; empty on uses recorded before N4"},
		"found_in":             {Type: "string", Enum: []string{"lookup", "trail"}, Description: "lookup: LookupEvents in the decoy's own account; trail: a trail's log file (N4)"},
	}, "event_id", "region", "event_source", "event_name", "source_ip_address", "user_agent", "event_time", "detected_at", "found_in")
	awsHoneyTokenDetail := object(map[string]*Schema{
		"id": uuid(), "kind": str(), "name": str(), "placement": str(), "state": str(),
		"created_at": timestamp(), "triggered_at": timestamp(), "trigger_method": str(), "trigger_path": str(),
		"aws_account_config_id": str(), "aws_account_id": str(), "aws_access_key_id": str(),
		"aws_lease_id": str(), "aws_regions": {Type: "array", Items: str()},
		"aws_poll_interval_seconds": {Type: "integer"},
		"alarm_generation":          {Type: "integer"},
		"lease":                     ref("DynamicLease"), "monitoring": {Type: "array", Items: ref("AWSHoneyScan")},
		"uses": {Type: "array", Items: ref("AWSHoneyUse")},
	}, "id", "kind", "name", "placement", "state", "created_at", "lease", "monitoring", "uses")
	ephemeralAPIKeyReq := object(map[string]*Schema{
		"subject": {Type: "string", Description: "Must equal the authenticated subject. A service identity authenticates as itself before minting its own key."}, "scopes": {Type: "array", Items: str()}, "ttl_seconds": {Type: "integer"},
		"preview_fingerprint": {Type: "string", Description: "Optional server-keyed fingerprint returned by EphemeralAPIKeyPreview. When supplied, issuance fails closed if subject, scopes, caller, tenant, or lifetime changed."},
	}, "subject", "scopes", "ttl_seconds")
	ephemeralAPIKeyPreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"subject": str(), "scopes": {Type: "array", Items: str()},
		"requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"},
		"minimum_ttl_seconds": {Type: "integer"}, "maximum_ttl_seconds": {Type: "integer"},
		"required_permission": str(), "request_fingerprint": str(),
		"blockers": {Type: "array", Items: str()}, "preview_writes": {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()}, "execute_writes": {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()}, "recovery_steps": {Type: "array", Items: str()},
		"verification_steps": {Type: "array", Items: str()}, "cli_argv": {Type: "array", Items: str()},
		"token_data_handling": str(), "native_secret_store_needed": {Type: "boolean"},
	}, "capability", "operation", "ready", "effect_free", "subject", "scopes", "requested_ttl_seconds",
		"effective_ttl_seconds", "minimum_ttl_seconds", "maximum_ttl_seconds", "required_permission",
		"request_fingerprint", "blockers", "preview_writes", "preview_external_effects", "execute_writes",
		"execute_external_effects", "recovery_steps", "verification_steps", "cli_argv", "token_data_handling",
		"native_secret_store_needed")
	ephemeralAPIKey := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "subject": str(), "scopes": {Type: "array", Items: str()},
		"expires_at": timestamp(), "created_at": timestamp(), "token": str(),
	}, "id", "tenant_id", "subject", "scopes", "expires_at", "created_at", "token")

	auditEvent := object(map[string]*Schema{
		"sequence": {Type: "integer"}, "id": str(), "type": str(),
		"tenant_id": uuid(), "time": timestamp(), "actor": auditActor(), "data": {Type: "object"}, "hash": str(),
	}, "sequence", "type", "tenant_id", "time")
	auditReadableEvent := object(map[string]*Schema{
		"sequence": {Type: "integer", Description: "Tenant-local sequence of the exact immutable event."},
		"id":       str(), "actor": auditActor(), "data": {Type: "object"},
		"sensitive_erased": {Type: "boolean", Description: "Current independent custody verifies erasure; no readable actor or data is returned."},
	}, "sequence", "id")
	auditArchivedPrefix := object(map[string]*Schema{
		"record_count": {Type: "integer", Description: "Tenant-local records retired from the served audit view into signed offline archives."},
		"chain_head":   str(),
	}, "record_count", "chain_head")
	auditAbout := object(map[string]*Schema{
		"asked":              {Type: "string", Description: "What was asked about."},
		"matched":            {Type: "string", Description: "What it turned out to be: name, identity, certificate, serial or fingerprint; none when nothing by that text is known."},
		"rule":               {Type: "string", Description: "The rule that selects a record."},
		"name":               {Type: "string", Description: "The text records are matched on when a name was asked."},
		"identifiers":        {Type: "array", Items: str(), Description: "The identity IDs, certificate IDs, fingerprints, serials and target IDs the text resolved to, sorted. Listed up to 100; a larger set is stated by identifier_count and identifiers_digest."},
		"identifier_count":   {Type: "integer"},
		"owner_records":      {Type: "array", Items: uuid(), Description: "The owner records that the site's identities had, present and former. Only records about those owner records themselves are selected for them."},
		"identifiers_digest": {Type: "string", Description: "SHA-256 of the sorted identifiers, one per line."},
		"cut":                {Type: "array", Items: str(), Description: "Kinds of object (identities, certificates, targets) of which more exist than the selection resolves; the oldest are left out."},
		"note":               {Type: "string", Description: "What a reader needs to know in words: nothing found, or what was left out."},
	}, "asked", "matched", "rule", "identifier_count", "identifiers_digest")
	auditEventList := object(map[string]*Schema{
		"about":           ref("AuditAbout"),
		"events":          {Type: "array", Items: ref("AuditEvent")},
		"readable_events": {Type: "array", Items: ref("AuditReadableEvent"), Description: "Authorized readable details matched by event sequence and ID. They are separate from the immutable signed records."},
		"count":           {Type: "integer"},
		"archived_prefix": ref("AuditArchivedPrefix"),
		"prev_hash":       {Type: "string", Description: "The chain head the events' hashes continue from: the tenant's full-chain head before the first event for an unbroken run selected without a content filter, else the archived prefix's head."},
	}, "events")
	auditTimestampInfo := object(map[string]*Schema{
		"version": {Type: "integer"}, "policy": str(), "hash_algorithm": str(),
		"hashed_message": {Type: "string", Format: "byte"}, "serial_number": {Type: "integer"},
		"gen_time": timestamp(),
	}, "version", "policy", "hash_algorithm", "hashed_message", "serial_number", "gen_time")
	auditTimestampToken := object(map[string]*Schema{
		"info": ref("AuditTimestampInfo"), "signature": {Type: "string", Format: "byte"},
		"tsa_cert": {Type: "string", Format: "byte"}, "der": {Type: "string", Format: "byte"},
	}, "info", "signature", "tsa_cert", "der")
	auditAnchorKind := str()
	auditAnchorKind.Enum = []string{"", "rfc3161"}
	auditAnchor := object(map[string]*Schema{
		"kind": auditAnchorKind, "chain_head": str(), "anchored_at": timestamp(),
		"token": ref("AuditTimestampToken"), "detail": str(),
	}, "kind", "chain_head", "anchored_at")
	auditAnchorInclusion := object(map[string]*Schema{
		"record_sequence": {Type: "integer", Description: "The audit.anchored record this proof is for."},
		"leaf_index":      {Type: "integer"},
		"path":            {Type: "array", Items: str(), Description: "RFC 6962 audit path, hex SHA-256 nodes."},
	}, "record_sequence", "leaf_index", "path")
	auditAnchorConsistency := object(map[string]*Schema{
		"from_size": {Type: "integer"},
		"path":      {Type: "array", Items: str(), Description: "RFC 6962 consistency proof, hex SHA-256 nodes."},
	}, "from_size", "path")
	auditAnchorLogProof := object(map[string]*Schema{
		"signed_head": {Type: "string", Description: "Compact JWS (audit export key, artifact trstctl.audit-evidence/audit-anchor-log/v1) over tenant_id, tree_size, root_hash and issued_at; keep it to check a later export."},
		"inclusions":  {Type: "array", Items: ref("AuditAnchorInclusion")},
		"consistency": ref("AuditAnchorConsistency"),
	}, "signed_head", "inclusions")
	auditBundle := object(map[string]*Schema{
		"schema_version": {Type: "integer", Description: "1, or 2 when anchor_log or validation is present."},
		"format":         {Type: "string", Enum: []string{"jws"}},
		"bundle":         str(), // a compact JWS whose payload is the signed evidence bundle
		"chain_head":     str(),
		"anchor":         ref("AuditAnchor"),
		"anchor_log":     ref("AuditAnchorLogProof"),
		"validation":     ref("AuditValidation"),
	}, "schema_version", "format", "bundle", "chain_head", "anchor")
	auditVerificationKey := object(map[string]*Schema{
		"kty": str(), "kid": str(), "n": str(), "e": str(),
	}, "kty", "kid", "n", "e")
	auditVerificationKeySet := object(map[string]*Schema{
		"keys": {Type: "array", Items: auditVerificationKey},
	}, "keys")
	auditFeedRequest := object(map[string]*Schema{
		"name":         str(),
		"provider":     {Type: "string", Enum: []string{"splunk-hec", "sentinel", "syslog", "elastic"}},
		"endpoint_url": str(), "token_ref": str(),
		"interval_seconds": {Type: "integer", Description: "60 to 86400 (one day)."}, "batch_size": {Type: "integer"},
		"enabled": {Type: "boolean"}, "allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs": {Type: "array", Items: str()},
		"reason":               {Type: "string", Description: "Why a feed that is on changes, where a second person decides that: every change except its name and a shorter interval."},
		"auth_scheme": {Type: "string", Enum: []string{"api_key", "basic", "bearer"},
			Description: "elastic only (P5-L4): present token_ref's credential as an API key (default), with basic auth (the credential is user:password) or as a bearer token"},
		"client_cert_ref": {Type: "string",
			Description: "syslog only (P5-L2): an operator-approved env:NAME reference to the PEM certificate chain and key presented to a receiver that requires RFC 5425 mutual TLS"},
	}, "name", "provider", "endpoint_url", "token_ref", "interval_seconds", "batch_size", "enabled")
	auditFeed := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(),
		"provider":     {Type: "string", Enum: []string{"splunk-hec", "sentinel", "syslog", "elastic"}},
		"endpoint_url": str(), "token_ref": str(),
		"interval_seconds": {Type: "integer"}, "batch_size": {Type: "integer"},
		"enabled": {Type: "boolean"}, "allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs": {Type: "array", Items: str()},
		"auth_scheme":          {Type: "string", Enum: []string{"api_key", "basic", "bearer"}},
		"client_cert_ref":      str(),
		"status":               {Type: "string", Enum: []string{"not_started", "queued", "delivering", "retrying", "delivered", "failed"}},
		"last_batch_id":        uuid(), "last_batch_start_sequence": {Type: "integer"},
		"last_queued_sequence": {Type: "integer"}, "last_delivered_sequence": {Type: "integer"},
		"last_batch_record_count": {Type: "integer"}, "lag_records": {Type: "integer"},
		"attempts": {Type: "integer"}, "last_error_code": str(), "collector_request_id": str(),
		"next_run_at": timestamp(), "next_attempt_at": timestamp(), "last_attempt_at": timestamp(),
		"last_delivered_at": timestamp(), "updated_at": timestamp(),
	}, "id", "tenant_id", "name", "provider", "endpoint_url", "token_ref", "interval_seconds",
		"batch_size", "enabled", "allow_private_endpoint", "private_egress_cidrs", "status",
		"last_batch_start_sequence", "last_queued_sequence", "last_delivered_sequence",
		"last_batch_record_count", "lag_records", "attempts", "next_run_at", "updated_at")
	auditFeedPreview := object(map[string]*Schema{
		"capability":                 str(),
		"ready":                      {Type: "boolean"},
		"effect_free":                {Type: "boolean"},
		"feed_id":                    uuid(),
		"endpoint_host":              str(),
		"existing_configuration":     {Type: "boolean"},
		"current_updated_at":         timestamp(),
		"request_fingerprint":        str(),
		"required_permission":        str(),
		"normalized_request":         ref("AuditFeedRequest"),
		"prerequisites":              {Type: "array", Items: str()},
		"preview_writes":             {Type: "array", Items: str()},
		"preview_external_effects":   {Type: "array", Items: str()},
		"execution_writes":           {Type: "array", Items: str()},
		"execution_external_effects": {Type: "array", Items: str()},
		"verification_steps":         {Type: "array", Items: str()},
		"recovery_steps":             {Type: "array", Items: str()},
		"warnings":                   {Type: "array", Items: str()},
		"guidance":                   str(),
	}, "capability", "ready", "effect_free", "feed_id", "endpoint_host", "existing_configuration",
		"request_fingerprint", "required_permission", "normalized_request", "prerequisites",
		"preview_writes", "preview_external_effects", "execution_writes", "execution_external_effects",
		"verification_steps", "recovery_steps", "warnings", "guidance")
	auditFeedList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("AuditFeed")},
		"count": {Type: "integer"},
	}, "items")
	custodyOriginCounts := object(map[string]*Schema{
		"requester": {Type: "integer"}, "host_agent": {Type: "integer"},
		"device": {Type: "integer"}, "control_plane": {Type: "integer"}, "signer": {Type: "integer"},
		"appliance": {Type: "integer"},
	}, "requester", "host_agent", "device", "control_plane", "signer")
	custodyStorageCounts := object(map[string]*Schema{
		"sealed_store": {Type: "integer"}, "kubernetes_secret": {Type: "integer"}, "appliance": {Type: "integer"},
		"locked_memory": {Type: "integer"}, "file": {Type: "integer"}, "os_store": {Type: "integer"},
		"pkcs11": {Type: "integer"}, "device_bound": {Type: "integer"}, "service": {Type: "integer"},
	}, "locked_memory", "file", "os_store", "pkcs11", "device_bound", "service")
	custodyExportabilityCounts := object(map[string]*Schema{
		"exportable": {Type: "integer"}, "non_exportable": {Type: "integer"},
	}, "exportable", "non_exportable")
	unrecordedCustodyCertificate := object(map[string]*Schema{
		"id": uuid(), "fingerprint": str(), "subject": str(),
		"missing_fields": {Type: "array", Items: str()},
	}, "id", "fingerprint", "subject", "missing_fields")
	certificateCustodySummary := object(map[string]*Schema{
		"total": {Type: "integer"}, "recorded": {Type: "integer"}, "unrecorded": {Type: "integer"},
		"origins": ref("CustodyOriginCounts"), "storage": ref("CustodyStorageCounts"),
		"exportability":           ref("CustodyExportabilityCounts"),
		"unrecorded_certificates": {Type: "array", Items: ref("UnrecordedCustodyCertificate")},
	}, "total", "recorded", "unrecorded", "origins", "storage", "exportability", "unrecorded_certificates")
	complianceEvidencePack := object(map[string]*Schema{
		"format":           str(),
		"framework":        {Type: "string", Enum: complianceFrameworkValues()},
		"signed_export":    {Type: "object"},
		"public_key_der":   {Type: "string", Format: "byte"},
		"custody":          ref("CertificateCustodySummary"),
		"adcs":             ref("ADCSComplianceEvidence"),
		"crypto_readiness": ref("CryptoReadiness"),
	}, "format", "framework", "signed_export", "public_key_der", "custody", "adcs", "crypto_readiness")
	complianceReportScheduleReq := object(map[string]*Schema{
		"framework":        {Type: "string", Enum: complianceFrameworkValues()},
		"name":             str(),
		"report_type":      {Type: "string", Enum: complianceReportTypes},
		"interval_seconds": {Type: "integer"},
		"enabled":          {Type: "boolean"},
		"delivery":         {Type: "string", Enum: []string{"audit_export"}},
		"recipient_ref":    str(),
		"dispatch":         ref("ComplianceReportDispatch"),
	}, "framework", "name", "report_type", "interval_seconds")
	complianceReportTicket := object(map[string]*Schema{
		"provider": {Type: "string", Enum: []string{"servicenow"}}, "instance_url": str(),
		"table":     {Type: "string", Enum: []string{"incident", "change_request", "sc_task"}},
		"token_ref": str(),
	}, "provider", "instance_url", "token_ref")
	complianceReportDispatch := object(map[string]*Schema{
		"channels": {Type: "array", Items: str(), MaxItems: 8},
		"ticket":   ref("ComplianceReportTicket"),
	})
	complianceReportRunDispatch := object(map[string]*Schema{
		"schedule_name": str(), "channels": {Type: "array", Items: str()},
		"ticket": ref("ComplianceReportTicket"), "ticket_skipped": str(),
	}, "schedule_name")
	complianceReportSchedulePreview := object(map[string]*Schema{
		"capability":               str(),
		"operation":                str(),
		"ready":                    {Type: "boolean"},
		"effect_free":              {Type: "boolean"},
		"request_fingerprint":      str(),
		"required_permission":      str(),
		"normalized_request":       ref("ComplianceReportScheduleRequest"),
		"blockers":                 {Type: "array", Items: str()},
		"warnings":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"secret_data_handling":     str(),
	}, "capability", "operation", "ready", "effect_free", "request_fingerprint", "required_permission", "normalized_request", "blockers", "warnings", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "secret_data_handling")
	complianceReportSchedule := object(map[string]*Schema{
		"id":               uuid(),
		"tenant_id":        uuid(),
		"framework":        {Type: "string", Enum: complianceFrameworkValues()},
		"name":             str(),
		"report_type":      {Type: "string", Enum: complianceReportTypes},
		"interval_seconds": {Type: "integer"},
		"enabled":          {Type: "boolean"},
		"delivery":         {Type: "string", Enum: []string{"audit_export"}},
		"recipient_ref":    str(),
		"dispatch":         ref("ComplianceReportDispatch"),
		"next_run_at":      timestamp(),
		"created_at":       timestamp(),
		"updated_at":       timestamp(),
	}, "id", "tenant_id", "framework", "name", "report_type", "interval_seconds", "enabled", "delivery", "next_run_at", "created_at", "updated_at")
	// A206: a person's legal hold on a run's report, and the hold request.
	// A208: the hold on the report's object in the bucket, and archive holds.
	archiveStorageHold := object(map[string]*Schema{
		"id": uuid(), "detail": str(),
		"status": {Type: "string", Enum: []string{"pending", "applied", "release_pending", "released", "failed"}},
	}, "id", "status")
	complianceReportLegalHold := object(map[string]*Schema{
		"reason": str(), "by": str(), "at": timestamp(), "storage": archiveStorageHold,
	}, "reason", "by", "at")
	archiveLegalHold := object(map[string]*Schema{
		"id": uuid(), "object": str(), "reason": str(), "report_run_id": uuid(), "placed_by": str(), "placed_at": timestamp(),
		"status":        {Type: "string", Enum: []string{"pending", "applied", "release_pending", "released", "failed"}},
		"status_detail": str(), "applied_at": timestamp(), "released_at": timestamp(),
	}, "id", "object", "reason", "placed_by", "placed_at", "status")
	archiveLegalHoldRequest := object(map[string]*Schema{
		"object": {Type: "string", Description: "the archive object's name, under this tenant's prefix"},
		"reason": {Type: "string", Description: "why the object is held, 1 to 512 characters"},
	}, "object", "reason")
	complianceReportLegalHoldRequest := object(map[string]*Schema{
		"reason": {Type: "string", Description: "why the report is held, 1 to 512 characters"},
	}, "reason")
	complianceReportArtifactExpiredAt := &Schema{Type: "string", Format: "date-time",
		Description: "when the report retention removed the report; the download then answers 410"}
	complianceReportRemovalDeferredUntil := &Schema{Type: "string", Format: "date-time",
		Description: "until when the archive's S3 Object Lock keeps the report from the report retention"}
	complianceReportRemovalFailure := object(map[string]*Schema{
		"reason": {Type: "string", Enum: []string{"refused", "kept", "unconfirmed", "timeout", "failed"},
			Description: "why the last attempt failed: the archive refused the delete, acknowledged it but still has the report, could not be read to confirm the report is gone, did not answer in time, or failed otherwise"},
		"attempts":        {Type: "integer", Description: "attempts made so far"},
		"retrying":        {Type: "boolean", Description: "whether the removal is still retried"},
		"next_attempt_at": timestamp(),
	}, "reason", "attempts", "retrying")
	complianceReportRemovalFailure.Description = "why the report retention's queued removal of the report keeps failing; absent while it has not failed"
	complianceReportRun := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "schedule_id": uuid(),
		"due_at": timestamp(), "framework": str(), "report_type": str(),
		"status":           {Type: "string", Enum: []string{"queued", "retrying", "failed", "completed"}},
		"retry_generation": {Type: "integer"}, "attempt": {Type: "integer"},
		"next_attempt_at": timestamp(), "error_code": str(),
		"artifact_ref": str(), "artifact_digest": str(), "completed_at": timestamp(),
		"legal_hold": complianceReportLegalHold, "artifact_expired_at": complianceReportArtifactExpiredAt, "artifact_removal_deferred_until": complianceReportRemovalDeferredUntil,
		"artifact_removal_failure": complianceReportRemovalFailure,
		"dispatch":                 ref("ComplianceReportRunDispatch"),
		"event_sequence":           {Type: "integer"}, "created_at": timestamp(), "updated_at": timestamp(),
	}, "id", "tenant_id", "schedule_id", "due_at", "framework", "report_type", "status", "retry_generation", "attempt", "event_sequence", "created_at", "updated_at")
	scheduledComplianceArtifact := object(map[string]*Schema{
		"manifest": {Type: "object"}, "signature": {Type: "string", Format: "byte"},
		"public_key_der": {Type: "string", Format: "byte"},
	}, "manifest", "signature", "public_key_der")
	complianceInventorySummary := object(map[string]*Schema{
		"certificates":                    {Type: "integer"},
		"crypto_assets":                   {Type: "integer"},
		"crypto_assets_unknown_algorithm": {Type: "integer", Description: "Keys among crypto_assets whose algorithm could not be read."},
		"discovery_schedules":             {Type: "integer"},
		"report_schedules":                {Type: "integer"},
		"enabled_report_schedules":        {Type: "integer"},
		"frameworks_supported":            {Type: "integer"},
		"report_types_supported":          {Type: "integer"},
		"inventory_rows":                  {Type: "integer"},
	}, "certificates", "crypto_assets", "crypto_assets_unknown_algorithm", "discovery_schedules", "report_schedules", "enabled_report_schedules", "frameworks_supported", "report_types_supported", "inventory_rows")
	complianceInventoryReport := object(map[string]*Schema{
		"capability":    str(),
		"generated_at":  timestamp(),
		"summary":       ref("ComplianceInventorySummary"),
		"frameworks":    {Type: "array", Items: str()},
		"report_types":  {Type: "array", Items: str()},
		"routes":        {Type: "array", Items: str()},
		"evidence_refs": {Type: "array", Items: str()},
		"schedules":     {Type: "array", Items: ref("ComplianceReportSchedule")},
	}, "capability", "generated_at", "summary", "frameworks", "report_types", "routes", "evidence_refs", "schedules")
	nhiComplianceSummary := object(map[string]*Schema{
		"total_nhis":                  {Type: "integer"},
		"inventory_kinds":             {Type: "integer"},
		"frameworks_supported":        {Type: "integer"},
		"controls_mapped":             {Type: "integer"},
		"overprivileged_findings":     {Type: "integer"},
		"stale_findings":              {Type: "integer"},
		"static_credential_findings":  {Type: "integer"},
		"audit_evidence_refs":         {Type: "integer"},
		"operator_attestation_needed": {Type: "integer"},
	}, "total_nhis", "inventory_kinds", "frameworks_supported", "controls_mapped", "overprivileged_findings", "stale_findings", "static_credential_findings", "audit_evidence_refs", "operator_attestation_needed")
	nhiComplianceFramework := object(map[string]*Schema{
		"id":               {Type: "string", Enum: []string{"nist-800-53", "nist-csf-2.0", "pci-dss-4.0", "dora", "iso-27001", "fedramp", "cmmc-2.0", "eidas", "nis2"}},
		"name":             str(),
		"version":          str(),
		"mapping_status":   {Type: "string", Enum: []string{"served"}},
		"evidence_sources": {Type: "array", Items: str()},
	}, "id", "name", "version", "mapping_status", "evidence_sources")
	nhiComplianceControl := object(map[string]*Schema{
		"framework":       {Type: "string", Enum: []string{"nist-800-53", "nist-csf-2.0", "pci-dss-4.0", "dora", "iso-27001", "fedramp", "cmmc-2.0", "eidas", "nis2"}},
		"control_id":      str(),
		"title":           str(),
		"status":          {Type: "string", Enum: []string{"evidenced", "evidenced_with_operator_attestation"}},
		"evidence_refs":   {Type: "array", Items: str()},
		"posture_signals": {Type: "array", Items: str()},
		"finding_count":   {Type: "integer"},
		"residual":        str(),
	}, "framework", "control_id", "title", "status", "evidence_refs", "posture_signals", "finding_count")
	nhiComplianceReport := object(map[string]*Schema{
		"format":        str(),
		"capability":    str(),
		"generated_at":  timestamp(),
		"audit_ready":   {Type: "boolean"},
		"summary":       ref("NHIComplianceSummary"),
		"frameworks":    {Type: "array", Items: ref("NHIComplianceFramework")},
		"controls":      {Type: "array", Items: ref("NHIComplianceControl")},
		"report_types":  {Type: "array", Items: str()},
		"routes":        {Type: "array", Items: str()},
		"evidence_refs": {Type: "array", Items: str()},
		"residuals":     {Type: "array", Items: str()},
	}, "format", "capability", "generated_at", "audit_ready", "summary", "frameworks", "controls", "report_types", "routes", "evidence_refs", "residuals")
	auditArchiveSegment := object(map[string]*Schema{
		"id":                str(),
		"first_record":      {Type: "integer"},
		"last_record":       {Type: "integer"},
		"boundary_sequence": {Type: "integer"},
		"chain_head":        str(),
		"archived_at":       timestamp(),
	}, "id", "first_record", "last_record", "boundary_sequence", "chain_head", "archived_at")
	auditArchiveSegmentList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("AuditArchiveSegment")},
	}, "items")
	auditArchiveDownload := object(map[string]*Schema{
		"segment_id":   str(),
		"format":       {Type: "string", Enum: []string{"jws"}},
		"bundle":       str(),
		"sha256":       str(),
		"first_record": {Type: "integer"},
		"last_record":  {Type: "integer"},
		"prev_hash":    str(),
		"chain_head":   str(),
		"signer_jwks": {Type: "object", AdditionalProperties: &Schema{}, Description: "the earlier audit key's public JWK Set that " +
			"verified the segment, present when the audit key has rotated since it was archived (A234-L1); verify the segment offline with it"},
	}, "segment_id", "format", "bundle", "sha256", "first_record", "last_record", "prev_hash", "chain_head")
	eventProtectionReq := object(map[string]*Schema{
		"registration_identity": str(),
		"retention":             str(),
	}, "registration_identity", "retention")
	eventProtectionStatus := object(map[string]*Schema{
		"state":                  {Type: "string", Enum: []string{"not_enabled", "preparing", "active"}},
		"registration_identity":  str(),
		"custody_configured":     {Type: "boolean"},
		"operation_id":           str(),
		"retention":              str(),
		"requested_at":           timestamp(),
		"activated_at":           timestamp(),
		"legacy_events_readable": {Type: "boolean"},
		"audit_retention_floor":  {Type: "string", Description: "The operator's audit retention floor: an offboarded tenant's key is kept at least this long after the offboard (Go duration; 0s when off)."},
		"next_step":              str(),
	}, "state", "registration_identity", "custody_configured", "legacy_events_readable", "audit_retention_floor", "next_step")
	eventProtectionPlan := object(map[string]*Schema{
		"capability":               str(),
		"operation":                str(),
		"ready":                    {Type: "boolean"},
		"effect_free":              {Type: "boolean"},
		"request_fingerprint":      str(),
		"required_permission":      str(),
		"normalized_request":       ref("EventProtectionRequest"),
		"operation_id":             str(),
		"custody_configured":       {Type: "boolean"},
		"blockers":                 {Type: "array", Items: str()},
		"warnings":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
	}, "capability", "operation", "ready", "effect_free", "request_fingerprint", "required_permission", "normalized_request",
		"operation_id", "custody_configured", "blockers", "warnings", "preview_writes", "preview_external_effects", "execute_writes",
		"execute_external_effects", "recovery_steps", "verification_steps")
	eventProtectionAccepted := object(map[string]*Schema{
		"operation_id":          str(),
		"registration_identity": str(),
		"retention":             str(),
		"state":                 str(),
	}, "operation_id", "registration_identity", "retention", "state")
	policyTryReq := object(map[string]*Schema{
		"module": str(),
		"days":   {Type: "integer", Description: "How far back to look. 30 when not given, at most 366."},
	}, "module")
	policyTry := object(map[string]*Schema{
		"module_sha256": str(), "from": timestamp(), "through": timestamp(),
		"evaluated": {Type: "integer"}, "now_refused": {Type: "integer"}, "now_allowed": {Type: "integer"},
		"incomplete":       {Type: "integer", Description: "Requests for which some fact was not recorded."},
		"not_evaluated":    {Type: "integer", Description: "Decisions recorded without their input, which no rule can read again."},
		"truncated":        {Type: "boolean"},
		"details_withheld": {Type: "boolean", Description: "Names, people and reasons are left out, because the caller lacks audit:read."},
		"changed": {Type: "array", Items: object(map[string]*Schema{
			"at": timestamp(), "action": str(), "actor": str(), "subject": str(), "names": {Type: "array", Items: str()},
			"was_allowed": {Type: "boolean"}, "would_allow": {Type: "boolean"}, "reason": str(),
			"missing": {Type: "array", Items: str()},
		}, "at", "action", "names", "was_allowed", "would_allow", "missing")},
	}, "module_sha256", "from", "through", "evaluated", "now_refused", "now_allowed", "incomplete", "not_evaluated", "truncated", "changed", "details_withheld")
	privacyErasureReq := object(map[string]*Schema{
		"subject":              str(),
		"reason":               str(),
		"reviewed_fingerprint": {Type: "string", Description: "request_fingerprint of the review this erasure was read from. Required by the erase route; the review echoes it in normalized_request."},
		"names":                {Type: "array", Items: str(), Description: "The names of the person that the erasure covers: account name, mail address, identity provider subject, former names. The review finds them and echoes them in normalized_request; send that list back. A review without it finds every name."},
	}, "subject")
	privacyPerson := object(map[string]*Schema{
		"names": {Type: "array", Items: object(map[string]*Schema{
			"value": str(), "kind": {Type: "string", Enum: []string{"account", "email", "display_name", "identity_provider_subject"}},
			"found_in": {Type: "array", Items: str()},
		}, "value", "kind", "found_in"), Description: "Every name the records give this person."},
		"shared": {Type: "array", Items: object(map[string]*Schema{
			"value": str(), "kind": str(), "held_by": {Type: "array", Items: str()},
		}, "value", "kind", "held_by"), Description: "Names of this person that somebody else has too. An erasure leaves them alone."},
	}, "names", "shared")
	privacySubjectErasurePreview := object(map[string]*Schema{
		"capability":               str(),
		"operation":                str(),
		"ready":                    {Type: "boolean"},
		"effect_free":              {Type: "boolean"},
		"request_fingerprint":      str(),
		"required_permission":      str(),
		"normalized_request":       ref("PrivacySubjectErasureRequest"),
		"person":                   privacyPerson,
		"subject_ref":              str(),
		"counts":                   {Type: "object", AdditionalProperties: &Schema{Type: "integer"}},
		"total_records":            {Type: "integer"},
		"archive_attestations":     {Type: "integer"},
		"active_legal_holds":       {Type: "integer"},
		"prerequisites":            {Type: "array", Items: str()},
		"blockers":                 {Type: "array", Items: str()},
		"warnings":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"secret_data_handling":     str(),
	}, "capability", "operation", "ready", "effect_free", "request_fingerprint", "required_permission",
		"normalized_request", "person", "subject_ref", "counts", "total_records", "archive_attestations", "active_legal_holds",
		"prerequisites", "blockers", "warnings", "preview_writes", "preview_external_effects", "execute_writes",
		"execute_external_effects", "recovery_steps", "verification_steps", "secret_data_handling")
	privacyErasureSelectors := object(map[string]*Schema{
		"owner_ids":                 {Type: "array", Items: uuid()},
		"identity_ids":              {Type: "array", Items: uuid()},
		"certificate_fingerprints":  {Type: "array", Items: str()},
		"ssh_key_ids":               {Type: "array", Items: uuid()},
		"attestation_ids":           {Type: "array", Items: uuid()},
		"agent_ids":                 {Type: "array", Items: uuid()},
		"agent_offboard_actor_ids":  {Type: "array", Items: uuid()},
		"agent_offboard_reason_ids": {Type: "array", Items: uuid()},
	})
	privacySubjectErasure := object(map[string]*Schema{
		"subject_ref":      str(),
		"requested_by_ref": str(),
		"reason":           str(),
		"selectors":        ref("PrivacyErasureSelectors"),
		"counts":           {Type: "object"},
		"erased_at":        timestamp(),
		"also_erased":      {Type: "array", Items: str(), Description: "References of the person's further names, erased with the first."},
	}, "subject_ref", "selectors", "counts", "erased_at")
	privacyRetentionCutoffs := object(map[string]*Schema{
		"owner_inactive_before":            timestamp(),
		"identity_terminal_before":         timestamp(),
		"certificate_terminal_before":      timestamp(),
		"ssh_stale_before":                 timestamp(),
		"access_terminal_before":           timestamp(),
		"approval_actor_before":            timestamp(),
		"profile_actor_before":             timestamp(),
		"attestation_evidence_before":      timestamp(),
		"agent_stale_before":               timestamp(),
		"third_party_scan_findings_before": timestamp(),
	}, "owner_inactive_before", "identity_terminal_before", "certificate_terminal_before", "ssh_stale_before", "access_terminal_before", "approval_actor_before", "profile_actor_before", "attestation_evidence_before", "agent_stale_before")
	privacyRetentionRun := object(map[string]*Schema{
		"run_id":           uuid(),
		"requested_by_ref": str(),
		"cutoffs":          ref("PrivacyRetentionCutoffs"),
		"counts":           {Type: "object"},
		"enforced_at":      timestamp(),
	}, "run_id", "cutoffs", "counts", "enforced_at")
	privacyRetentionPreview := object(map[string]*Schema{
		"capability":               str(),
		"operation":                str(),
		"ready":                    {Type: "boolean"},
		"effect_free":              {Type: "boolean"},
		"request_fingerprint":      str(),
		"required_permission":      str(),
		"reviewed_at":              timestamp(),
		"cutoffs":                  ref("PrivacyRetentionCutoffs"),
		"counts":                   {Type: "object", AdditionalProperties: &Schema{Type: "integer"}},
		"total_records":            {Type: "integer"},
		"prerequisites":            {Type: "array", Items: str()},
		"blockers":                 {Type: "array", Items: str()},
		"warnings":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"secret_data_handling":     str(),
	}, "capability", "operation", "ready", "effect_free", "request_fingerprint", "required_permission",
		"reviewed_at", "cutoffs", "counts", "total_records", "prerequisites", "blockers", "warnings",
		"preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects",
		"recovery_steps", "verification_steps", "secret_data_handling")
	privacyArchiveErasureReq := object(map[string]*Schema{
		"subject":       str(),
		"artifact_type": {Type: "string", Enum: []string{"backup", "signed_audit_archive"}},
		"artifact_uri":  str(),
		"action":        {Type: "string", Enum: []string{"deleted", "legal_hold", "cryptographic_shred"}},
		"reason":        str(),
		"evidence_refs": {Type: "array", Items: str()},
		"held_until":    timestamp(),
	}, "subject", "artifact_type", "action")
	privacyArchiveErasure := object(map[string]*Schema{
		"attestation_id":   uuid(),
		"subject_ref":      str(),
		"requested_by_ref": str(),
		"artifact_type":    {Type: "string", Enum: []string{"backup", "signed_audit_archive"}},
		"artifact_uri":     str(),
		"action":           {Type: "string", Enum: []string{"deleted", "legal_hold", "cryptographic_shred"}},
		"reason":           str(),
		"evidence_refs":    {Type: "array", Items: str()},
		"held_until":       timestamp(),
		"attested_at":      timestamp(),
	}, "attestation_id", "subject_ref", "artifact_type", "action", "evidence_refs", "attested_at")
	privacyCatalogEntry := object(map[string]*Schema{
		"id": str(), "location": str(), "category": str(), "purpose": str(),
		"retention_class": str(), "erasure": str(), "owner": str(),
	}, "id", "location", "category", "purpose", "retention_class", "erasure", "owner")
	privacyCatalog := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("PrivacyCatalogEntry")},
	}, "items")
	privacySubjectExportReq := object(map[string]*Schema{
		"subject": str(),
	}, "subject")
	objArray := func() *Schema { return &Schema{Type: "array", Items: &Schema{Type: "object"}} }
	privacySubjectExport := object(map[string]*Schema{
		"tenant_id":      str(),
		"subject":        str(),
		"subject_ref":    str(),
		"owners":         objArray(),
		"identities":     objArray(),
		"certificates":   objArray(),
		"ssh_keys":       objArray(),
		"attestations":   objArray(),
		"tenant_members": objArray(),
		"api_tokens":     objArray(),
		"approvals":      objArray(),
		"mentions":       {Type: "array", Items: object(map[string]*Schema{"table": str(), "rows": {Type: "integer"}}, "table", "rows"), Description: "Each other table with the number of its rows that name the person. The rows themselves are not returned."},
		"counts":         {Type: "object"},
		"truncated":      {Type: "array", Items: str(), Description: "Categories that held more than 1000 rows; only the first 1000 of each are returned."},
		"generated_at":   timestamp(),
		"person":         privacyPerson,
	}, "tenant_id", "subject", "subject_ref", "counts", "generated_at")
	attestation := object(map[string]*Schema{
		"id":          str(),
		"method":      str(),
		"subject":     str(),
		"selectors":   {Type: "array", Items: str()},
		"claims":      {Type: "object"},
		"verified_at": timestamp(),
	}, "id", "method", "subject", "selectors", "verified_at")
	attestedSVIDReq := object(map[string]*Schema{
		"method":         {Type: "string", Enum: []string{"aws_iid", "azure_imds", "gcp_iit", "github_oidc", "k8s_sat", "tpm"}},
		"payload_base64": str(),
		"public_key_pem": str(),
		"ttl_seconds":    {Type: "integer"},
	}, "method", "payload_base64", "public_key_pem")
	certificateSPIFFEID := &Schema{Type: "string", Format: "uri", Description: "Exact canonical SPIFFE URI read from this certificate, not the friendly attestation subject. Receiving services must verify the certificate chain, validity and revocation and authorize this entire ID. Omitted for pending issuance, missing/noncanonical retained certificate data or an older saved response; never infer an identity from the subject when absent."}
	attestedSVID := object(map[string]*Schema{
		"certificate_pem": str(),
		"spiffe_id":       certificateSPIFFEID,
		"credential_id":   str(),
		"subject":         str(),
		"not_after":       timestamp(),
		"attestation":     ref("Attestation"),
	}, "certificate_pem", "credential_id", "subject", "not_after", "attestation")
	attestedSVIDPreview := object(map[string]*Schema{
		"capability":                 str(),
		"ready":                      {Type: "boolean"},
		"effect_free":                {Type: "boolean"},
		"method":                     str(),
		"requester":                  str(),
		"trust_domain":               str(),
		"supported_methods":          {Type: "array", Items: str()},
		"requested_ttl_seconds":      {Type: "integer"},
		"effective_ttl_seconds":      {Type: "integer"},
		"default_ttl_seconds":        {Type: "integer"},
		"max_ttl_seconds":            {Type: "integer"},
		"ttl_defaulted":              {Type: "boolean"},
		"ttl_clamped":                {Type: "boolean"},
		"required_permission":        str(),
		"attestation_verification":   str(),
		"payload_sha256":             str(),
		"public_key_sha256":          str(),
		"preview_writes":             {Type: "array", Items: str()},
		"preview_external_effects":   {Type: "array", Items: str()},
		"preview_signer_calls":       {Type: "array", Items: str()},
		"execution_writes":           {Type: "array", Items: str()},
		"execution_external_effects": {Type: "array", Items: str()},
		"execution_signer_calls":     {Type: "array", Items: str()},
		"steps":                      {Type: "array", Items: str()},
		"blockers":                   {Type: "array", Items: str()},
		"recovery_steps":             {Type: "array", Items: str()},
		"data_handling":              {Type: "array", Items: str()},
	}, "capability", "ready", "effect_free", "method", "requester", "trust_domain", "supported_methods",
		"requested_ttl_seconds", "effective_ttl_seconds", "default_ttl_seconds", "max_ttl_seconds", "ttl_defaulted", "ttl_clamped",
		"required_permission", "attestation_verification", "payload_sha256", "public_key_sha256",
		"preview_writes", "preview_external_effects", "preview_signer_calls", "execution_writes", "execution_external_effects", "execution_signer_calls",
		"steps", "blockers", "recovery_steps", "data_handling")
	workloadAttesterTrustSourceReq := object(map[string]*Schema{
		"name":                     str(),
		"method":                   {Type: "string", Enum: []string{"aws_iid", "azure_imds", "gcp_iit", "github_oidc", "k8s_sat", "tpm"}},
		"issuer":                   str(),
		"audience":                 str(),
		"jwks":                     {Type: "object"},
		"root_certs_pem":           {Type: "array", Items: str()},
		"expected_nonce_base64":    str(),
		"enabled":                  {Type: "boolean"},
		"self_authenticating":      {Type: "boolean", Description: "For github_oidc, the verified token can authenticate attested issuance for this tenant."},
		"allowed_owners":           {Type: "array", Items: str(), Description: "Optional case-insensitive owner names for github_oidc. Requires an owner ID or repository ID pin."},
		"allowed_owner_ids":        {Type: "array", Items: str(), Description: "Canonical positive decimal GitHub repository_owner_id strings in this issuer's namespace. Supply both ID arrays when replacing a pinned source."},
		"allowed_accounts":         {Type: "array", Items: str(), Description: "Required for aws_iid, azure_imds and gcp_iit: the 12-digit AWS account IDs, Azure subscription IDs or Google Cloud project IDs this source serves. A proof from any other account is refused."},
		"allowed_namespaces":       {Type: "array", Items: str(), Description: "Optional for k8s_sat: the Kubernetes namespaces this source serves. A token from any other namespace is refused. Empty means any namespace of the cluster."},
		"allowed_service_accounts": {Type: "array", Items: str(), Description: "Optional for k8s_sat: the service accounts this source serves, as namespace/name. A token of any other account is refused. Empty means any account of the allowed namespaces."},
		"max_age_seconds":          {Type: "integer", Description: "Optional for aws_iid and azure_imds: how old, in seconds (60 to 31536000), the signed document may be. AWS measures from the instance launch time (pendingTime) and Azure from the document creation time. Omit or 0 for no age limit."},
		"allowed_repository_ids":   {Type: "array", Items: str(), Description: "Canonical positive decimal GitHub repository_id strings in this issuer's namespace. When both ID arrays are populated, both must match. An explicit empty array removes that condition on replacement."},
	}, "name", "method")
	workloadAttesterTrustSourceRotateReq := object(map[string]*Schema{
		"issuer":                str(),
		"audience":              str(),
		"jwks":                  {Type: "object"},
		"root_certs_pem":        {Type: "array", Items: str()},
		"expected_nonce_base64": str(),
		"reason":                str(),
	})
	workloadAttesterTrustSourceRevokeReq := object(map[string]*Schema{
		"reason": str(),
	})
	workloadAttesterTrustSource := object(map[string]*Schema{
		"id":                       uuid(),
		"tenant_id":                uuid(),
		"name":                     str(),
		"method":                   {Type: "string", Enum: []string{"aws_iid", "azure_imds", "gcp_iit", "github_oidc", "k8s_sat", "tpm"}},
		"issuer":                   str(),
		"audience":                 str(),
		"jwks":                     {Type: "object"},
		"root_certs_pem":           {Type: "array", Items: str()},
		"expected_nonce_base64":    str(),
		"self_authenticating":      {Type: "boolean", Description: "A84: the verified github_oidc token alone authenticates attested issuance for this tenant."},
		"allowed_owners":           {Type: "array", Items: str(), Description: "Lower-cased GitHub repository owner names checked alongside immutable pins."},
		"allowed_owner_ids":        {Type: "array", Items: str(), Description: "The GitHub owner ID pins configured for this issuer. Present in current reads; older replayed responses may omit it."},
		"allowed_repository_ids":   {Type: "array", Items: str(), Description: "The GitHub repository ID pins configured for this issuer. Present in current reads; older replayed responses may omit it."},
		"immutable_pin_required":   {Type: "boolean", Description: "This GitHub source needs an immutable pin to verify proofs. Present in current reads; older replayed responses may omit it."},
		"allowed_accounts":         {Type: "array", Items: str(), Description: "The AWS accounts, Azure subscriptions or Google Cloud projects a cloud source serves. Present in current reads; older replayed responses may omit it."},
		"allowed_namespaces":       {Type: "array", Items: str(), Description: "The Kubernetes namespaces a k8s_sat source serves; empty means any namespace of the cluster. Present in current reads; older replayed responses may omit it."},
		"allowed_service_accounts": {Type: "array", Items: str(), Description: "The service accounts a k8s_sat source serves, as namespace/name; empty means any account of the allowed namespaces."},
		"max_age_seconds":          {Type: "integer", Description: "The maximum document age in seconds for an aws_iid or azure_imds source; 0 means no age limit. Present in current reads; older replayed responses may omit it."},
		"account_binding_required": {Type: "boolean", Description: "This cloud source verifies no proof until an update names allowed_accounts (and, for gcp_iit, issuer and audience). Present in current reads; older replayed responses may omit it."},
		"enabled":                  {Type: "boolean", Description: "Effective enabled state. Pending or issuer-review-required sources are denied even when configured_enabled is true."},
		"configured_enabled":       {Type: "boolean", Description: "Saved enabled choice, retained while a trust change is pending or issuer review is required."},
		"authority_pending":        {Type: "boolean", Description: "An accepted trust change is awaiting projection; old proof is denied until recovery completes."},
		"admin_review_required":    {Type: "boolean", Description: "This historical trust source is denied until an issuers:write administrator reviews and replaces its configuration."},
		"revoked_at":               timestamp(),
		"revoked_reason":           str(),
		"rotation_version":         {Type: "integer"},
		"last_rotated_at":          timestamp(),
		"created_at":               timestamp(),
		"updated_at":               timestamp(),
	}, "id", "tenant_id", "name", "method", "jwks", "root_certs_pem", "self_authenticating", "allowed_owners", "enabled", "configured_enabled", "admin_review_required", "rotation_version", "created_at", "updated_at")
	workloadAttesterTrustSourceRotated := object(map[string]*Schema{
		"trust_source": ref("WorkloadAttesterTrustSource"),
	}, "trust_source")
	workloadAttesterTrustSourceRevoked := object(map[string]*Schema{
		"trust_source": ref("WorkloadAttesterTrustSource"),
	}, "trust_source")
	secretSyncWorkloadIdentitySourceReq := object(map[string]*Schema{
		"name":                        str(),
		"provider":                    {Type: "string", Enum: []string{"aws", "gcp", "azure"}},
		"role_arn":                    str(),
		"service_account":             str(),
		"azure_tenant_id":             uuid(),
		"client_id":                   uuid(),
		"target_scope":                str(),
		"audience":                    str(),
		"subject":                     str(),
		"target_id":                   str(),
		"allowed_remote_key_prefixes": {Type: "array", Items: str()},
		"workload_proof_ref":          str(),
		"trust_source_id":             uuid(),
		"enabled":                     {Type: "boolean"},
	}, "name", "audience", "subject", "target_id", "workload_proof_ref", "trust_source_id")
	secretSyncWorkloadIdentitySource := object(map[string]*Schema{
		"id":                          uuid(),
		"tenant_id":                   uuid(),
		"name":                        str(),
		"provider":                    {Type: "string", Enum: []string{"aws", "gcp", "azure"}},
		"role_arn":                    str(),
		"service_account":             str(),
		"azure_tenant_id":             str(),
		"client_id":                   str(),
		"target_scope":                str(),
		"audience":                    str(),
		"subject":                     str(),
		"target_id":                   str(),
		"allowed_remote_key_prefixes": {Type: "array", Items: str()},
		"workload_proof_ref":          str(),
		"trust_source_id":             uuid(),
		"enabled":                     {Type: "boolean"},
		"status":                      {Type: "string", Enum: []string{"ready", "active", "disabled", "offline_disabled", "exchange_failed"}},
		"status_reason":               str(),
		"last_exchange_at":            timestamp(),
		"token_expires_at":            timestamp(),
		"last_failure_at":             timestamp(),
		"created_at":                  timestamp(),
		"updated_at":                  timestamp(),
	}, "id", "tenant_id", "name", "provider", "role_arn", "service_account", "azure_tenant_id", "client_id", "target_scope", "audience", "subject", "target_id", "allowed_remote_key_prefixes", "workload_proof_ref", "trust_source_id", "enabled", "status", "status_reason", "created_at", "updated_at")
	sshStatus := object(map[string]*Schema{
		"host_principals_configured": {Type: "boolean", Description: "The host name allowlist has entries. Preview still checks each requested name."},
		"user_principals_configured": {Type: "boolean", Description: "The direct SSH login allowlist has entries. Preview still checks each requested login."},
		"host_principals":            {Type: "array", Items: str(), Description: "The host names a certificate may carry. Present only for a caller who may issue certificates."},
		"user_principals":            {Type: "array", Items: str(), Description: "The login names a certificate may carry. Present only for a caller who may issue certificates."},
		"served":                     {Type: "boolean"},
		"tenant_id":                  uuid(),
		"authority_key":              str(),
		"krl_version":                {Type: "integer"},
		"revoked_count":              {Type: "integer"},
		"attestors":                  {Type: "array", Items: str()},
		"revocation_reach":           ref("SSHRevocationReach"),
	}, "served", "tenant_id", "krl_version", "revoked_count")
	sshRevocationReach := object(map[string]*Schema{
		"list_version":        {Type: "integer", Description: "The revocation list version that carries the revocation."},
		"hosts_with_list":     {Type: "integer", Description: "Hosts whose list is the served one: they refuse the certificate."},
		"hosts_without_list":  {Type: "array", Items: str(), Description: "Hosts that do not have the list yet, at most 50: each still accepts the certificate until it has it."},
		"no_agent_keeps_list": {Type: "boolean", Description: "No host agent reports a list, so every host must fetch it itself."},
		"fetch_command":       str(),
	}, "list_version", "hosts_with_list", "hosts_without_list", "no_agent_keeps_list")
	sshTrustRolloutReq := object(map[string]*Schema{
		"source_id":                uuid(),
		"target_hosts":             {Type: "array", Items: str()},
		"candidate_ca_fingerprint": str(),
		"reload_command":           str(),
		"health_command":           str(),
		"rollback_plan":            str(),
		"status":                   {Type: "string", Enum: []string{"planned", "validating", "health_passed", "rolled_back", "failed"}},
		"confirmed":                {Type: "boolean"},
	}, "target_hosts", "status", "confirmed")
	sshTrustRollout := object(map[string]*Schema{
		"id":                       str(),
		"tenant_id":                uuid(),
		"source_id":                uuid(),
		"target_hosts":             {Type: "array", Items: str()},
		"candidate_ca_fingerprint": str(),
		"reload_command":           str(),
		"health_command":           str(),
		"rollback_plan":            str(),
		"status":                   {Type: "string", Enum: []string{"planned", "validating", "health_passed", "rolled_back", "failed"}},
		"confirmed":                {Type: "boolean"},
		"recorded_at":              timestamp(),
	}, "id", "tenant_id", "target_hosts", "status", "confirmed", "recorded_at")
	sshCertificateReq := object(map[string]*Schema{
		"certificate_type": {Type: "string", Enum: []string{"host", "user"}},
		"public_key":       str(),
		"key_id":           str(),
		"principals":       {Type: "array", Items: str()},
		"ttl_seconds":      {Type: "integer"},
		"critical_options": {Type: "object", AdditionalProperties: str()},
		"extensions":       {Type: "object", AdditionalProperties: str()},
	}, "certificate_type", "public_key", "key_id", "principals")
	sshCertificatePreview := object(map[string]*Schema{
		"capability":                str(),
		"ready":                     {Type: "boolean"},
		"effect_free":               {Type: "boolean"},
		"certificate_type":          {Type: "string", Enum: []string{"host", "user"}},
		"key_id":                    str(),
		"principals":                {Type: "array", Items: str()},
		"requested_ttl_seconds":     {Type: "integer"},
		"effective_ttl_seconds":     {Type: "integer"},
		"ttl_defaulted":             {Type: "boolean"},
		"ttl_clamped":               {Type: "boolean"},
		"public_key_type":           str(),
		"public_key_fingerprint":    str(),
		"authority_fingerprint":     str(),
		"critical_options":          {Type: "object", AdditionalProperties: str()},
		"extensions":                {Type: "object", AdditionalProperties: str()},
		"preview_writes":            {Type: "array", Items: str()},
		"preview_external_effects":  {Type: "array", Items: str()},
		"preview_signer_calls":      {Type: "array", Items: str()},
		"issuance_writes":           {Type: "array", Items: str()},
		"issuance_external_effects": {Type: "array", Items: str()},
		"issuance_signer_calls":     {Type: "array", Items: str()},
		"blockers":                  {Type: "array", Items: str()},
		"recovery_steps":            {Type: "array", Items: str()},
		"secret_data_handling":      {Type: "array", Items: str()},
	}, "capability", "ready", "effect_free", "certificate_type", "key_id", "principals", "requested_ttl_seconds",
		"effective_ttl_seconds", "ttl_defaulted", "ttl_clamped", "public_key_type", "public_key_fingerprint", "authority_fingerprint",
		"critical_options", "extensions", "preview_writes", "preview_external_effects", "preview_signer_calls", "issuance_writes",
		"issuance_external_effects", "issuance_signer_calls", "blockers", "recovery_steps", "secret_data_handling")
	sshCertificate := object(map[string]*Schema{
		"certificate":           str(),
		"certificate_type":      {Type: "string", Enum: []string{"host", "user"}},
		"serial":                {Type: "integer"},
		"key_id":                str(),
		"principals":            {Type: "array", Items: str()},
		"valid_before":          timestamp(),
		"critical_options":      {Type: "object", AdditionalProperties: str()},
		"extensions":            {Type: "object", AdditionalProperties: str()},
		"authority_fingerprint": str(),
		"krl_version":           {Type: "integer"},
	}, "certificate", "certificate_type", "serial", "key_id", "principals", "valid_before", "critical_options", "extensions", "authority_fingerprint", "krl_version")
	sshAttestedUserCertReq := object(map[string]*Schema{
		"method":           {Type: "string", Enum: []string{"aws_iid", "azure_imds", "gcp_iit", "github_oidc", "k8s_sat", "tpm"}},
		"payload_base64":   str(),
		"public_key":       str(),
		"key_id":           str(),
		"ttl_seconds":      {Type: "integer"},
		"approver":         {Type: "string", Description: "Optional assertion of the authenticated issuer's subject. When omitted the server derives it from the credential; a different value is rejected. This request does not record a separate person's approval."},
		"principals":       {Type: "array", Items: str()},
		"source_addresses": {Type: "array", Items: str()},
		"force_command":    str(),
	}, "method", "payload_base64", "public_key")
	sshAttestedUserCertPreview := object(map[string]*Schema{
		"capability":                 str(),
		"ready":                      {Type: "boolean"},
		"effect_free":                {Type: "boolean"},
		"method":                     str(),
		"supported_methods":          {Type: "array", Items: str()},
		"key_id":                     str(),
		"approver":                   {Type: "string", Description: "Authenticated issuer subject that this request will record; this is not a separate two-person approval."},
		"principals":                 {Type: "array", Items: str()},
		"source_addresses":           {Type: "array", Items: str()},
		"force_command":              str(),
		"requested_ttl_seconds":      {Type: "integer"},
		"effective_ttl_seconds":      {Type: "integer"},
		"ttl_defaulted":              {Type: "boolean"},
		"ttl_clamped":                {Type: "boolean"},
		"public_key_type":            str(),
		"public_key_fingerprint":     str(),
		"authority_fingerprint":      str(),
		"required_permission":        str(),
		"attestation_verification":   {Type: "string", Enum: []string{"execution_only"}},
		"payload_sha256":             str(),
		"preview_writes":             {Type: "array", Items: str()},
		"preview_external_effects":   {Type: "array", Items: str()},
		"preview_signer_calls":       {Type: "array", Items: str()},
		"execution_writes":           {Type: "array", Items: str()},
		"execution_external_effects": {Type: "array", Items: str()},
		"execution_signer_calls":     {Type: "array", Items: str()},
		"blockers":                   {Type: "array", Items: str()},
		"recovery_steps":             {Type: "array", Items: str()},
		"data_handling":              {Type: "array", Items: str()},
	}, "capability", "ready", "effect_free", "method", "supported_methods", "key_id", "approver", "principals", "source_addresses",
		"force_command", "requested_ttl_seconds", "effective_ttl_seconds", "ttl_defaulted", "ttl_clamped", "public_key_type",
		"public_key_fingerprint", "authority_fingerprint", "required_permission", "attestation_verification", "payload_sha256",
		"preview_writes", "preview_external_effects", "preview_signer_calls", "execution_writes", "execution_external_effects",
		"execution_signer_calls", "blockers", "recovery_steps", "data_handling")
	sshAttestedUserCert := object(map[string]*Schema{
		"certificate":      str(),
		"serial":           {Type: "integer"},
		"key_id":           str(),
		"subject":          str(),
		"principals":       {Type: "array", Items: str()},
		"valid_before":     timestamp(),
		"approver":         {Type: "string", Description: "Authenticated issuer subject recorded for this certificate, not an independently approved identity."},
		"source_addresses": {Type: "array", Items: str()},
		"force_command":    str(),
		"attestation":      ref("Attestation"),
	}, "certificate", "serial", "key_id", "subject", "principals", "valid_before", "approver", "attestation")
	sshRevokeCertReq := object(map[string]*Schema{
		"serial": {Type: "integer"},
		"key_id": str(),
		"reason": str(),
	})
	sshKRLAdoption := object(map[string]*Schema{
		"status":                 {Type: "string", Enum: []string{"adopted", "pending_approval"}, Description: "pending_approval: a second admin must approve approval_request_id, then the same list is sent again naming it; nothing is recorded yet"},
		"sole_operator":          {Type: "boolean", Description: "adopted by one operator alone, on a typed confirmation, in a tenant with no second admin"},
		"approval_request_id":    {Type: "string", Format: "uuid"},
		"approval_intent_digest": str(),
		"required_approvals":     {Type: "integer"},
		"approval_count":         {Type: "integer"},
		"predecessor_sha256":     str(),
		"predecessor_version":    {Type: "integer", Description: "the adopted list's KRL version; this control plane's list now has a newer one"},
		"parts":                  {Type: "integer", Description: "events recorded; 0 when this list already carried the predecessor at a newer version"},
		"already_carried":        {Type: "boolean"},
		"carried": object(map[string]*Schema{
			"serial_ranges": {Type: "integer"},
			"key_ids":       {Type: "integer"},
			"keys":          {Type: "integer"},
			"key_hashes":    {Type: "integer"},
			"scoped_to_ca":  {Type: "integer", Description: "serial ranges and key IDs the predecessor revoked under one named CA; they stay under that CA"},
		}, "serial_ranges", "key_ids", "keys", "key_hashes", "scoped_to_ca"),
		"krl": ref("SSHStatus"),
	}, "status", "predecessor_sha256", "predecessor_version", "parts", "already_carried", "carried", "sole_operator", "krl")
	sshKRLAdoptionRecord := object(map[string]*Schema{
		"id":                  {Type: "string", Description: "SHA-256 of the adopted list"},
		"status":              {Type: "string", Enum: []string{"adopted", "reset"}, Description: "reset: a signed reset took this list out of the served KRL"},
		"predecessor_version": {Type: "integer"},
		"entries":             {Type: "integer", Description: "revocation entries the adoption added"},
		"release_sha256":      {Type: "string", Description: "SHA-256 of the release list; a reset signs it"},
		"release":             {Type: "string", Format: "byte", Description: "the release list, an OpenSSH binary KRL holding exactly what the adoption added; only a single-record read carries it"},
		"reset_by":            str(),
		"reset_not_after":     {Type: "string", Format: "date-time", Description: "hosts accept the reset until this time"},
	}, "id", "status", "predecessor_version", "entries", "release_sha256")
	sshKRLHost := object(map[string]*Schema{
		"agent_id": str(),
		"agent":    str(),
		"state":    {Type: "string", Enum: []string{"current", "behind", "refusing", "failing", "stale"}},
		"outcome": {Type: "string", Enum: []string{"current", "installed", "refused_not_newer", "refused_drops_revocations", "fetch_failed", "apply_failed"},
			Description: "how the host's latest watcher attempt ended, as its signed receipt says"},
		"installed_version": {Type: "integer", Description: "read back from the host's RevokedKeys file"},
		"installed_sha256":  str(),
		"fetched_version":   {Type: "integer"},
		"fetched_sha256":    str(),
		"dropped": object(map[string]*Schema{
			"serials": {Type: "integer"}, "key_ids": {Type: "integer"}, "keys": {Type: "integer"}, "key_hashes": {Type: "integer"},
		}, "serials", "key_ids", "keys", "key_hashes"),
		"checked_at":         timestamp(),
		"installed_at":       timestamp(),
		"poll_every_seconds": {Type: "integer"},
		"reported_at":        timestamp(),
		"signer_fingerprint": str(),
	}, "agent_id", "agent", "state", "outcome", "installed_version", "installed_sha256", "checked_at", "poll_every_seconds", "reported_at", "signer_fingerprint")
	sshKRLFleet := object(map[string]*Schema{
		"tenant_id": uuid(),
		"served": object(map[string]*Schema{
			"krl_version":   {Type: "integer"},
			"sha256":        str(),
			"revoked_count": {Type: "integer"},
		}, "krl_version", "sha256", "revoked_count"),
		"summary": object(map[string]*Schema{
			"hosts": {Type: "integer"}, "current": {Type: "integer"}, "behind": {Type: "integer"},
			"refusing": {Type: "integer"}, "failing": {Type: "integer"}, "stale": {Type: "integer"},
		}, "hosts", "current", "behind", "refusing", "failing", "stale"),
		"hosts":               {Type: "array", Items: ref("SSHKRLHost")},
		"stale_after_seconds": {Type: "integer"},
	}, "tenant_id", "served", "summary", "hosts", "stale_after_seconds")
	sshHostRetireReq := object(map[string]*Schema{
		"host":        str(),
		"source_id":   uuid(),
		"run_id":      uuid(),
		"identity_id": uuid(),
		"reason":      str(),
	}, "host")
	sshHostRetirement := object(map[string]*Schema{
		"id":          str(),
		"tenant_id":   uuid(),
		"host":        str(),
		"source_id":   uuid(),
		"run_id":      uuid(),
		"identity_id": uuid(),
		"reason":      str(),
		"status":      {Type: "string", Enum: []string{"retired"}},
		"recorded_at": timestamp(),
	}, "id", "tenant_id", "host", "status", "recorded_at")
	brokerAgentIdentityReq := object(map[string]*Schema{
		"agent_id":       str(),
		"method":         str(),
		"payload_base64": str(),
		"public_key_pem": str(),
		"scopes":         {Type: "array", Items: str()},
		"ttl_seconds":    {Type: "integer"},
		// B-7: optional AGID-05 task envelope binding the credential to one
		// authorized task. Present-but-unverifiable is refused, never ignored.
		"task_envelope_base64": str(),
	}, "agent_id", "method", "payload_base64", "public_key_pem", "scopes")
	// Broker review uses the same effect-free lifetime/proof vocabulary as
	// attested issuance, plus exact scope policy and optional task-gate state.
	brokerPreviewProperties := make(map[string]*Schema, len(attestedSVIDPreview.Properties)+5)
	for name, property := range attestedSVIDPreview.Properties {
		brokerPreviewProperties[name] = property
	}
	brokerPreviewProperties["agent_id"] = str()
	brokerPreviewProperties["scopes"] = &Schema{Type: "array", Items: str()}
	brokerPreviewProperties["policy_evaluation"] = str()
	brokerPreviewProperties["task_envelope_verification"] = str()
	brokerPreviewProperties["task_envelope_sha256"] = str()
	brokerPreviewRequired := append([]string(nil), attestedSVIDPreview.Required...)
	brokerPreviewRequired = append(brokerPreviewRequired, "agent_id", "scopes", "policy_evaluation", "task_envelope_verification", "task_envelope_sha256")
	brokerAgentIdentityPreview := object(brokerPreviewProperties, brokerPreviewRequired...)
	brokerIssuanceFacts := object(map[string]*Schema{
		"agent_id": str(), "subject": str(), "method": str(), "owner_id": uuid(), "issuer": {Type: "string", Description: "the issuer the proof was verified against, where the proof names one"},
		"scopes": {Type: "array", Items: str()}, "task_envelope_digest": str(),
		"requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"},
		"requested_by": {Type: "string", Description: "the authenticated principal that asked for this identity (Q4); absent on older issuances"},
	}, "agent_id", "subject", "method", "owner_id", "scopes", "requested_ttl_seconds", "effective_ttl_seconds")
	brokerProjectionState := &Schema{Type: "string", Enum: []string{"current", "catching_up", "blocked", "unknown"}, Description: "Coarse projection freshness; no cross-tenant counts or error details are disclosed."}
	brokerIdentityHistory := object(map[string]*Schema{
		"certificate_id": uuid(), "fingerprint": str(), "certificate_subject": str(), "serial": str(), "current_owner_id": uuid(),
		"spiffe_id":  certificateSPIFFEID,
		"not_before": timestamp(), "not_after": timestamp(), "recorded_at": timestamp(), "lifecycle_status": str(),
		"state": {Type: "string", Enum: store.BrokerCertificateStates()}, "state_reason": str(),
		"metadata_state": {Type: "string", Enum: []string{"recorded", "unavailable"}, Description: "Unavailable means original facts were not recorded or were removed by privacy policy; never inferred from a current request or owner."},
		"issuance":       ref("BrokerIssuanceFacts"), "generated_at": timestamp(), "projection_state": brokerProjectionState,
	}, "certificate_id", "fingerprint", "certificate_subject", "serial", "recorded_at", "lifecycle_status", "state", "state_reason", "metadata_state", "generated_at", "projection_state")
	brokerIdentityHistoryList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("BrokerAgentIdentityHistory")}, "next_cursor": str(), "generated_at": timestamp(),
		"projection_state": brokerProjectionState, "history_scope": {Type: "string", Enum: []string{"broker_issued_certificates"}, Description: "Issued certificates only, not a complete refusal/failed-attempt feed. Use tenant audit evidence for attempts."},
	}, "items", "next_cursor", "generated_at", "projection_state", "history_scope")
	brokerAgentIdentity := object(map[string]*Schema{
		"agent_id":        str(),
		"node_id":         str(),
		"subject":         str(),
		"credential_id":   str(),
		"certificate_id":  uuid(),
		"certificate_pem": str(),
		"spiffe_id":       certificateSPIFFEID,
		"scopes":          {Type: "array", Items: str()},
		"not_after":       timestamp(),
		"attestation":     ref("Attestation"),
		// B-7: the digest of the verified task envelope this credential binds;
		// absent when the caller supplied none.
		"task_envelope_digest": str(),
	}, "agent_id", "node_id", "subject", "credential_id", "certificate_id", "certificate_pem", "scopes", "not_after", "attestation")
	ephemeralCredentialReq := object(map[string]*Schema{
		"request_id":     str(),
		"method":         str(),
		"payload_base64": str(),
		"public_key_pem": str(),
		"ttl_seconds":    {Type: "integer"},
	}, "request_id", "method", "payload_base64", "public_key_pem")
	stringList := func() *Schema { return &Schema{Type: "array", Items: str()} }
	ephemeralCredentialPreview := object(map[string]*Schema{
		"capability":                  str(),
		"ready":                       {Type: "boolean"},
		"effect_free":                 {Type: "boolean"},
		"request_id":                  str(),
		"method":                      str(),
		"attested_subject":            {Type: "string", Description: "the workload that the proof names, when the preview could read it without using it up"},
		"requester":                   str(),
		"trust_domain":                str(),
		"supported_methods":           stringList(),
		"requested_ttl_seconds":       {Type: "integer"},
		"effective_ttl_seconds":       {Type: "integer"},
		"default_ttl_seconds":         {Type: "integer"},
		"max_ttl_seconds":             {Type: "integer"},
		"ttl_defaulted":               {Type: "boolean"},
		"ttl_clamped":                 {Type: "boolean"},
		"approval_required":           {Type: "boolean"},
		"required_approvals":          {Type: "integer"},
		"approval_ttl_seconds":        {Type: "integer"},
		"request_permission":          str(),
		"approval_permission":         str(),
		"attestation_verification":    str(),
		"payload_sha256":              str(),
		"public_key_sha256":           str(),
		"preview_writes":              stringList(),
		"preview_external_effects":    stringList(),
		"preview_signer_calls":        stringList(),
		"submission_writes":           stringList(),
		"submission_external_effects": stringList(),
		"submission_signer_calls":     stringList(),
		"issuance_writes":             stringList(),
		"issuance_external_effects":   stringList(),
		"issuance_signer_calls":       stringList(),
		"steps":                       stringList(),
		"blockers":                    stringList(),
		"recovery_steps":              stringList(),
		"data_handling":               stringList(),
	}, "capability", "ready", "effect_free", "request_id", "method", "requester", "trust_domain", "supported_methods",
		"requested_ttl_seconds", "effective_ttl_seconds", "default_ttl_seconds", "max_ttl_seconds", "ttl_defaulted", "ttl_clamped",
		"approval_required", "required_approvals", "approval_ttl_seconds", "request_permission", "approval_permission", "attestation_verification",
		"payload_sha256", "public_key_sha256", "preview_writes", "preview_external_effects", "preview_signer_calls", "submission_writes",
		"submission_external_effects", "submission_signer_calls", "issuance_writes", "issuance_external_effects", "issuance_signer_calls",
		"steps", "blockers", "recovery_steps", "data_handling")
	ephemeralCredential := object(map[string]*Schema{
		"state":               {Type: "string", Enum: []string{EphemeralStateAwaitingApproval, EphemeralStateIssued}},
		"request_id":          str(),
		"approval_request_id": uuid(),
		"intent_digest":       str(),
		"subject":             str(),
		"credential_id":       str(),
		"certificate_id":      uuid(),
		"certificate_pem":     str(),
		"spiffe_id":           certificateSPIFFEID,
		"required_approvals":  {Type: "integer"},
		"approvals":           {Type: "integer"},
		"expires_at":          timestamp(),
		"not_after":           timestamp(),
		"attestation":         ref("Attestation"),
	}, "state", "request_id", "approval_request_id", "intent_digest", "subject", "required_approvals", "approvals", "expires_at", "attestation")
	ephemeralApprovalReq := object(map[string]*Schema{
		"action":     {Type: "string", Enum: []string{"issue"}},
		"request_id": uuid(), "intent_digest": str(),
		"single_operator": {Type: "boolean", Description: "The requester approving their own request under the tenant's single-operator mode; refused otherwise and under regulated governance."},
	}, "action", "request_id", "intent_digest")
	ephemeralApproval := object(map[string]*Schema{
		"id": uuid(), "intent_digest": str(), "resource": str(),
		"action":   {Type: "string", Enum: []string{"issue"}},
		"approver": str(), "approvals": {Type: "integer"},
		"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"},
		"status": {Type: "string", Enum: operationApprovalStatuses},
	}, "id", "intent_digest", "resource", "action", "approver", "approvals", "approval_count", "required_approvals", "status")
	pamSessionReq := object(map[string]*Schema{
		"request_id":     uuid(),
		"target_type":    {Type: "string", Enum: []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "kubernetes", "mongodb", "mysql", "postgres", "rdp", "redis", "snowflake", "ssh", "netdevice", "webconsole"}},
		"target_id":      str(),
		"role":           str(),
		"reason":         str(),
		"method":         {Type: "string", Description: "Use browser_session only on targets that allow personal sessions. Supply a reason and a recent signed-in browser session at review and activation. Workloads use their configured attestor."},
		"payload_base64": {Type: "string", Description: "For browser_session send an empty string. For a workload supply its non-empty base64 proof."},
		"ttl_seconds":    {Type: "integer"},
		"ssh_public_key": str(),
		"ssh_principal":  str(),
		"template_id":    {Type: "string", Format: "uuid", Description: "an access template (A258): its reason is recorded, its approvals raise the quorum and its maximum length bounds the session"},
	}, "request_id", "target_type", "target_id", "role", "method", "payload_base64")
	pamTargetReq := object(map[string]*Schema{
		"allow_personal_sessions": {Type: "boolean", Description: "Permit fresh browser sign-in with independent review on this target. Existing targets and omitted values require workload evidence."},
		"id":                      str(), "target_type": {Type: "string", Enum: []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "kubernetes", "mongodb", "mysql", "postgres", "rdp", "redis", "snowflake", "ssh", "windows_local", "netdevice", "account", "breakglass", "webconsole"}},
		"provider_id": str(), "allowed_roles": {Type: "array", Items: str()},
		"host": str(), "port": {Type: "integer"},
		"principals":            {Type: "array", Items: str()},
		"gateway_agent_id":      {Type: "string", Format: "uuid", Description: "The gateway-role agent that serves this target (A254); set with gateway_address."},
		"gateway_address":       {Type: "string", Description: "host:port where clients reach the gateway (A254)."},
		"host_key_fingerprints": {Type: "array", Items: str(), Description: "SHA256 fingerprints (as ssh-keygen -l prints them) of the host keys the gateway accepts from a gateway-bound SSH target (A254); one to eight."},
		"folder":                {Type: "string", Description: "A folder (A261 part 3) whose access template the target's session requests and check-outs take."},
		"account_secret":        {Type: "string", Description: "A vaulted database target (A261): the application secret holding the account its sessions sign in as through the gateway; its provider must allow static rotation of that secret's role, which must be the target's only allowed role."},
		"web":                   ref("PAMWebConsoleRoute"),
	}, "id", "target_type")
	pamTargetUpdateProperties := map[string]*Schema{
		"revision": {Type: "integer", Description: "The revision you read. A target changed since then answers 409."},
	}
	for name, property := range pamTargetReq.Properties {
		if name != "id" && name != "target_type" {
			pamTargetUpdateProperties[name] = property
		}
	}
	pamTargetUpdateReq := object(pamTargetUpdateProperties, "revision")
	pamTarget := object(map[string]*Schema{
		"allow_personal_sessions": {Type: "boolean", Description: "Permit fresh browser sign-in with independent review on this target. Existing targets and omitted values require workload evidence."},
		"id":                      str(), "target_type": {Type: "string", Enum: []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "kubernetes", "mongodb", "mysql", "postgres", "rdp", "redis", "snowflake", "ssh", "windows_local", "netdevice", "account", "breakglass", "webconsole"}},
		"provider_id": str(), "allowed_roles": {Type: "array", Items: str()},
		"host": str(), "port": {Type: "integer"}, "principals": {Type: "array", Items: str()},
		"enabled": {Type: "boolean"}, "source": {Type: "string", Enum: []string{"operator", "tenant"}},
		"registered_by": str(), "registered_at": timestamp(), "disabled_by": str(),
		"disabled_reason": str(), "disabled_at": timestamp(),
		"gateway_agent_id": str(), "gateway_address": str(),
		"host_key_fingerprints": {Type: "array", Items: str()}, "account_secret": str(), "folder": str(),
		"hardware_key_holders": {Type: "array", Items: str(), Description: "who holds a break-glass account's hardware security keys (A272); the keys stay with them"},
		"owner_id":             {Type: "string", Format: "uuid", Description: "the brokered account's accountable owner (A276): the ownership assignment of its inventory record pam-account/<target_type>/<id>"},
		"web":                  ref("PAMWebConsoleRoute"),
		"revision":             {Type: "integer", Description: "how many times a registered target was saved; a change names it"},
		"health": object(map[string]*Schema{
			"status": {Type: "string", Enum: []string{"healthy", "rejected", "expired", "locked", "unreachable", "untrusted", "error", "not_supported", "lockout_risk"},
				Description: "the last read-only sign-in check of the credential the target's provider holds (A258). lockout_risk (A258-L1): a vaulted Active Directory account's failed sign-ins are one short of its lockout threshold, so the check signed in with nothing"},
			"attempts":      {Type: "integer", Description: "sign-ins the check took (more than one only when no sign-in exchange took place)"},
			"checked_at":    timestamp(),
			"failing_since": timestamp(),
			"not_retried":   {Type: "boolean", Description: "the server judged and refused the credential: it is not tried again until it changes or an operator checks it now"},
			"cause":         {Type: "string", Enum: []string{"target_unreachable", "target_certificate_untrusted", "target_refused_sign_in"}, Description: "where a failed check stopped, in the words a failed lease uses"},
		}, "status", "attempts", "checked_at", "not_retried"),
	}, "id", "target_type", "enabled", "source")
	pamActivationReq := object(map[string]*Schema{
		"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(),
		"target_type": {Type: "string", Enum: []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "kubernetes", "mongodb", "mysql", "postgres", "rdp", "redis", "snowflake", "ssh", "netdevice", "webconsole"}},
		"target_id":   str(), "role": str(), "reason": str(), "method": {Type: "string", Description: "Use browser_session only on targets that allow personal sessions. Supply a reason and a recent signed-in browser session at review and activation. Workloads use their configured attestor."},
		"payload_base64": {Type: "string", Description: "For browser_session send an empty string. For a workload supply its non-empty base64 proof."}, "ttl_seconds": {Type: "integer"},
		"ssh_public_key": str(), "ssh_principal": str(),
		"template_id": {Type: "string", Format: "uuid", Description: "the access template the request named (A258)"},
		"browser":     {Type: "boolean", Description: "open the session for the browser (A259): the control plane keeps its ticket and the reply carries none"},
	}, "request_id", "approval_request_id", "intent_digest", "target_type", "target_id", "role", "method", "payload_base64")
	pamApprovalRequest := object(map[string]*Schema{
		"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(),
		"status": {Type: "string", Enum: operationApprovalStatuses}, "subject": str(),
		"target_type": {Type: "string", Enum: []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "kubernetes", "mongodb", "mysql", "postgres", "rdp", "redis", "snowflake", "ssh", "netdevice", "webconsole"}},
		"target_id":   str(), "role": str(), "approval_count": {Type: "integer"},
		"required_approvals": {Type: "integer"}, "expires_at": timestamp(),
	}, "request_id", "approval_request_id", "intent_digest", "status", "subject", "target_type", "target_id", "role", "approval_count", "required_approvals", "expires_at")
	pamRequestStatuses := append(append([]string{}, operationApprovalStatuses...), "withdrawn")
	pamOwnRequest := object(map[string]*Schema{
		"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(),
		"status":      {Type: "string", Enum: pamRequestStatuses, Description: "withdrawn: you took the request back"},
		"target_type": str(), "target_id": str(), "role": str(), "reason": str(),
		"ttl_seconds":   {Type: "integer", Description: "how long the session lasts once activated"},
		"ssh_principal": str(), "personal": {Type: "boolean", Description: "the request uses your own sign-in, so activation asks for a fresh sign-in"},
		"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"},
		"created_at": timestamp(), "expires_at": timestamp(),
	}, "request_id", "approval_request_id", "intent_digest", "status", "target_type", "target_id", "role", "personal", "approval_count", "required_approvals", "created_at", "expires_at")
	pamRequestProgress := object(map[string]*Schema{
		"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(),
		"status":         {Type: "string", Enum: pamRequestStatuses, Description: "withdrawn: you took the request back"},
		"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"},
		"expires_at": timestamp(),
	}, "request_id", "approval_request_id", "intent_digest", "status", "approval_count", "required_approvals", "expires_at")
	pamPostgresCredential := object(map[string]*Schema{
		"username": str(), "dsn": str(),
	}, "username", "dsn")
	pamSSHCredential := object(map[string]*Schema{
		"certificate": str(), "principal": str(), "key_id": str(),
		"serial": {Type: "integer"}, "valid_before": timestamp(),
	}, "certificate", "principal", "key_id", "serial", "valid_before")
	pamSession := object(map[string]*Schema{
		"command_policy": ref("PAMCommandPolicy"),
		"id":             uuid(), "target_id": str(), "target_type": str(), "role": str(),
		"status": str(), "subject": str(), "requested_by": str(), "reason": str(),
		"started_at": timestamp(), "expires_at": timestamp(), "ended_at": timestamp(),
		"revocation_requested_by": str(), "revocation_reason": str(), "revocation_requested_at": timestamp(),
		"revocation_failure": str(), "revocation_failed_at": timestamp(),
		"attestation": ref("Attestation"), "postgres": ref("PAMPostgresCredential"),
		"ssh": ref("PAMSSHCredential"), "audit": {Type: "object"},
		"delivery": {Type: "string", Enum: []string{"direct", "gateway"}},
		"gateway": object(map[string]*Schema{
			"aws_service": str(), "aws_region": str(),
			"agent_id": str(), "address": str(), "spiffe_id": str(), "ca_pem": str(),
			"ticket": {Type: "string", Description: "The one-time ticket that admits the requester's connections at the gateway (A254); returned once, by the open. It is not the upstream credential, which only the gateway holds."},
		}, "agent_id", "address", "spiffe_id"),
		"gateway_end": object(map[string]*Schema{
			"ended": {Type: "string", Enum: []string{"deadline", "recalled"}}, "ended_at": timestamp(),
		}, "ended", "ended_at"),
		"uncertain_until":   {Type: "string", Format: "date-time", Description: "A revoked or terminated gateway session whose gateway has not reported its end may still serve connections until this time, its native deadline (A255)."},
		"unrecorded_reason": {Type: "string", Description: "Why the session is not recorded; a recorded session has none."},
		"gateway_lost":      {Type: "boolean", Description: "The pooled gateway that owned the session stopped reporting, so the session was revoked (A278); it may still serve until uncertain_until."},
		"emergency":         ref("PAMEmergencyGrant"),
	}, "id", "target_id", "target_type", "role", "status", "subject", "requested_by", "started_at", "expires_at")
	// A258: access templates and emergency access.
	pamTemplate := object(map[string]*Schema{
		"command_rules": {Type: "array", Items: ref("PAMCommandRule")},
		"id":            uuid(), "name": str(), "reason": str(), "required_approvals": {Type: "integer"},
		"max_ttl_seconds": {Type: "integer"}, "revision": {Type: "integer"}, "saved_by": str(), "saved_at": timestamp(),
		"require_recording":             {Type: "boolean", Description: "refuses a session through the template that would not be recorded, and every check-out (A261 part 3)"},
		"desktop_clipboard":             {Type: "string", Enum: []string{"deny", "to_target", "from_target", "both"}, Description: "remote desktop clipboard policy for sessions through the template (A269); deny when unset"},
		"web_sign_in":                   ref("PAMWebSignIn"),
		"reauthenticate_within_seconds": {Type: "integer", Description: "a high-risk template (A277): a session, emergency session or check-out reveal through it needs a console sign-in no older than this many seconds (60-3600), else 401 insufficient_user_authentication with max_age; absent or 0 requires none"},
	}, "id", "name", "reason", "required_approvals", "max_ttl_seconds", "require_recording", "revision", "saved_at")
	pamDiscoveredAccountInfo := map[string]*Schema{
		"key": str(), "name": str(),
		"kind":       {Type: "string", Enum: []string{"local_user", "database_role", "database_user", "sql_login", "directory_user", "directory_service_account"}},
		"privileges": {Type: "array", Items: str(), Description: "what makes the account privileged, e.g. uid0, sudo:ALL, group:wheel, superuser, createrole, member:pg_read_all_data, super, sysadmin"},
		"disabled":   {Type: "boolean"},
		"details":    {Type: "object", AdditionalProperties: str(), Description: "bounded facts (shell, uid, can_login, authorized keys' fingerprints); never a credential"},
	}
	pamDiscoveredAccount := map[string]*Schema{"id": uuid(), "provider_id": str(), "first_seen_at": timestamp(), "last_seen_at": timestamp(),
		"removed_at": timestamp(), "status": {Type: "string", Enum: []string{"staged", "imported", "dismissed"}}}
	for k, v := range pamDiscoveredAccountInfo {
		pamDiscoveredAccount[k] = v
	}
	pamDiscoveryRun := object(map[string]*Schema{
		"id": uuid(), "provider_id": str(), "status": {Type: "string", Enum: []string{"queued", "completed", "failed"}},
		"delivery_status": str(),
		"failure":         {Type: "string", Enum: []string{"unreachable", "rejected", "expired", "locked", "error", "not_supported", "too_many", "source_changed", "delivery_failed"}},
		"requested_by":    {Type: "string", Description: "the principal who ran it, or scheduler"},
		"started_at":      timestamp(), "finished_at": timestamp(),
		"accounts": {Type: "integer"}, "added": {Type: "integer"}, "removed": {Type: "integer"}, "changed": {Type: "integer"},
		"changes": {Type: "array", Items: ref("PAMDiscoveryChange"), Description: "on a single run's read: accounts added, removed or changed since the source's previous complete scan"},
	}, "id", "provider_id", "status", "requested_by", "started_at", "accounts", "added", "removed", "changed")
	pamEmergencyGrant := object(map[string]*Schema{
		"session_id": uuid(), "responder": str(), "reason": str(), "target_type": str(), "target_id": str(), "role": str(),
		"opened_at": timestamp(), "expires_at": timestamp(),
		"review": object(map[string]*Schema{
			"status": {Type: "string", Enum: []string{"pending", "reviewed", "not_opened"}, Description: "not_opened: the opening failed and no access was given."}, "reviewer": str(),
			"outcome": {Type: "string", Enum: []string{"justified", "unjustified"}}, "notes": str(), "reviewed_at": timestamp(),
			"sole_operator": {Type: "boolean", Description: "the responder reviewed their own emergency access as the tenant's only operator (single-operator mode)"},
		}, "status"),
		"notified_approvers": {Type: "array", Items: str(), Description: "the approvers the grant's notice was also addressed to by name, at their own " +
			"addresses (A258-L2): members whose roles grant access:approve, not the responder, when the operator's email channel addresses named " +
			"recipients; absent when it does not"},
	}, "session_id", "responder", "reason", "target_type", "target_id", "role", "opened_at", "expires_at", "review")
	graphNode := object(map[string]*Schema{
		"id": str(), "kind": str(), "name": str(), "attrs": {Type: "object"},
	}, "id", "kind", "name")
	graphEdge := object(map[string]*Schema{
		"from": str(), "to": str(), "type": str(), "source": str(), "confidence": str(),
		"actions": {Type: "array", Items: str(), Description: "what an access grant allows on its target when its record names it " +
			"(an agent broker scope's action, Q4-L3); absent when the record names no action, which is not the same as allowing none"},
	}, "from", "to", "type")
	graphEvidencePath := object(map[string]*Schema{
		"target": ref("GraphNode"),
		"nodes":  {Type: "array", Items: ref("GraphNode")},
		"edges":  {Type: "array", Items: ref("GraphEdge")},
	}, "target", "nodes", "edges")
	graphResponse := object(map[string]*Schema{
		"nodes": {Type: "array", Items: ref("GraphNode")},
		"edges": {Type: "array", Items: ref("GraphEdge")},
		"access_omitted": {Type: "boolean", Description: "The caller holds graph:read but not access:read, so the access side " +
			"(people, roles, AI agents, and the tokens, sessions and leases they hold) is left out (G1-L2)."},
	}, "nodes", "edges")
	graphReachable := object(map[string]*Schema{
		"from":  str(),
		"nodes": {Type: "array", Items: ref("GraphNode")},
		"paths": {Type: "array", Items: ref("GraphEvidencePath")},
	}, "from", "nodes", "paths")
	// G1: "how does this reach that?" and "who can reach this?".
	graphPath := object(map[string]*Schema{
		"from": str(), "to": str(), "path": ref("GraphEvidencePath"),
	}, "from", "to", "path")
	graphAccessLink := object(map[string]*Schema{"node": ref("GraphNode"), "edge": ref("GraphEdge")}, "node", "edge")
	graphAccessGrant := object(map[string]*Schema{
		"credential": ref("GraphNode"), "grant": ref("GraphEdge"), "path": ref("GraphEvidencePath"),
		"holders":   {Type: "array", Items: ref("GraphAccessLink"), Description: "principals holding the credential"},
		"approvers": {Type: "array", Items: ref("GraphAccessLink"), Description: "people who approved it"},
		"delegations": {Type: "array", Items: ref("GraphAccessLink"), Description: "the DELEGATED links that handed authority to the " +
			"holders, nearest first, up to whoever started the chain: a broker agent's requester, an AGID chain-bound credential's delegation chain (Q4-L4)"},
	}, "credential", "grant", "path", "holders", "approvers")
	graphReachers := object(map[string]*Schema{
		"target":   ref("GraphNode"),
		"action":   {Type: "string", Description: "the action the answer is for, when one was asked (Q4-L3)"},
		"reachers": {Type: "array", Items: ref("GraphNode"), Description: "every node whose compromise reaches the target: the reverse of blast radius"},
		"by_kind":  {Type: "object", AdditionalProperties: &Schema{Type: "array", Items: ref("GraphNode")}},
		"paths":    {Type: "array", Items: ref("GraphEvidencePath"), Description: "one shortest path per reacher, starting at the reacher"},
		"access":   {Type: "array", Items: ref("GraphAccessGrant"), Description: "credentials reaching the target through an access grant, with holders and approvers"},
		"coverage": object(map[string]*Schema{
			"sources": {Type: "array", Items: str()}, "not_covered": {Type: "array", Items: str()}, "note": str(),
		}, "sources", "not_covered", "note"),
	}, "target", "reachers", "by_kind", "paths", "access", "coverage")
	// I1: managed identities whose ownership cannot answer an incident question.
	unownedIdentity := object(map[string]*Schema{
		"owner_id":    {Type: "string", Description: "ID of the owner record to review. Omitted if the identity has no matching owner in this tenant."},
		"identity_id": str(), "name": str(), "status": str(),
		"reason": {Type: "string", Enum: []string{
			"no_owner", "owner_missing_application_model", "ownership_never_attested", "ownership_attestation_stale",
		}},
		"detail": str(),
	}, "identity_id", "name", "reason")
	unownedQueue := object(map[string]*Schema{
		"next_cursor": str(),
		"items":       {Type: "array", Items: ref("UnownedIdentity")},
		"counts":      {Type: "object"},
		"total":       {Type: "integer"}, "guidance": str(),
		"records": {Type: "array", Description: "On the first page: the certificates and findings that no owner answers for, as the ownership page counts them. Each id is the one an assignment takes.", Items: object(map[string]*Schema{
			"id": str(), "kind": str(), "name": str(),
		}, "id", "kind", "name")},
		"records_total":             {Type: "integer", Description: "How many records have no effective owner, of which records lists the first 200."},
		"records_complete":          {Type: "boolean", Description: "false when a source holds more records than the inventory reads; records_total then covers the records read"},
		"records_truncated_sources": {Type: "array", Items: str(), Description: "the sources that were cut at the limit"},
		"records_notice":            {Type: "string", Description: "says in words that records_total is not complete; absent when it is"},
	}, "items", "counts", "total", "guidance")
	// H4: what blocks a CA key's destruction.
	retirementDependent := object(map[string]*Schema{
		"kind": str(), "ref": str(), "detail": str(),
	}, "kind", "ref")
	retirementChecklist := object(map[string]*Schema{
		"key_id": str(), "blocked": {Type: "boolean"},
		"outstanding": {Type: "array", Items: ref("RetirementDependent")},
		"accounted":   {Type: "integer"}, "total": {Type: "integer"},
		"destruction_record": str(), "retirement_status": str(),
		"refusal_record": str(), "command_event_id": str(),
		"delivery_status": str(), "delivery_attempts": {Type: "integer"},
		"delivery_attempt_limit": {Type: "integer"}, "final_epoch": {Type: "integer"},
		"recovery_action":      {Type: "string", Enum: []string{"none", "retry_delivery", "fresh_command"}},
		"guidance":             str(),
		"last_revocation_list": ref("RetirementLastList"),
	}, "key_id", "blocked", "outstanding", "accounted", "total", "recovery_action", "guidance")
	// H2: read-only migration assessment.
	migrationAssessRequest := object(map[string]*Schema{
		"plan_id": str(),
		"waves": {Type: "array", Items: object(map[string]*Schema{
			"id": str(), "ordinal": {Type: "integer"},
			"members": {Type: "array", Items: str()},
		}, "id", "ordinal", "members")},
		"require_full_trust": {Type: "boolean"}, "min_trust_percent": {Type: "integer"},
		"revoke_predecessors":  {Type: "boolean", Description: "assess a planned CA switch (P3-L4): also list the certificate each member's switch would revoke and the trstctl CA that would revoke it"},
		"new_authority_id":     {Type: "string", Format: "uuid", Description: "with member_bindings, also report everything a start with this CA would refuse"},
		"new_external_ca_id":   {Type: "string", Description: "the same for a start with this external CA; needs new_trust_anchor_pem"},
		"new_trust_anchor_pem": str(),
		"member_bindings":      {Type: "array", Items: ref("MigrationRunStartMember"), Description: "each member's agent and trust file, as the start would take them"},
	}, "waves")
	migrationUnknown := object(map[string]*Schema{
		"member": str(),
		"kind": {Type: "string", Enum: []string{
			"no_trust_store_observed", "no_verification_address", "no_deployment_target", "predecessor_not_revocable",
			"start_refused", "job_kind_not_allowed",
		}},
		"detail": str(),
	}, "member", "kind", "detail")
	migrationPlannedMember := object(map[string]*Schema{
		"identity_id": str(), "name": str(), "agent_id": str(),
	}, "identity_id", "name")
	migrationPlannedCohort := object(map[string]*Schema{
		"id": str(), "ordinal": {Type: "integer"},
		"members": {Type: "array", Items: ref("MigrationPlannedMember")},
	}, "id", "ordinal", "members")
	migrationCohortPlan := object(map[string]*Schema{
		"selector": object(map[string]*Schema{
			"profile": str(), "issuer_ca_id": str(), "owner_id": str(), "connector": str(),
		}),
		"canary_size": {Type: "integer"}, "cohort_size": {Type: "integer"},
		"members": {Type: "integer"}, "truncated": {Type: "boolean"},
		"waves": {Type: "array", Items: ref("MigrationPlannedCohort")},
		"skipped": {Type: "array", Items: object(map[string]*Schema{
			"identity_id": str(), "name": str(), "reason": str(),
		}, "identity_id", "name", "reason")},
		"skipped_count": {Type: "integer"},
		"guidance":      str(),
	}, "selector", "canary_size", "cohort_size", "members", "truncated", "waves", "skipped", "skipped_count", "guidance")
	migrationPredecessorPreview := object(map[string]*Schema{
		"member": str(), "certificate_id": str(), "serial": str(), "fingerprint": str(),
		"ca_id": str(), "ca_name": str(), "revocable": {Type: "boolean"}, "problem": str(),
		"external_ca_id": {Type: "string", Description: "P3-L2: the external CA that would revoke a predecessor no trstctl CA issued; ca_id is then empty"},
	}, "member", "revocable")
	migrationAssessedWave := object(map[string]*Schema{
		"id": str(), "ordinal": {Type: "integer"},
		"members":  {Type: "array", Items: str()},
		"blocked":  {Type: "array", Items: str()},
		"guidance": str(),
	}, "id", "ordinal", "members")
	migrationAssessment := object(map[string]*Schema{
		"plan_id":  str(),
		"waves":    {Type: "array", Items: ref("MigrationAssessedWave")},
		"unknowns": {Type: "array", Items: ref("MigrationUnknown")},
		"members":  {Type: "integer"}, "migratable": {Type: "integer"},
		"guidance":            str(),
		"revoke_predecessors": {Type: "boolean"},
		"predecessors":        {Type: "array", Items: ref("MigrationPredecessorPreview")},
		"trust_held": {Type: "array", Description: "Members whose host trusts the new CA's root already, so nothing is distributed.", Items: object(map[string]*Schema{
			"member": str(), "detail": str(),
		}, "member", "detail")},
		"needs": {Type: "array", Description: "The job kinds and agents the run depends on.", Items: object(map[string]*Schema{
			"kind": {Type: "string", Enum: []string{"job_kind", "agent"}}, "name": str(), "ready": {Type: "boolean"},
			"detail": str(), "members": {Type: "array", Items: str()},
		}, "kind", "name", "ready", "detail", "members")},
	}, "plan_id", "waves", "unknowns", "members", "migratable", "guidance", "revoke_predecessors")
	migrationRunStartMember := object(map[string]*Schema{
		"identity_id": uuid(), "agent_id": uuid(), "trust_anchor_path": str(),
	}, "identity_id")
	migrationRunStartWave := object(map[string]*Schema{
		"id": str(), "ordinal": {Type: "integer"},
		"members": {Type: "array", Items: ref("MigrationRunStartMember")},
		"confirm": {Type: "boolean", Description: "hold the run before this wave until a person resumes it"},
	}, "id", "ordinal", "members")
	migrationRunStartRequest := object(map[string]*Schema{
		"plan_id": str(), "new_authority_id": {Type: "string", Format: "uuid", Description: "the trstctl CA authority the members move to; omit with new_external_ca_id"},
		"new_external_ca_id":              {Type: "string", Description: "P3-L2: a vendor CA from the external CA registry the host members move to instead; it signs each member's CSR"},
		"new_trust_anchor_pem":            {Type: "string", Description: "P3-L2: the external CA's root certificate (PEM), distributed to and read back from every member before any successor is issued"},
		"waves":                           {Type: "array", Items: ref("MigrationRunStartWave")},
		"require_observed_traffic":        {Type: "boolean", Description: "hold each wave until an observer agent also saw new connections at every member's endpoint (X3)"},
		"observed_traffic_window_seconds": {Type: "integer", Description: "pause the run when a live member has no observed traffic this long after going live (default 3600, at most 604800)"},
		"revoke_predecessors":             {Type: "boolean", Description: "planned CA switch (P3): revoke each member's previous certificate (superseded) through the trstctl CA, or the vendor CA, that issued it once the successor is verified live; a failed verification pauses the run and a resume retries the failed members"},
	}, "plan_id", "waves")
	migrationMemberBinding := object(map[string]*Schema{
		"issuing_authority_source": {Type: "string", Enum: []string{endpointIssuerPlatform, endpointIssuerPrivate, endpointIssuerExternal}},
		"issuing_authority_id":     str(), "target_id": uuid(), "target_revision": str(), "connector": str(), "target": str(),
		"target_config": {Type: "object"}, "required_agent_id": uuid(),
		"trust_anchor_path": str(), "trust_anchor_pem": {Type: "string", Format: "byte"},
		"trust_anchor_fingerprint": str(), "verify_address": str(), "verify_server_name": str(),
		"subject_common_name": str(), "subject_dns_names": {Type: "array", Items: str()},
		"subject_ip_addresses":       {Type: "array", Items: str()},
		"subject_email_addresses":    {Type: "array", Items: str()},
		"subject_uris":               {Type: "array", Items: str()},
		"predecessor_certificate_id": uuid(), "predecessor_fingerprint": str(),
		"predecessor_not_after": timestamp(),
		"trust_already_held":    {Type: "string", Description: "Why this host needs no new anchor; the member has no trust work."},
		"predecessor_source":    str(), "predecessor_external_ca_id": str(),
		"execution_model":       {Type: "string", Enum: []string{"host", "appliance", "cloud_store"}},
		"successor_fingerprint": str(),
		"observed_addresses": {Type: "array", Items: str(), Description: "where an observer sees the endpoint's traffic when NAT or a " +
			"load balancer sits in front of verify_address (host:port, at most 16), frozen from the deployment target's observed_addresses (X3-L2)"},
	}, "issuing_authority_id", "target_id", "target_revision", "connector", "target", "target_config",
		"trust_anchor_path", "trust_anchor_pem", "trust_anchor_fingerprint", "verify_address",
		"subject_common_name", "subject_dns_names", "predecessor_certificate_id", "predecessor_fingerprint")
	migrationRunMember := object(map[string]*Schema{
		"identity_id": uuid(), "binding": ref("MigrationMemberBinding"),
		"trust_verdict": str(), "successor_verdict": str(),
		"rollback_successor_verdict": str(), "rollback_trust_verdict": str(),
		"traffic_verdict": str(), "live_verified_at": timestamp(),
		"revocation_verdict": str(), "attempt": {Type: "integer"},
		"taken_back": {Type: "boolean"}, "taken_back_at": timestamp(), "generation": {Type: "integer"}, "revoked_at": timestamp(),
		"trust_unchanged": {Type: "boolean", Description: "True when the host refused the trust file and wrote nothing, so that a rollback has nothing to remove there."},
		"kept_successor":  {Type: "string", Description: "Why a rollback leaves this member on its new certificate and trust."},
		"kept_trust":      {Type: "boolean", Description: "A rollback left this member's trust file, because a service on the host stays on the new certificate."},
	}, "identity_id", "binding")
	migrationRunWave := object(map[string]*Schema{
		"id": str(), "ordinal": {Type: "integer"}, "phase": str(), "started": {Type: "boolean"}, "halt_reason": str(),
		"confirm": {Type: "boolean"},
		"members": {Type: "array", Items: ref("MigrationRunMember")},
	}, "id", "ordinal", "members", "phase", "started")
	migrationRun := object(map[string]*Schema{
		"id": uuid(), "plan_id": str(), "status": {Type: "string", Enum: []string{
			"planned", "running", "paused", "halted", "rolling_back", "rolled_back", "complete", "ended",
		}},
		"waves":       {Type: "array", Items: ref("MigrationRunWave")},
		"halt_reason": str(), "rollback_wave_id": str(), "rollback_stage": str(), "rollback_attempt": {Type: "integer"}, "pause_reason": str(), "end_reason": {Type: "string", Description: "Why a person ended a halted run."},
		"take_back":                       {Type: "array", Items: uuid()},
		"awaiting_confirmation":           str(),
		"approval":                        ref("MigrationApprovalUse"),
		"require_observed_traffic":        {Type: "boolean"},
		"observed_traffic_window_seconds": {Type: "integer"},
		"revoke_predecessors":             {Type: "boolean"},
		"waiting": {Type: "array", Description: "The steps of a running or rolling-back run that have not reported.", Items: object(map[string]*Schema{
			"wave_id": str(), "identity_id": uuid(), "service": str(), "job_kind": str(), "agent_name": str(),
			"reason": {Type: "string", Enum: []string{"job_kind_not_allowed", "agent_removed", "agent_not_reporting", "agent_working",
				"waiting_for_agent", "waiting_for_control_plane", "delivery_failed", "waiting_for_traffic"}},
			"since": timestamp(), "detail": str(),
		}, "wave_id", "identity_id", "service", "job_kind", "reason", "detail")},
		"rollback_preview": object(map[string]*Schema{
			"refused": {Type: "string", Description: "Why the run cannot be rolled back at all."},
			"services": {Type: "array", Items: object(map[string]*Schema{
				"identity_id": uuid(), "identity_name": str(), "service": str(), "serial": str(), "fingerprint": str(),
				"issuer": str(), "not_after": timestamp(), "goes_back": {Type: "boolean"}, "detail": str(),
			}, "identity_id", "service", "fingerprint", "goes_back", "detail")},
		}, "services"),
	}, "id", "status", "waves")
	migrationApprovalUse := object(map[string]*Schema{
		"request_id": uuid(), "intent_digest": str(), "requester": str(), "resource_kind": str(), "resource_id": str(),
		"action": str(), "from_state": str(), "to_state": str(), "target_version": {Type: "integer"},
		"required_approvals": {Type: "integer"}, "reason": str(), "evidence_refs": {Type: "array", Items: str()},
		"issuance": object(map[string]*Schema{
			"profile_name": str(), "profile_id": str(), "profile_version": {Type: "integer"}, "profile_spec_digest": str(),
			"requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"},
		}, "requested_ttl_seconds", "effective_ttl_seconds"),
	}, "request_id", "intent_digest", "requester", "resource_kind", "resource_id", "action", "target_version", "required_approvals")
	migrationRunStartPending := object(map[string]*Schema{
		"status": {Type: "string", Enum: []string{"pending_approval"}}, "code": {Type: "string", Enum: []string{"migration_approval_required"}},
		"approval_request_id": uuid(), "approval_status": str(), "intent_digest": str(),
		"required_approvals": {Type: "integer"}, "approval_disposition": str(), "detail": str(),
	}, "status", "code", "approval_request_id", "approval_status", "intent_digest", "required_approvals", "approval_disposition", "detail")
	migrationRunActionRequest := object(map[string]*Schema{"reason": str()})
	// H1: who trusts a CA, and where those stores live.
	trustAnchorSchema := object(map[string]*Schema{"host": str(), "store": str(), "path": str(), "last_seen_at": timestamp()}, "host", "store", "path", "last_seen_at")
	graphTrustStores := object(map[string]*Schema{
		"anchors":          {Type: "array", Items: trustAnchorSchema},
		"removed_anchors":  {Type: "array", Items: trustAnchorSchema},
		"issuer":           str(),
		"stores":           {Type: "array", Items: ref("GraphNode")},
		"hosts":            {Type: "array", Items: ref("GraphNode")},
		"candidate_stores": {Type: "array", Items: ref("GraphNode")},
		"candidate_hosts":  {Type: "array", Items: ref("GraphNode")},
		"store_count":      {Type: "integer"}, "host_count": {Type: "integer"},
		"candidate_store_count": {Type: "integer"}, "candidate_host_count": {Type: "integer"},
		"guidance": str(),
	}, "issuer", "stores", "hosts", "store_count", "host_count", "guidance")

	// M2: crypto assets sequenced for migration by observed dependency.
	// `unlocated` is its own count rather than folded into the total: a usage
	// the CBOM could not place has no computable blast radius, and absorbing it
	// into a headline number would read as coverage it does not have.
	cryptoDependent := object(map[string]*Schema{
		"node": ref("GraphNode"), "via": ref("GraphNode"), "edge": str(),
	}, "node", "via", "edge")
	cryptoReadinessAction := object(map[string]*Schema{
		"campaign_id": uuid(), "name": str(), "owner": str(), "deadline": timestamp(),
		"wave": str(), "status": str(), "readiness_status": str(), "disposition": str(),
		"evidence_refs": {Type: "array", Items: str()}, "evidence_digests": {Type: "array", Items: str()},
		"readiness_digest": str(), "stale": {Type: "boolean"},
	}, "campaign_id", "name", "owner", "deadline", "wave", "status", "readiness_status", "disposition", "evidence_refs", "evidence_digests", "readiness_digest", "stale")
	cryptoReadinessRow := object(map[string]*Schema{
		"asset":              ref("GraphNode"),
		"exhibitors":         {Type: "array", Items: ref("GraphNode")},
		"dependents":         {Type: "array", Items: ref("CryptoDependent")},
		"owners":             {Type: "array", Items: str()},
		"quantum_vulnerable": {Type: "boolean"},
		"out_of_policy":      {Type: "boolean"},
		"unlocated":          {Type: "boolean"},
		"recommendation":     str(),
		"actions":            {Type: "array", Items: ref("CryptoReadinessAction")},
	}, "asset", "quantum_vulnerable", "out_of_policy", "unlocated", "recommendation", "actions")
	cryptoReadiness := object(map[string]*Schema{
		"format": str(), "tenant_id": uuid(), "dataset_digest": str(),
		"items":  {Type: "array", Items: ref("CryptoReadinessRow")},
		"urgent": {Type: "integer"}, "unlocated": {Type: "integer"},
		"coverage_guidance": str(),
	}, "format", "tenant_id", "dataset_digest", "items", "urgent", "unlocated", "coverage_guidance")
	cryptoReadinessExport := object(map[string]*Schema{
		"dataset": ref("CryptoReadiness"), "dataset_digest": str(), "csv": str(), "ndjson": str(),
		"signed_export": str(), "public_jwks": {Type: "object", AdditionalProperties: &Schema{}},
	}, "dataset", "dataset_digest", "csv", "ndjson", "signed_export", "public_jwks")

	// I2: what a bulk ownership import did, and what it refused to do. Applied
	// and refused are separate numbers on purpose — one total hides the rows
	// somebody actually needed to look at.
	ownershipConflictSchema := object(map[string]*Schema{
		// id is present when listing the queue and absent on an import response:
		// an import reports what it just decided, and those rows have not been
		// read back. So it is optional, not required.
		"id": uuid(), "owner_id": str(), "field": str(),
		"current_value": str(), "current_source": str(),
		"incoming_value": str(), "incoming_source": str(), "incoming_ref": str(),
		"current_attested": {Type: "boolean"}, "why": str(),
	}, "field", "current_attested")
	ownershipImportResult := object(map[string]*Schema{
		"applied":   {Type: "integer"},
		"unchanged": {Type: "integer"},
		"conflicts": {Type: "array", Items: ref("OwnershipConflict")},
		"detail":    str(), "guidance": str(),
	}, "applied", "unchanged", "conflicts", "detail", "guidance")
	brandSchema := object(map[string]*Schema{
		"product_name": str(), "logo_data_uri": str(), "login_message": str(),
		"token_overrides": {Type: "object"},
		// custom separates "the default because nothing is configured" from
		// "the default because this host has no brand". Both render identically
		// and only one is a misconfiguration.
		"custom": {Type: "boolean"},
	}, "product_name", "custom")
	agentUpgradeCampaignSchema := object(map[string]*Schema{
		"review_revision": {Type: "string", Description: "Active campaign GET only. Return this value in expected_revision when pausing or resuming."},
		"id":              uuid(), "target_version": str(),
		// active separates "no campaign has ever run" from "one is running".
		"active": {Type: "boolean"},
		"status": {Type: "string", Enum: []string{"pending", "running", "halted", "paused", "complete", "cancelled"}},
		// halted_at_ring is served alongside current_ring because an operator
		// needs to know where a resume would restart — the halted ring, not the
		// next one.
		"current_ring": str(), "halted_at_ring": str(), "reason": str(),
		// rings carries an "unassigned" key; it is never folded into broad.
		"rings": {Type: "object"}, "versions": {Type: "object"},
		// observe_only separates a campaign that merely gates from one that
		// dispatches agent.upgrade jobs itself (artifacts were published).
		"observe_only": {Type: "boolean"},
		// dispatched_ring / dispatch_round are the live dispatch state.
		"soak_seconds":    {Type: "integer"},
		"dispatched_ring": str(), "dispatch_round": {Type: "integer"},
		"batch_size":          {Type: "integer"},
		"maintenance_windows": {Type: "array", Items: ref("UpgradeWindow")},
		"previous_version":    str(),
		"releases":            {Type: "array", Items: str()},
		"machines":            {Type: "object"},
		"holding": {Type: "array", Items: object(map[string]*Schema{
			"agent_id": uuid(), "name": str(), "ring": str(), "version": str(),
			"state":  {Type: "string", Enum: []string{"queued", "upgrading", "off", "held", "failed", "silent", "newer"}},
			"reason": str(), "self_healing": {Type: "boolean"},
		}, "agent_id", "name", "ring", "version", "state", "self_healing")},
		"holding_total": {Type: "integer", Description: "How many machines the holding filter matches; holding carries one page of them."},
		// functional_checks (A71): the live round's post-upgrade self-checks.
		"functional_checks": object(map[string]*Schema{
			"pending": {Type: "integer"}, "passed": {Type: "integer"}, "failed": {Type: "integer"},
		}, "pending", "passed", "failed"),
		"guidance": str(),
		// observe_only is always serialized but NOT in the required list: the
		// golden ratchet correctly refuses newly-required properties, and a
		// pre-dispatch client that never saw the field must keep validating.
	}, "active", "rings", "versions", "guidance")
	upgradeArtifactSchema := object(map[string]*Schema{
		"os": str(), "arch": str(), "url": str(),
		// sha256 pins the exact bytes; the agent refuses anything else, which
		// is what makes an artifact host a download mirror rather than a
		// trusted party.
		"sha256": str(),
		// A68: the publisher's base64 Ed25519 signature over the raw sha256;
		// required when the control plane pins a publisher key.
		"signature": str(),
	}, "os", "arch", "url", "sha256")
	agentUpgradeCampaignInput := object(map[string]*Schema{
		"target_version": str(),
		// A70: seconds a verified ring stays under observation before the next
		// ring dispatches; zero advances at once.
		"soak_seconds": {Type: "integer"},
		// artifacts turns the campaign from observe-only into one that
		// dispatches: one build per platform. Omitted = observe-only. A named
		// component ref, not an inline object: generated clients get a real
		// type and the contract-drift parser reads a parseable field.
		"artifacts":           {Type: "array", Items: ref("UpgradeArtifact")},
		"release":             str(),
		"batch_size":          {Type: "integer"},
		"maintenance_windows": {Type: "array", Items: ref("UpgradeWindow")},
		"go_back":             {Type: "boolean"},
		"expected_revision":   str(),
	})
	upgradeWindowSchema := object(map[string]*Schema{
		"days":    {Type: "array", Items: &Schema{Type: "string", Enum: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}}},
		"start":   str(),
		"minutes": {Type: "integer"},
	}, "days", "start", "minutes")
	agentRingInput := object(map[string]*Schema{
		"agent_id": uuid(),
		"ring":     {Type: "string", Enum: []string{"canary", "early", "broad", ""}},
	}, "agent_id")
	identityRenewalPause := object(map[string]*Schema{
		"target_id": uuid(), "paused_at": timestamp(), "reason": str(),
	}, "target_id", "paused_at", "reason")
	identityRenewalResumeRequest := object(map[string]*Schema{"target_id": uuid()}, "target_id")
	agentRingAutoAssignInput := object(map[string]*Schema{
		"canary_count":  {Type: "integer"},
		"early_percent": {Type: "integer"},
	})
	agentRingAutoAssignedAgent := object(map[string]*Schema{"agent_id": uuid(), "name": str()}, "agent_id", "name")
	agentRingAutoAssignment := object(map[string]*Schema{
		"canary":      {Type: "array", Items: ref("AgentRingAutoAssignedAgent")},
		"early_count": {Type: "integer"},
		"broad_count": {Type: "integer"},
		"assigned":    {Type: "integer"},
		"rule":        str(),
	}, "canary", "early_count", "broad_count", "assigned", "rule")
	mdmDeviceSchema := object(map[string]*Schema{
		"mdm": {Type: "string", Enum: []string{"intune", "jamf"}},
		// mdm_device_id is a plain string, not a uuid: it is whatever the MDM
		// assigns, and that is the identifier an admin pastes from their console.
		"mdm_device_id": str(), "device_name": str(), "serial_number": str(),
		"transaction_id": str(), "identity_id": uuid(),
		// unknown is NOT failed — an MDM we could not reach tells us nothing.
		"install_state":  {Type: "string", Enum: []string{"ok", "failed", "unknown"}},
		"install_detail": str(), "observed_at": str(),
		// The offline-renewal check (I5): a SCEP device renews by checking in,
		// so a device the MDM has not seen since its certificate's renewal
		// window opened will silently miss its renewal.
		"renewal_not_after": str(), "renewal_at_risk": {Type: "boolean"}, "renewal_detail": str(),
	}, "mdm", "mdm_device_id", "install_state")
	mdmDeviceListSchema := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("MDMDevice")},
		// failed and unobserved are separate counts: one device reported
		// trouble, the other is one nothing has heard from, and a single
		// "unhealthy" number would merge two different problems.
		"failed": {Type: "integer"}, "unobserved": {Type: "integer"},
		// at-risk is counted apart from failed: nothing failed yet, and that
		// is exactly the problem.
		"renewal_at_risk": {Type: "integer"}, "guidance": str(),
		"total":           {Type: "integer", Description: "the devices that failed, unobserved and renewal_at_risk count; items holds the first 200 of them"},
		"counts_complete": {Type: "boolean", Description: "false when there are more devices than the counts read; total is then the number read"},
	}, "items", "failed", "unobserved", "guidance")
	mdmPollScheduleSchema := object(map[string]*Schema{
		"configured": {Type: "boolean"},
		"mdm":        {Type: "string", Enum: []string{"intune", "jamf"}},
		"base_url":   str(), "token_ref": str(), "required_agent_id": uuid(), "filter": str(),
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		"execution":           {Type: "string", Enum: []string{"relay", ""}},
		"renewal_window_days": {Type: "integer"},
		"client_credentials":  ref("MDMEntraAppRegistration"),
		"jamf_api_client":     ref("MDMJamfAPIClient"),
		"jamf_mobile_devices": {Type: "boolean", Description: "Jamf only: the relay reads the mobile device inventory as well as the computers (N9-L1)"},
		"last_run_at":         str(), "last_error": str(), "guidance": str(),
	}, "configured", "enabled", "guidance")
	mdmPollScheduleInput := object(map[string]*Schema{
		"mdm":      {Type: "string", Enum: []string{"intune", "jamf"}},
		"base_url": str(), "token_ref": str(), "required_agent_id": uuid(), "filter": str(),
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		"execution":           {Type: "string", Enum: []string{"relay", ""}},
		"renewal_window_days": {Type: "integer"},
		"client_credentials":  ref("MDMEntraAppRegistration"),
		"jamf_api_client":     ref("MDMJamfAPIClient"),
		"jamf_mobile_devices": {Type: "boolean", Description: "Jamf only: the relay reads the mobile device inventory as well as the computers; the API role needs Read Mobile Devices (N9-L1)"},
	}, "mdm", "base_url", "token_ref", "interval_seconds")
	mdmJamfAPIClient := object(map[string]*Schema{
		"client_id": {Type: "string", Format: "uuid", Description: "the Jamf Pro API client's client ID; token_ref then holds its client secret"},
	}, "client_id")
	mdmEntraAppRegistration := object(map[string]*Schema{
		"authority":           {Type: "string", Description: "identity platform origin; defaults to https://login.microsoftonline.com"},
		"directory_tenant_id": {Type: "string", Description: "the Entra directory's GUID or a verified domain"},
		"client_id":           uuid(),
	}, "directory_tenant_id", "client_id")
	mdmPollScheduleList := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("MDMPollSchedule")},
		"guidance": str(),
	}, "items", "guidance")
	edgeSegmentPolicySchema := object(map[string]*Schema{
		"segment_id": str(), "segment_name": str(),
		"enabled":                    {Type: "boolean"},
		"attestation_roots":          {Type: "integer"},
		"permitted_dns_domains":      {Type: "array", Items: str()},
		"excluded_dns_domains":       {Type: "array", Items: str()},
		"allowed_key_providers":      {Type: "array", Items: &Schema{Type: "string", Enum: []string{"tpm2", "pkcs11", "software"}}},
		"renewal_enabled":            {Type: "boolean", Description: "hosts may renew a delegation over the agent channel with fresh attestation"},
		"renewal_window_days":        {Type: "integer", Description: "how many days before expiry a renewal opens"},
		"pkcs11_attestation_roots":   {Type: "integer", Description: "how many PKCS#11 token vendor attestation roots the segment pins"},
		"require_pkcs11_attestation": {Type: "boolean", Description: "a PKCS#11 request without the token's attestation is refused"},
		"updated_at":                 {Type: "string", Format: "date-time"},
	}, "segment_id", "enabled", "attestation_roots", "allowed_key_providers", "renewal_enabled", "renewal_window_days", "pkcs11_attestation_roots", "require_pkcs11_attestation", "updated_at")
	edgeSegmentPolicyInput := object(map[string]*Schema{
		"segment_id":                   str(),
		"enabled":                      {Type: "boolean"},
		"attestation_roots_pem":        {Type: "array", Items: str()},
		"permitted_dns_domains":        {Type: "array", Items: str()},
		"excluded_dns_domains":         {Type: "array", Items: str()},
		"allowed_key_providers":        {Type: "array", Items: &Schema{Type: "string", Enum: []string{"tpm2", "pkcs11", "software"}}},
		"renewal_enabled":              {Type: "boolean", Description: "let hosts renew a delegation over the agent channel with fresh attestation (off by default)"},
		"renewal_window_days":          {Type: "integer", Description: "days before expiry a renewal opens, 1-29; 0 takes the 7-day default"},
		"pkcs11_attestation_roots_pem": {Type: "array", Items: str(), Description: "PKCS#11 token vendor attestation roots; a token attestation that reaches one makes a PKCS#11 key hardware-attested"},
		"require_pkcs11_attestation":   {Type: "boolean", Description: "refuse a PKCS#11 request without the token's attestation (needs a pinned vendor root)"},
	}, "enabled")
	edgeDelegationSchema := object(map[string]*Schema{
		"id": str(), "segment_id": str(), "ca_id": str(), "host": str(),
		"common_name": str(), "serial": str(), "certificate_pem": str(),
		"permitted_dns_domains": {Type: "array", Items: str()},
		"excluded_dns_domains":  {Type: "array", Items: str()},
		"attested_key_sha256":   str(),
		"csr_key_sha256":        str(),
		"key_provider":          {Type: "string", Enum: []string{"tpm2", "pkcs11", "software"}},
		"key_storage":           {Type: "string", Enum: []string{"device_bound", "pkcs11", "file"}},
		"key_exportable":        {Type: "boolean"},
		"custody_assurance":     {Type: "string", Enum: []string{"hardware_key_attested", "host_attested_operator_claim", "host_attested_software_exception"}},
		"status":                {Type: "string", Enum: []string{"active", "revoked", "expired"}},
		"not_before":            {Type: "string", Format: "date-time"},
		"not_after":             {Type: "string", Format: "date-time"},
		"revoked_at":            {Type: "string", Format: "date-time"},
		"revoke_reason":         str(),
		"renewed_from":          {Type: "string", Description: "the delegation this one renewed"},
		"renewed_by":            {Type: "string", Description: "the delegation that renewed this one"},
		"token_attestation": object(map[string]*Schema{
			"root_sha256": str(), "serial": str(), "pin_policy": str(), "touch_policy": str(),
		}, "root_sha256"),
	}, "id", "segment_id", "ca_id", "host", "common_name", "serial", "permitted_dns_domains", "csr_key_sha256", "key_provider", "key_storage", "key_exportable", "custody_assurance", "status", "not_before", "not_after")
	edgeDelegationMintInput := object(map[string]*Schema{
		"segment_id": str(), "ca_id": str(), "host": str(), "common_name": str(),
		"ttl_seconds":                 {Type: "integer"},
		"csr_der":                     {Type: "string", Format: "byte"},
		"attestation_credential_json": {Type: "string", Format: "byte"},
		"key_provider":                {Type: "string", Enum: []string{"tpm2", "pkcs11", "software"}},
		"pkcs11_attestation_chain_der": {Type: "array", Items: &Schema{Type: "string", Format: "byte"},
			Description: "the PKCS#11 token's attestation of the CSR's key, leaf first"},
		"smartcard_hsm_attestation": {Type: "object", Description: "A175-L3: a SmartCard-HSM's attestation of the CSR's key in card-verifiable certificates — the authenticated CV request it answered key generation with, and its device and device issuer CA CV certificates; instead of pkcs11_attestation_chain_der",
			Properties: map[string]*Schema{
				"authenticated_request": {Type: "string", Format: "byte"}, "device_cvc": {Type: "string", Format: "byte"}, "dica_cvc": {Type: "string", Format: "byte"},
			}, Required: []string{"authenticated_request", "device_cvc", "dica_cvc"}},
	}, "segment_id", "ca_id", "host", "csr_der", "attestation_credential_json")
	edgeIssuanceSchema := object(map[string]*Schema{
		"serial": str(), "subject": str(),
		"dns_names":          {Type: "array", Items: str()},
		"not_before":         {Type: "string", Format: "date-time"},
		"not_after":          {Type: "string", Format: "date-time"},
		"issued_at":          {Type: "string", Format: "date-time"},
		"reconciled_at":      {Type: "string", Format: "date-time"},
		"within_constraints": {Type: "boolean"},
		"violation":          str(),
	}, "serial", "subject", "not_before", "not_after", "issued_at", "reconciled_at", "within_constraints")
	edgeDelegationDetailSchema := object(map[string]*Schema{
		"delegation": ref("EdgeDelegation"),
		"issuances":  {Type: "array", Items: ref("EdgeIssuance")},
	}, "delegation")
	edgeDelegationRevokeInput := object(map[string]*Schema{
		"reason": str(),
	})
	edgeReconcileInput := object(map[string]*Schema{
		"host":             str(),
		"certificates_pem": {Type: "array", Items: str()},
	}, "certificates_pem")
	edgeReconcileResultSchema := object(map[string]*Schema{
		"reconciled": {Type: "integer"}, "violations": {Type: "integer"},
		"already": {Type: "integer"}, "rejected": {Type: "integer"},
		"guidance": str(),
	}, "reconciled", "violations", "already", "rejected")
	edgeSegmentPolicyList := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("EdgeSegmentPolicy")},
		"guidance": str(),
	}, "items", "guidance")
	edgeDelegationList := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("EdgeDelegation")},
		"guidance": str(),
	}, "items", "guidance")
	adcsDatabaseSummarySchema := object(map[string]*Schema{
		"ca_config": str(),
		"issued":    {Type: "integer"}, "pending": {Type: "integer"}, "revoked": {Type: "integer"},
		"denied": {Type: "integer"}, "failed": {Type: "integer"}, "unknown": {Type: "integer"},
		"unparsed": {Type: "integer"}, "total": {Type: "integer"},
		"rows_read": {Type: "integer"}, "rows_rejected": {Type: "integer"},
		"source": str(), "last_error": str(), "ingested_at": str(),
	}, "ca_config", "issued", "pending", "revoked", "denied", "failed", "unknown", "unparsed", "total", "rows_read", "rows_rejected")
	adcsDatabaseIngestSchema := object(map[string]*Schema{
		"ca_config": str(),
		"rows":      {Type: "array", Items: &Schema{Type: "object", AdditionalProperties: str()}},
		"source":    str(), "last_error": str(),
	}, "ca_config", "rows")
	adcsDatabaseListSchema := object(map[string]*Schema{
		"items":       {Type: "array", Items: ref("ADCSDatabaseSummary")},
		"collections": {Type: "array", Items: ref("ADCSDatabaseCollection")},
		"guidance":    str(),
	}, "items", "collections", "guidance")
	adcsDatabaseCollectRequestSchema := object(map[string]*Schema{
		"ca_config":      {Type: "string", Description: "certsrv's own HOST\\CA-Name identifier for the CA to read"},
		"relay_agent_id": {Type: "string", Format: "uuid", Description: "The domain-joined network relay that runs certutil"},
	}, "ca_config", "relay_agent_id")
	adcsDatabaseCollectionSchema := object(map[string]*Schema{
		"collection_id":  uuid(),
		"ca_config":      str(),
		"relay_agent_id": uuid(),
		"status":         {Type: "string", Enum: []string{"queued", "running", "collected", "failed"}},
		"attempts":       {Type: "integer"},
		"last_error":     str(),
		"requested_at":   timestamp(),
		"completed_at":   timestamp(),
	}, "collection_id", "ca_config", "relay_agent_id", "status", "attempts")
	ticketIntakeSchema := object(map[string]*Schema{
		"configured":   {Type: "boolean"},
		"system":       {Type: "string", Enum: []string{"servicenow", "jira"}},
		"name":         {Type: "string", Description: "Tenant-local schedule name: 1-40 lowercase letters, digits, underscores or hyphens; default when omitted"},
		"owner_field":  str(),
		"instance_url": str(), "token_ref": str(),
		"sn_table":     {Type: "string", Enum: []string{"incident", "sc_req_item", "sc_request", "change_request"}},
		"jira_project": str(), "query": str(),
		"subject_field": str(), "profile_field": str(),
		"requester_field": str(), "justification_field": str(),
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		"allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs":   {Type: "array", Items: str()},
		"last_run_at":            str(), "sweep_id": uuid(), "sweep_started_at": timestamp(), "last_attempt_at": timestamp(),
		"next_cursor": str(), "read_count": {Type: "integer"}, "expected_count": {Type: "integer"},
		"pages_completed": {Type: "integer"}, "coverage_complete": {Type: "boolean"},
		"eligible_count": {Type: "integer"}, "skipped_count": {Type: "integer"},
		"last_error": str(), "guidance": str(),
	}, "configured", "enabled", "read_count", "pages_completed", "coverage_complete", "eligible_count", "skipped_count", "guidance")
	ticketIntakeInput := object(map[string]*Schema{
		"system":       {Type: "string", Enum: []string{"servicenow", "jira"}},
		"name":         {Type: "string", Description: "Tenant-local schedule name: 1-40 lowercase letters, digits, underscores or hyphens; default when omitted"},
		"owner_field":  str(),
		"instance_url": str(), "token_ref": str(),
		"sn_table":     {Type: "string", Enum: []string{"incident", "sc_req_item", "sc_request", "change_request"}},
		"jira_project": str(), "query": str(),
		"subject_field": str(), "profile_field": str(),
		"requester_field": str(), "justification_field": str(),
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		"allow_private_endpoint": {Type: "boolean"},
		"private_egress_cidrs":   {Type: "array", Items: str()},
	}, "system", "instance_url", "token_ref", "subject_field", "profile_field", "interval_seconds")
	mdmTraceStepSchema := object(map[string]*Schema{
		"stage":   {Type: "string", Enum: []string{"requested", "issued", "installed", "renewing"}},
		"outcome": {Type: "string", Enum: []string{"ok", "failed", "pending", "unknown"}},
		"at":      str(), "detail": str(), "source": str(),
	}, "stage", "outcome")
	mdmDeviceTraceSchema := object(map[string]*Schema{
		"trace": object(map[string]*Schema{
			"device_id": str(), "mdm_device_id": str(), "mdm": str(), "device_name": str(),
			"serial_number": str(), "transaction_id": str(),
			"steps": {Type: "array", Items: ref("MDMTraceStep")},
			// broke_at names the FIRST failed stage; reporting the last would
			// send an operator to the symptom rather than the cause.
			"broke_at": str(), "summary": str(),
		}, "steps", "summary"),
		"guidance": str(),
	}, "trace", "guidance")
	issuanceRequestIssuer := object(map[string]*Schema{
		"source": {Type: "string", Enum: []string{endpointIssuerPlatform, endpointIssuerPrivate, endpointIssuerExternal}},
		"id":     str(), "name": str(),
	}, "source", "id", "name")
	issuanceRequestCSRIdentifiers := object(map[string]*Schema{
		"common_name": str(), "dns_names": {Type: "array", Items: str()},
		"ip_addresses": {Type: "array", Items: str()}, "email_addresses": {Type: "array", Items: str()},
		"uris": {Type: "array", Items: str()}, "requested_ekus": {Type: "array", Items: str()},
		"key_algorithm": str(), "key_bits": {Type: "integer", Description: "Public key size in bits, when known."}, "spki_sha256": str(), "csr_sha256": str(),
	}, "common_name", "dns_names", "ip_addresses", "email_addresses", "uris", "requested_ekus", "key_algorithm", "spki_sha256", "csr_sha256")
	issuanceRequestSchema := object(map[string]*Schema{
		"issue_approvals_required": {Type: "integer", Description: "How many people besides the requester must approve the signing of an approved request. Absent when signing needs no decision of its own."},
		"issue_approvals":          {Type: "integer", Description: "How many of them have approved."},
		"issue_covered_by":         approvalCoverSchema(),
		"certificate_id":           {Type: "string", Format: "uuid", Description: "On a read of one issued request, the certificate that it got."},
		"issuance_status":          {Type: "string", Description: "On approval queue reads, the exact signing operation, separate from approval. Absent until a matching transition exists. Values include issuing, issuance_failed, issuance_unconfirmed and issued."},
		"issuance_failure_code":    {Type: "string", Description: "Safe local category for the last observed failed attempt. Check the named issuer before considering a retry."},
		"issuance_failure_detail":  {Type: "string", Description: "The sentence of the certificate profile rule that refused the request, when issuance_failure_code is certificate_profile_refused. At most 512 bytes."},
		"vault_audit_reference":    {Type: "string", Description: "Opaque X-Correlation-Id lookup hint for this Vault signing operation. Earlier versions may omit the header. A match or a missing entry cannot authorize another signature."},
		"id":                       uuid(), "tenant_id": uuid(), "subject": str(), "owner_id": uuid(), "profile": str(),
		"requester": str(), "justification": str(), "origin": str(), "ticket_ref": str(),
		"issuer":                      ref("IssuanceRequestIssuer"),
		"csr_identifiers":             ref("IssuanceRequestCSRIdentifiers"),
		"csr_supplied":                {Type: "boolean"},
		"requested_ttl_seconds":       {Type: "integer", Description: "Current requested certificate lifetime for a pending or approved request: the pinned rule's default lifetime, or 30 days, before a signing policy limit. The request deadline is expires_at."},
		"profile_limited_ttl_seconds": {Type: "integer", Description: "Maximum requested lifetime after applying the exact pinned rule, in seconds. The issuing authority may shorten it. Omitted for closed requests or unavailable rules."},
		"profile_inactive":            {Type: "boolean", Description: "The pinned certificate rule is no longer active or available. Open a new request against the current rule."},
		// status is an enum drawn from issuancerequest.States, the same list the
		// server validates against — a hand-copied second enum drifts, and the
		// one that drifts accepts a state the other rejects.
		"status":     {Type: "string", Enum: append([]string(nil), issuancerequest.States...)},
		"decided_by": str(), "sole_operator": {Type: "boolean"}, "decision_reason": str(), "decided_at": str(),
		"identity_id": uuid(), "issued_by": str(), "issued_at": str(),
		"expires_at": str(), "created_at": str(),
	}, "id", "tenant_id", "subject", "requester", "status", "expires_at", "created_at")
	issuanceRequestInput := object(map[string]*Schema{
		"subject": str(), "owner_id": uuid(), "profile": str(), "csr_pem": str(), "justification": str(),
		"origin": str(), "ticket_ref": str(), "issuer": ref("EndpointIssuer"),
	}, "subject", "owner_id")
	issuanceRequestPreview := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "subject": str(), "owner_id": uuid(),
		"owner_name": str(), "owner_kind": str(), "profile": str(), "profile_name": str(),
		"issuer":          ref("EndpointIssuer"),
		"profile_version": {Type: "integer"}, "requester": str(), "csr_supplied": {Type: "boolean"},
		"requested_ttl_seconds":       {Type: "integer", Description: "Lifetime the selected rule asks for: its default lifetime, or 30 days."},
		"lifetime_reason":             {Type: "string", Description: "Why the lifetime is shorter than requested; empty when it is not."},
		"protected_by":                {Type: "string", Description: "Which rule protects the asked names, when one does, and who decides: somebody else who may issue certificates"},
		"profile_limited_ttl_seconds": {Type: "integer", Description: "Lifetime the certificate gets after applying the selected rule, in seconds. The issuing authority may shorten it."},
		"key_origin":                  {Type: "string", Enum: []string{"requester_csr", "deprecated_control_plane_generation"}},
		"approval_required":           {Type: "boolean"}, "approval_permission": str(),
		"issuance_permissions":     {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"submission_effects":       {Type: "array", Items: str()},
		"steps":                    {Type: "array", Items: str()}, "warnings": {Type: "array", Items: str()},
		"blockers": {Type: "array", Items: str()}, "guidance": str(),
	}, "ready", "subject", "owner_id", "requester", "csr_supplied", "key_origin",
		"approval_required", "approval_permission", "issuance_permissions", "preview_writes",
		"preview_external_effects", "submission_effects", "steps", "warnings", "blockers", "guidance")
	issuanceDecisionInput := object(map[string]*Schema{
		"reason": str(), "identity_id": uuid(), "single_operator": {Type: "boolean"},
	})
	issuanceRequestListSchema := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("IssuanceRequest")},
		// open is separate from the item count: one number cannot say whether a
		// queue needs attention or is merely long with history.
		"open":  {Type: "integer", Description: "Requests waiting for a decision, counted over every request."},
		"total": {Type: "integer", Description: "Every request of the tenant; the list holds the newest 200."}, "guidance": str(),
	}, "items", "open", "total", "guidance")
	issuanceRequestIssuerList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("EndpointIssuer")},
	}, "items")
	issuanceRequestPreparation := object(map[string]*Schema{
		"request": ref("IssuanceRequest"), "identity": ref("Identity"),
		"csr_pem": str(), "issue_idempotency_key": str(),
	}, "request", "identity", "issue_idempotency_key")
	cmdbReconcileScheduleInput := object(map[string]*Schema{
		"instance_url": str(), "token_ref": str(), "ci_query": str(),
		"allow_private_endpoint": {Type: "boolean"},
		"interval_seconds":       {Type: "integer"}, "enabled": {Type: "boolean"},
		"execution": {Type: "string", Enum: []string{"relay"}},
	}, "instance_url", "token_ref", "interval_seconds")
	cmdbReconcileSchedule := object(map[string]*Schema{
		// configured is separate from enabled: "never set up" and "set up and
		// paused" are different operator states, and one flag merges them.
		"configured": {Type: "boolean"}, "instance_url": str(), "token_ref": str(),
		"ci_query": str(), "allow_private_endpoint": {Type: "boolean"},
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		// Scheduled external reads are relay-only: the control plane commits the
		// intent and ingests a signed observation, but never dials the CMDB.
		"execution": {Type: "string", Enum: []string{"relay", ""}},
		// last_error is served rather than only logged: a sync failing for a week
		// otherwise looks identical to one that found nothing to do.
		"last_run_at": str(), "last_error": str(),
		"sweep_id": uuid(), "sweep_started_at": timestamp(), "last_attempt_at": timestamp(),
		"next_cursor": str(), "read_count": {Type: "integer"}, "expected_count": {Type: "integer"},
		"pages_completed": {Type: "integer"}, "coverage_complete": {Type: "boolean"},
		"coverage_status": {Type: "string", Enum: []string{"not_configured", "paused", "not_started", "in_progress", "failed", "complete"}},
		"removed_count":   {Type: "integer"}, "changed_count": {Type: "integer"},
		"guidance": str(),
	}, "configured", "enabled", "read_count", "pages_completed", "coverage_complete", "coverage_status", "removed_count", "changed_count", "guidance")
	controlPlaneKeygenEvidence := object(map[string]*Schema{
		"control_plane_certificates":     {Type: "integer", Description: "Certificates whose custody, recorded or derived from the retained issuance event, says the control plane generated the key."},
		"unrecorded_served_certificates": {Type: "integer", Description: "Certificates from a path that could have generated the key in the control plane whose origin is still unrecorded; any could have had a server-generated key."},
		"workload_api_socket":            {Type: "boolean", Description: "The compatibility Workload API socket was configured for this tenant."},
		"deprecation_events":             {Type: "integer", Description: "The tenant's retained records of a generator run: issuance.server_side_keygen events, and compatibility socket uses that issued an X.509-SVID."},
	}, "control_plane_certificates", "unrecorded_served_certificates", "workload_api_socket", "deprecation_events")
	revocationProbeNow := object(map[string]*Schema{
		"queued":   {Type: "boolean", Description: "False when a request in the same minute already queued this probe; requests inside one minute share it."},
		"bucket":   {Type: "string", Description: "The request's probe bucket (manual:<minute>), which its relay observations carry."},
		"guidance": str(),
	}, "queued", "bucket", "guidance")
	// A162-L5: a revocation an AD CS issuer's relay has not finished, and why.
	revocationRelayWait := object(map[string]*Schema{
		"revocation_id":  str(),
		"serial":         {Type: "string", Description: "The certificate serial the relay revokes: lower-case hex without separators."},
		"ca_config":      {Type: "string", Description: "The certsrv CA the relay revokes at (host\\CA name)."},
		"issuer_id":      str(),
		"issuer_name":    str(),
		"relay":          {Type: "string", Description: "The relay's enrolled name."},
		"relay_agent_id": {Type: "string", Description: "The exact agent the attempt is pinned to."},
		"relay_presence": {Type: "string", Enum: []string{"never_seen", "online", "stale", "unreported", "offboarded", "clock_skew"},
			Description: "never_seen: no agent has ever reported under the relay's name; otherwise the agent's presence."},
		"relay_last_seen_at": timestamp(),
		"state": {Type: "string", Enum: []string{"waiting_for_relay", "relay_working"},
			Description: "waiting_for_relay until the relay takes the attempt; relay_working while it holds it."},
		"attempt":           {Type: "integer", Description: "This attempt: one more than the relay's failed attempts."},
		"last_error":        {Type: "string", Description: "The relay's reason for the newest failed attempt."},
		"queued_at":         timestamp(),
		"attempt_queued_at": timestamp(),
	}, "revocation_id", "serial", "ca_config", "relay", "relay_agent_id", "relay_presence", "state", "attempt", "queued_at", "attempt_queued_at")
	revocationRelayWaits := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("RevocationRelayWait")},
		"guidance": str(),
	}, "items", "guidance")
	controlPlaneKeygen := object(map[string]*Schema{
		"decided": {Type: "boolean", Description: "False for a tenant that predates the switch and has not been decided yet; it keeps the behavior it had (allowed)."},
		"enabled": {Type: "boolean", Description: "Whether the control plane may generate a subject private key for a requester in this tenant."},
		"source":  {Type: "string", Enum: []string{"registration", "upgrade", "operator"}, Description: "registration: a new tenant starts off; upgrade: a tenant that predates the switch, decided once from its own use; operator: a change with a reason."},
		"reason":  str(), "set_by": str(), "set_at": timestamp(),
		"evidence":                 controlPlaneKeygenEvidence,
		"control_plane_identities": {Type: "integer", Description: "Active certificates whose key the control plane generated; their renewals need control-plane key generation."},
		"paths":                    {Type: "array", Items: str(), Description: "The generators this switch governs."},
		"guidance":                 str(),
	}, "decided", "enabled", "control_plane_identities", "paths", "guidance")
	controlPlaneKeygenInput := object(map[string]*Schema{
		"enabled": {Type: "boolean"},
		"reason":  {Type: "string", Description: "Why the tenant changes it; recorded in the event (up to 512 bytes)."},
	}, "enabled", "reason")
	acmeCAAPolicy := object(map[string]*Schema{
		"enforced":      {Type: "boolean", Description: "True when an issuer is set: every ACME order in this tenant is checked against live CAA records before it is finalized."},
		"issuer_domain": {Type: "string", Description: "The CA identifier CAA records must name, for example ca.example.com. Empty means no tenant-wide check."},
		"set_by":        str(), "set_at": timestamp(), "guidance": str(),
	}, "enforced", "issuer_domain", "guidance")
	acmeCAAPolicyInput := object(map[string]*Schema{
		"issuer_domain": {Type: "string", Description: "The CA identifier CAA records must name; an empty string turns the tenant-wide check off."},
	}, "issuer_domain")
	// A registered approval store can record reviews even when new changes
	// do not require one. Absence of this field is not an enforcement verdict.
	secretChangePolicy := &Schema{Type: "boolean", Description: "Whether the server requires review for new rotation, recovery, deletion and restoration requests in the built-in secret store. Initial creation and one-time shares are separate. Omitted on the setup endpoint if this store is unavailable."}
	secretMetaList := list("SecretMeta")
	secretMetaList.Properties["secret_change_approval_required"] = secretChangePolicy
	singleOperator := object(map[string]*Schema{
		"only_operator":                   {Type: "boolean", Description: "True when nobody else can decide anything that the caller can decide, whether or not the mode is on. With the mode off, such a caller's own requests wait for an approver who does not exist."},
		"sole_operator_standing":          {Type: "boolean", Description: "True when the caller currently has sole-operator standing for every kind of request they can decide (see kinds for each one). Each approval still checks its required permission and tenant membership at decision time."},
		"secret_change_approval_required": secretChangePolicy,
		"configured":                      {Type: "boolean", Description: "True once an administrator has made the setting; false means it was never made and reads as off."},
		"enabled":                         {Type: "boolean", Description: "True when the only operator of this tenant may approve their own requests."},
		"set_by":                          str(), "set_at": timestamp(),
		"available":           {Type: "boolean", Description: "False when the deployment runs ca.governance_mode regulated, or while this tenant runs zero-trust approval mode; the setting cannot be turned on there."},
		"zero_trust_approval": {Type: "boolean", Description: "True while this tenant's own approver key is pinned in the signer. The setting then cannot be turned on and gives no standing."},
		"guidance":            str(),
		"kinds": {Type: "array", Description: "For each kind of request, whether the caller may approve their own request of that kind alone now, and who else can decide it.", Items: object(map[string]*Schema{
			"kind":              {Type: "string", Enum: singleOperatorKindNames()},
			"title":             {Type: "string", Description: "What the kind covers, in a sentence."},
			"may_approve_alone": {Type: "boolean", Description: "True when the mode is on and applies, the caller holds the right that decides this kind, and nobody else does."},
			"others_who_decide": {Type: "array", Items: str(), Description: "The first few people besides the caller who can decide this kind. Any of them ends the caller's standing for it."},
			"you_can_decide":    {Type: "boolean", Description: "True when the caller holds the right that decides this kind."},
			"operations":        {Type: "array", Items: str(), Description: "The approval queue's resource and action pairs, such as identity/issue, that belong to this kind. Empty for a kind that has its own screen."},
		}, "kind", "title", "may_approve_alone", "others_who_decide", "operations", "you_can_decide")},
	}, "configured", "enabled", "set_by", "set_at", "available", "guidance", "kinds")
	tenantSetupChecklist := object(map[string]*Schema{
		"organization_name": {Type: "string"}, "organization_named": {Type: "boolean"},
		"setup_issuer_source": {Type: "string", Enum: []string{"", "deferred", endpointIssuerPrivate, endpointIssuerExternal}, Description: "The administrator's choice for the first certificate. Empty before a choice is made."},
		"setup_issuer_id":     {Type: "string", Description: "Exact tenant authority ID selected for setup; empty when deferred."},
		"guide_complete":      {Type: "boolean"}, "key_backup_confirmed": {Type: "boolean"},
		"first_workload_certificate": {Type: "boolean"}, "agent_seen": {Type: "boolean"},
		"recording_notices": {Type: "array", Items: str()}, "ca_configured": {Type: "boolean"}, "second_administrator": {Type: "boolean", Description: "Independent approvals are arranged: the tenant chose single-operator mode, or at least two active members can administer or approve."}, "identity_provider_configured": {Type: "boolean", Description: "An external browser login method is configured on the control plane."},
	}, "organization_name", "organization_named", "guide_complete", "key_backup_confirmed", "first_workload_certificate", "agent_seen", "ca_configured", "second_administrator", "identity_provider_configured")
	singleOperatorInput := object(map[string]*Schema{
		"enabled": {Type: "boolean", Description: "True to let the only operator of this tenant approve their own requests; false to require another approver."},
		"reason":  {Type: "string", MaxLength: maxSingleOperatorReason, Description: "Why; recorded with the change."},
	}, "enabled")
	localPassphraseChange := object(map[string]*Schema{
		"current_passphrase": {Type: "string", Format: "password", MaxLength: 512, Description: "The passphrase being replaced."},
		"new_passphrase":     {Type: "string", Format: "password", MinLength: 12, MaxLength: 512, Description: "The new passphrase: at least 12 characters, and not the user name."},
	}, "current_passphrase", "new_passphrase")
	localPassphraseChanged := object(map[string]*Schema{
		"changed": {Type: "boolean", Description: "Always true. Every other session of the account was ended and this browser was given a new one."},
	}, "changed")
	providerPermissions := object(map[string]*Schema{
		"configured": {Type: "boolean", Description: "True once an administrator of this tenant has set a class; false means every class is at its default."},
		"claimed":    {Type: "boolean", Description: "True once this tenant has at least one active member. Until then every class is allow so the provider can set the tenant up."},
		"operations": {Type: "object", AdditionalProperties: str(), Description: "Every class (read, configure, brand, export, enroll, suspend, offboard, release) mapped to its effective mode, allow or refuse."},
		"set_by":     str(), "set_at": timestamp(), "guidance": str(),
		"work_roles":           {Type: "array", Items: str(), Description: "Roles the provider's staff may work with under their own names. Empty until the tenant names one."},
		"max_host_token_hours": {Type: "integer", Description: "The longest a token made on the deployment host for this tenant may live once its own people hold it."},
		"work":                 {Type: "array", Items: ref("ProviderWorkSession"), Description: "The newest work sessions of the provider's staff."},
		"host_actions": {Type: "array", Description: "What the provider did here from its host, and emergency access that ran out, in the last 30 days, newest first.", Items: object(map[string]*Schema{
			"action": str(), "by": str(), "subject": str(), "scopes": {Type: "array", Items: str()}, "expires_at": timestamp(), "reason": str(), "at": timestamp(),
		}, "action", "by", "subject", "reason", "at")},
		"role_choices": {Type: "array", Description: "Every role the tenant may allow, with what the provider's staff could then do.", Items: object(map[string]*Schema{
			"name": str(), "custom": {Type: "boolean"}, "can": {Type: "array", Items: str()},
		}, "name", "custom", "can")},
	}, "configured", "claimed", "operations", "set_by", "set_at", "guidance", "work_roles", "max_host_token_hours", "work", "role_choices", "host_actions")
	providerWorkSession := object(map[string]*Schema{
		"id": uuid(), "operator_id": str(), "operator": str(), "role": str(), "reason": str(),
		"opened_at": timestamp(), "expires_at": timestamp(), "ended_at": timestamp(), "ended_by": str(),
		"made": {Type: "array", Items: object(map[string]*Schema{"at": timestamp(), "action": str(), "path": str()}, "at", "action", "path"),
			Description: "The first 50 changes of the session. The list of its changes has every one."},
	}, "id", "operator_id", "operator", "role", "reason", "opened_at", "expires_at")
	providerWorkChangeList := object(map[string]*Schema{
		"items":       {Type: "array", Items: object(map[string]*Schema{"at": timestamp(), "action": str(), "path": str()}, "at", "action", "path")},
		"next_cursor": str(),
	}, "items")
	providerPermissionsInput := object(map[string]*Schema{
		"operations":           {Type: "object", AdditionalProperties: str(), Description: "Class to mode (allow or refuse). May name only some classes; the others keep their value."},
		"work_roles":           {Type: "array", Items: str(), Description: "Replaces the roles the provider's staff may work with; an empty list allows none."},
		"max_host_token_hours": {Type: "integer", Description: "0 keeps the default of 24 hours; up to 8760."},
	})
	dnsNameRequest := object(map[string]*Schema{"name": str(), "at": timestamp()}, "name", "at")
	tenantDNSNames := object(map[string]*Schema{
		"fixed_names": {Type: "array", Items: str(), Description: "Names set in the settings file. They cannot be changed here."},
		"names":       {Type: "array", Items: str(), Description: "Names recorded while the product ran."},
		"requested":   {Type: "array", Items: dnsNameRequest, Description: "Names the tenant asked its provider for."},
		"limited":     {Type: "boolean", Description: "Whether the built-in issuing CA signs only assigned names."},
		"can_request": {Type: "boolean", Description: "Whether a provider keeps this tenant and can be asked for more names."},
	}, "fixed_names", "names", "requested", "limited", "can_request")
	dnsNameInput := object(map[string]*Schema{"name": str()}, "name")
	signInGroup := object(map[string]*Schema{
		"group": str(), "roles": {Type: "array", Items: str()},
	}, "group", "roles")
	signInProps := func() map[string]*Schema {
		return map[string]*Schema{
			"issuer":            {Type: "string", Description: "The identity provider's https address."},
			"client_id":         str(),
			"client_secret_ref": {Type: "string", Description: "secret://sign-in/<host of the issuer>, a secret in this organization. The secret itself is never sent here."},
			"groups_claim":      {Type: "string", Description: "The claim that lists a person's groups; empty means groups."},
			"scopes":            {Type: "array", Items: str()},
			"groups":            {Type: "array", Items: signInGroup, Description: "Which groups get which roles. Nobody else gets in."},
		}
	}
	signInSettingsProps := signInProps()
	signInSettingsProps["kind"] = &Schema{Type: "string", Enum: []string{"own", "group"}}
	signInSettings := object(signInSettingsProps, "kind", "groups")
	tenantSignInInput := object(signInProps(), "issuer", "client_id", "groups")
	tenantSignIn := object(map[string]*Schema{
		"fixed_mappings": {Type: "array", Items: object(map[string]*Schema{"subject": str(), "claim": str(), "group": str(),
			"tenant_id": str(), "roles": {Type: "array", Items: str()}}, "tenant_id"), Description: "Lines of the settings file that lead to this organization. They cannot be changed here."},
		"live":          signInSettings,
		"draft":         signInSettings,
		"draft_version": {Type: "integer"},
		"tested":        {Type: "boolean", Description: "A test sign-in of the draft let an administrator in."},
		"used":          {Type: "boolean", Description: "Somebody has signed in through the recorded way."},
		"sign_in_path":  str(),
		"test_path":     str(),
		"recordable":    {Type: "boolean", Description: "Whether this organization records its own sign-in while the product runs. When false, the settings file of the installation decides."},
	}, "fixed_mappings", "draft_version", "tested", "used", "recordable", "sign_in_path", "test_path")
	uncertainDelivery := object(map[string]*Schema{
		"ref":                       {Type: "integer", Format: "int64", Description: "The tenant's own reference for this delivery, the value the release route takes. It is not a deployment-wide row number."},
		"destination":               str(),
		"purpose":                   {Type: "string", Description: "What the delivery was for, in plain words, with the identity, certificate, secret or channel it concerned where the queued command names one."},
		"state":                     {Type: "string", Description: "The delivery's queue state."},
		"attempts":                  {Type: "integer"},
		"unresolved_markers":        {Type: "integer", Description: "Delivery attempts whose outcome is unknown: the remote system received the request and nothing says how it ended."},
		"unresolved_agent_attempts": {Type: "integer", Description: "Agent attempts with neither a verified signed receipt nor an operator abandon record."},
		"unresolved":                {Type: "integer"},
		"oldest_at":                 timestamp(),
		"age_seconds":               {Type: "integer"},
		"blocks_offboarding":        {Type: "boolean", Description: "True while this row refuses suspending or erasing the tenant."},
		"blocks_restore":            {Type: "boolean", Description: "True while this row refuses an in-place full restore."},
		"releasable":                {Type: "boolean", Description: "False while a worker or agent may still be running the work; never true by time alone."},
		"not_releasable_because":    str(),
		"release": object(map[string]*Schema{
			"approval_request_id": {Type: "string", Format: "uuid"},
			"approved":            {Type: "boolean", Description: "True when the release waits only for you, its requester, to complete it."},
		}, "approval_request_id", "approved"),
	}, "ref", "destination", "purpose", "state", "attempts", "unresolved_markers", "unresolved_agent_attempts", "unresolved", "oldest_at", "age_seconds", "blocks_offboarding", "blocks_restore", "releasable")
	uncertainDeliveryList := object(map[string]*Schema{
		"items": {Type: "array", Items: uncertainDelivery}, "next_cursor": {Type: "string", Description: "Sealed cursor for the next page; absent on the last page."},
	}, "items")
	uncertainDeliveryReleaseInput := object(map[string]*Schema{
		"reason":              {Type: "string", Description: "Why the delivery is released (at most 1024 bytes). Recorded with the approvers. Required to open the request; with approval_request_id, omit it to keep the reason of the request."},
		"acknowledge":         {Type: "string", Description: "Must be exactly: the remote system may have completed this work. Required to open the request."},
		"approval_request_id": {Type: "string", Format: "uuid", Description: "The approved request from the first call. Omit it to open the request."},
	})
	uncertainDeliveryRelease := object(map[string]*Schema{
		"state":                    {Type: "string", Description: "pending_approval while the request awaits review; released once it is recorded."},
		"ref":                      {Type: "integer", Format: "int64"},
		"destination":              str(),
		"approval_request_id":      str(),
		"intent_digest":            str(),
		"approval_status":          str(),
		"required_approvals":       {Type: "integer"},
		"approval_count":           {Type: "integer"},
		"expires_at":               timestamp(),
		"released_markers":         {Type: "integer", Description: "Outcome-uncertain markers cleared (or, while pending, that this request covers)."},
		"abandoned_agent_attempts": {Type: "array", Items: &Schema{Type: "integer"}},
		"released_by":              str(),
		"approvers":                {Type: "array", Items: str()},
		"sole_operator":            {Type: "boolean", Description: "True when the requester approved their own request under single-operator mode."},
		"released_at":              timestamp(),
		"next":                     str(),
	}, "state", "ref", "destination", "approval_request_id", "intent_digest", "approval_status", "required_approvals", "approval_count", "expires_at", "released_markers", "abandoned_agent_attempts", "sole_operator", "next")
	providerAccessPolicy := object(map[string]*Schema{
		"configured": {Type: "boolean"}, "require_tenant_consent": {Type: "boolean", Description: "A95: the Provider may use an emergency grant only after this tenant records the configured approvals and no denial for it."},
		"approvals": {Type: "integer"}, "set_by": str(), "set_at": timestamp(), "guidance": str(),
	}, "configured", "require_tenant_consent", "approvals", "guidance")
	providerAccessPolicyInput := object(map[string]*Schema{
		"require_tenant_consent": {Type: "boolean"}, "approvals": {Type: "integer", Description: "Distinct approving subjects required; default 2."},
	}, "require_tenant_consent")
	providerAccessRequest := object(map[string]*Schema{
		"grant_id": str(), "operator_email": str(), "reason": str(), "requested_at": timestamp(), "expires_at": timestamp(),
		"approvals": {Type: "integer"}, "denied": {Type: "boolean"},
	}, "grant_id", "requested_at", "expires_at", "approvals", "denied")
	providerAccessRequestList := object(map[string]*Schema{"items": {Type: "array", Items: providerAccessRequest}}, "items")
	providerAccessConsent := object(map[string]*Schema{
		"grant_id": str(), "subject": str(), "approve": {Type: "boolean"}, "reason": str(), "decided_at": timestamp(),
	}, "grant_id", "subject", "approve", "decided_at")
	providerAccessConsentList := object(map[string]*Schema{"items": {Type: "array", Items: providerAccessConsent}}, "items")
	providerAccessConsentInput := object(map[string]*Schema{
		"approve": {Type: "boolean"}, "reason": {Type: "string", Description: "Required for a denial; the Provider reads it."},
	}, "approve")
	cmdbReconcileRunNow := object(map[string]*Schema{
		"started":  {Type: "boolean", Description: "A87: a fresh sweep was dispatched as the scheduler's own durable network-relay job."},
		"sweep_id": str(),
		"detail":   str(),
		"schedule": ref("CMDBReconcileSchedule"),
	}, "started", "detail", "schedule")
	ownershipResolveInput := object(map[string]*Schema{"resolution": str()}, "resolution")
	ownershipConflictList := object(map[string]*Schema{
		"next_cursor": str(),
		"items":       {Type: "array", Items: ref("OwnershipConflict")},
		"refused":     {Type: "integer"},
		"guidance":    str(),
	}, "items", "refused", "guidance")
	graphImpact := object(map[string]*Schema{
		"node":     ref("GraphNode"),
		"affected": {Type: "array", Items: ref("GraphNode")},
		"by_kind":  {Type: "object"},
		"paths":    {Type: "array", Items: ref("GraphEvidencePath")},
	}, "node", "affected", "by_kind", "paths")
	outboxReconciliationConflict := object(map[string]*Schema{
		"id": str(), "tenant_id": uuid(), "source_event_id": str(),
		"source_event_sequence": {Type: "integer"}, "source_event_type": str(),
		"idempotency_key": str(), "existing_outbox_id": {Type: "integer"},
		"existing_destination": str(), "existing_effect_lane": str(),
		"existing_payload_sha256": str(), "existing_required_agent_role": str(),
		"existing_required_agent_id": str(), "candidate_destination": str(),
		"candidate_effect_lane": str(), "candidate_payload_sha256": str(),
		"candidate_required_agent_role": str(), "candidate_required_agent_id": str(),
		"reason": str(), "status": {Type: "string", Enum: []string{"quarantined"}},
		"detected_at": timestamp(),
	}, "id", "tenant_id", "source_event_id", "source_event_sequence", "source_event_type",
		"idempotency_key", "existing_outbox_id", "existing_destination", "existing_effect_lane",
		"existing_payload_sha256", "candidate_destination", "candidate_effect_lane",
		"candidate_payload_sha256", "reason", "status", "detected_at")
	outboxReconciliationConflictList := object(map[string]*Schema{
		"items":    {Type: "array", Items: ref("OutboxReconciliationConflict")},
		"guidance": str(),
	}, "items", "guidance")
	incidentExecution := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "compromised_identity_id": uuid(),
		"replacement_identity_id": uuid(), "connector_delivery_id": uuid(),
		"status": str(), "phase": str(), "reason": str(), "blast_radius": ref("GraphImpact"),
		"revocation_status": str(), "evidence_bundle_format": str(), "evidence_bundle": str(),
		"failed_targets": {Type: "array", Items: str()}, "rollback_refs": {Type: "array", Items: str()},
		"idempotency_key": str(), "created_by": str(), "created_at": timestamp(), "updated_at": timestamp(),
		"replacement_identity": ref("Identity"), "connector_delivery": ref("ConnectorDelivery"),
	}, "id", "tenant_id", "compromised_identity_id", "status", "phase", "blast_radius", "failed_targets", "rollback_refs", "created_at", "updated_at")
	fleetReissuanceRun := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "issuer_id": uuid(),
		"migration_run_id": uuid(), "replacement_authority_id": uuid(),
		"mode":                      {Type: "string", Enum: []string{"legacy", "live", "game_day"}},
		"plan_digest":               str(),
		"exact_trust_store_ids":     {Type: "array", Items: str()},
		"exact_trust_hosts":         {Type: "array", Items: str()},
		"candidate_trust_store_ids": {Type: "array", Items: str()},
		"candidate_trust_hosts":     {Type: "array", Items: str()},
		"status":                    str(), "phase": str(), "reason": str(), "batch_size": {Type: "integer"},
		"batch_count": {Type: "integer"}, "next_batch_index": {Type: "integer"},
		"halted_reason": str(), "connector": str(), "target": str(),
		"graph_impact":                           ref("GraphImpact"),
		"graph_enumeration_live_identities":      {Type: "integer"},
		"graph_enumeration_missing_identity_ids": {Type: "array", Items: uuid()},
		"revocation_publication": object(map[string]*Schema{
			"observed": {Type: "boolean"}, "fresh": {Type: "integer"}, "expiring": {Type: "integer"},
			"stale": {Type: "integer"}, "unreachable": {Type: "integer"}, "current": {Type: "boolean"},
		}),
		"affected_identity_ids":    {Type: "array", Items: uuid()},
		"replacement_identity_ids": {Type: "array", Items: uuid()},
		"revoked_identity_ids":     {Type: "array", Items: uuid()},
		"connector_delivery_ids":   {Type: "array", Items: uuid()},
		"batches":                  {Type: "array", Items: ref("FleetReissuanceBatch")},
		"health_gates":             {Type: "array", Items: ref("FleetReissuanceHealthGate")},
		"failed_targets":           {Type: "array", Items: str()},
		"rollback_refs":            {Type: "array", Items: str()},
		"evidence_bundle_format":   str(), "evidence_bundle": str(),
		"idempotency_key": str(), "created_by": str(), "created_at": timestamp(), "updated_at": timestamp(),
		"replacement_identities": {Type: "array", Items: ref("Identity")},
		"connector_deliveries":   {Type: "array", Items: ref("ConnectorDelivery")},
		"sites":                  {Type: "array", Items: ref("FleetReissuanceSite")},
		"awaiting_confirmation":  str(),
		"can_revoke_replaced":    {Type: "boolean"},
		"revocation_started":     {Type: "boolean"},
		"anchors": {Type: "array", Items: object(map[string]*Schema{
			"agent_id": str(), "host_name": str(), "path": str(), "detail": str(), "command": str(), "at": timestamp(),
			"state": {Type: "string", Enum: []string{anchorCanRemove, anchorBlocked, anchorRemoving, anchorRemoved, anchorFailed, anchorByHand}},
		}, "agent_id", "host_name", "path", "state")},
	}, "id", "tenant_id", "issuer_id", "mode", "exact_trust_store_ids", "exact_trust_hosts",
		"candidate_trust_store_ids", "candidate_trust_hosts", "status", "phase", "batch_size",
		"batch_count", "next_batch_index", "graph_impact", "affected_identity_ids",
		"replacement_identity_ids", "revoked_identity_ids", "batches", "health_gates",
		"rollback_refs", "created_at", "updated_at")
	fleetReissuanceEvidence := object(map[string]*Schema{
		"run_id": uuid(), "evidence_bundle_format": str(), "evidence_bundle": str(),
		"rollback_refs":  {Type: "array", Items: str()},
		"failed_targets": {Type: "array", Items: str()},
		"exported_at":    timestamp(),
	}, "run_id", "evidence_bundle_format", "evidence_bundle", "rollback_refs", "exported_at")
	itsmTicket := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "provider": str(), "destination": str(),
		"table": str(), "status": str(), "outbox_id": {Type: "integer"},
		"idempotency_key": str(), "created_at": timestamp(),
	}, "id", "tenant_id", "provider", "destination", "table", "status", "outbox_id", "idempotency_key", "created_at")
	graphQueryRequest := object(map[string]*Schema{
		"query": {Type: "string", MinLength: 1, Description: "Read-only Cypher-style MATCH path, optional WHERE equality predicates, and RETURN variables or fields. This is a minimal grammar, not full Cypher; LIMIT is not supported."},
	}, "query")
	graphQueryResult := object(map[string]*Schema{
		"rows": {Type: "array", Items: &Schema{Type: "object"}},
	}, "rows")

	// Advertised capability is derived from what the agent binary can actually
	// collect (internal/agent/discovery.ShippedSourceKinds), and enable_flags
	// names the flags that switch each source on — a listed source with flags
	// collects nothing until an operator configures it.
	agentDiscoveryCapability := object(map[string]*Schema{
		"enable_flags":      {Type: "array", Items: str()},
		"source_kind":       str(),
		"label":             str(),
		"reported_over":     str(),
		"metadata_only":     {Type: "boolean"},
		"private_key_bytes": {Type: "boolean"},
	}, "source_kind", "label", "reported_over", "metadata_only", "private_key_bytes")
	agentPresence := object(map[string]*Schema{
		"state":         {Type: "string", Enum: []string{"online", "stale", "unreported", "offboarded", "clock_skew"}},
		"online":        {Type: "boolean"},
		"evaluated_at":  timestamp(),
		"fresh_until":   timestamp(),
		"offline_since": {Type: "string", Format: "date-time", Description: "When this server first had no heartbeat of the agent to rely on: the last heartbeat, or the start of this server when that is later. Present for a stale agent."},
		"detail":        str(),
	}, "state", "online", "evaluated_at", "detail")
	agent := object(map[string]*Schema{
		"first_heartbeat_at": {Type: "string", Format: "date-time", Description: "Control-plane time of the first recorded authenticated heartbeat. Omitted until observed."},
		"id":                 uuid(), "name": str(), "status": str(), "version": str(), "last_seen_at": timestamp(),
		"presence":      ref("AgentPresence"),
		"offboarded_at": timestamp(), "offboarded_by": str(), "offboard_reason": str(),
		"inventory_report_path":  str(),
		"discovery_capabilities": {Type: "array", Items: ref("AgentDiscoveryCapability")},
		// Capability grant projected from the agent's certificate SANs (epic A2).
		// Not editable here: the role lives in a signed SAN, so an operator
		// changes it with a grant the agent's next renewal signs (A191).
		"roles":       {Type: "array", Items: &Schema{Type: "string", Enum: []string{"host", "network", "observer", "gateway", "session-observer"}}},
		"role_source": {Type: "string", Enum: []string{"certificate", "unreported"}},
		"role_grant":  ref("AgentRoleGrant"),
		// A194: the agent's clock against the control plane's.
		"clock_skew": ref("AgentClockSkew"),
		// A3: what a relay build executes, derived from the agent's shipped
		// census so the console cannot advertise an executor the binary lacks.
		"relay_capabilities": {Type: "array", Items: ref("AgentRelayCapability")},
		// A62: what the enrolled binary itself reported on its newest
		// heartbeat, role-filtered the same way; capability_source says which
		// list describes this agent.
		"reported_capabilities":         {Type: "array", Items: ref("AgentReportedCapability")},
		"capability_source":             {Type: "string", Enum: []string{"reported", "server_census"}},
		"capabilities_reported_at":      timestamp(),
		"reported_executor_version":     str(),
		"upgrade_ring":                  {Type: "string", Description: "Assigned rollout ring. Empty means unassigned. An omitted field on an older server means unknown."},
		"reported_host_tls_probe":       {Type: "boolean"},
		"reported_ssh_trust_readiness":  ref("SSHTrustReadiness"),
		"reported_host_profile_error":   {Type: "string", Description: "The enrolled binary's own reason its host execution profile could not be loaded; absent when it loaded."},
		"reported_pending_report_error": {Type: "string", Description: "The enrolled binary's own reason it has paused job claims: a pending job report it cannot send under its current registration (after re-enrollment, a changed CA bundle or server name, a missing sealing key, or damage), with the remedy; absent while claims run. Work bound to the agent is refused by name until it clears."},
		"reported_relay_ca_bundle": {Type: "object", Description: "A86: the relay's own account of its --relay-ca-bundle: the digest and load time of the bundle in force and the last reload error when the operator's latest replacement was unusable; absent until a relay with a bundle has reported.", Properties: map[string]*Schema{
			"sha256": str(), "loaded_at": timestamp(), "error": str(),
		}, Required: []string{"sha256", "loaded_at"}},
		"reported_relay_egress": {Type: "object", Description: "A190-L1: the relay's own account of the egress policy its job connections follow: restricted when --relay-egress-allow lists destinations, and that list (CIDRs, addresses and address:port pairs, at most 64); truncated when the recorded list is shorter than the relay's. Link-local, cloud metadata, unspecified and multicast addresses are refused either way. Absent until a relay that claims jobs has reported.", Properties: map[string]*Schema{
			"restricted": {Type: "boolean"}, "allow": {Type: "array", Items: str()}, "truncated": {Type: "boolean"},
		}, Required: []string{"restricted", "allow"}},
		// A66/A67: the jobs this agent holds under an unexpired lease and the
		// per-agent quota (0 = none) the channel enforces on new claims.
		"live_claims":         {Type: "array", Items: ref("AgentLiveClaim")},
		"held_jobs":           {Type: "array", Items: ref("AgentHeldJob"), Description: "Jobs the agent holds and has not reported, also those whose lease ended. can_end says that a person may end one."},
		"sites_served":        ref("AgentSitesServed"),
		"claim_quota":         {Type: "integer"},
		"claim_quota_reached": {Type: "boolean"},
		"workload_api":        ref("AgentWorkloadAPIStatus"),
		"enrollment_proxy":    ref("AgentEnrollmentProxyStatus"),
	}, "id", "name", "status", "presence", "inventory_report_path", "discovery_capabilities", "roles", "role_source", "relay_capabilities", "capability_source", "workload_api", "enrollment_proxy")
	// B3: whether this host serves the SPIFFE Workload API for its own workloads.
	agentWorkloadAPIStatus := object(map[string]*Schema{
		"state":        {Type: "string", Enum: []string{"serving", "not_serving", "unreported"}},
		"svids_issued": {Type: "integer"},
		"reported_at":  timestamp(),
		"detail":       str(),
	}, "state", "svids_issued", "detail")
	agentEnrollmentProxyStatus := object(map[string]*Schema{
		"state":               {Type: "string", Enum: []string{"serving", "degraded", "unavailable", "unverified", "not_serving", "unreported"}},
		"segment":             str(),
		"public_url":          str(),
		"healthy_upstreams":   {Type: "integer"},
		"unhealthy_upstreams": {Type: "integer"},
		"unknown_upstreams":   {Type: "integer"},
		"upstream_failures":   {Type: "integer"},
		"forwarded_requests":  {Type: "integer"},
		"refused_requests":    {Type: "integer"},
		"last_forwarded_at":   timestamp(),
		"last_failover_at":    timestamp(),
		"reported_at":         timestamp(),
		"detail":              str(),
	}, "state", "healthy_upstreams", "unhealthy_upstreams", "unknown_upstreams", "upstream_failures", "forwarded_requests", "refused_requests", "detail")
	agentRelayCapability := object(map[string]*Schema{
		"kind":         str(),
		"connectors":   {Type: "array", Items: str()},
		"enable_flags": {Type: "array", Items: str()},
	}, "kind", "connectors")
	agentReportedCapability := object(map[string]*Schema{
		"kind":          str(),
		"connectors":    {Type: "array", Items: str()},
		"missing_flags": {Type: "array", Items: str()},
		"enabled":       {Type: "boolean"},
	}, "kind", "connectors", "missing_flags", "enabled")
	agentLiveClaim := object(map[string]*Schema{
		"job_id":           {Type: "integer"},
		"kind":             str(),
		"attempt":          {Type: "integer"},
		"lease_expires_at": timestamp(),
	}, "job_id", "kind", "attempt", "lease_expires_at")
	agentHeldJob := object(map[string]*Schema{
		"job_id":          {Type: "integer"},
		"kind":            str(),
		"identity":        {Type: "string", Description: "The identity the job is for; left out when the caller may not read identities."},
		"identity_hidden": {Type: "boolean", Description: "True when the job is for an identity that the caller may not read, so its name is left out."},
		"held_since":      timestamp(),
		"lease_ends_at":   timestamp(),
		"can_end":         {Type: "boolean"},
	}, "job_id", "kind", "held_since", "can_end")
	agentSites := object(map[string]*Schema{
		"names":         {Type: "array", Items: str()},
		"count":         {Type: "integer"},
		"first_ends_at": timestamp(),
	}, "count")
	agentList := object(map[string]*Schema{
		"agents":      {Type: "array", Items: ref("Agent")},
		"next_cursor": str(),
	}, "agents")
	enrollmentToken := object(map[string]*Schema{
		"token": str(), "enroll_path": str(), "agent_server": str(), "agent_server_name": str(),
		// The effective grant this token carries into the enrolled certificate,
		// after normalization — so an operator sees what they authorized rather
		// than what they typed (epic A2).
		"roles":         {Type: "array", Items: &Schema{Type: "string", Enum: []string{"host", "network", "observer", "gateway", "session-observer"}}},
		"public_origin": {Type: "string", Description: "The address people reach this installation at (server.public_origin). Absent when none is set."},
	}, "token", "roles", "agent_server", "agent_server_name")
	enrollmentTokenReq := object(map[string]*Schema{
		"require_unused_identity": {Type: "boolean", Description: "Require an explicitly named agent with no existing enrollment at mint time."},
		"allowed_identity":        str(),
		// Capability grant for the enrolled agent. Empty means host-only.
		// Requesting "network" additionally requires the agents:relay.grant
		// permission, because a relay holds the credentials for the appliances it
		// fronts.
		"roles": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"host", "network", "observer", "gateway", "session-observer"}}},
	})
	enrollmentPlanPreview := object(map[string]*Schema{
		"ready":                  {Type: "boolean"},
		"side_effects":           {Type: "boolean"},
		"allowed_identity":       str(),
		"roles":                  {Type: "array", Items: &Schema{Type: "string", Enum: []string{"host", "network", "observer", "gateway", "session-observer"}}},
		"required_permissions":   {Type: "array", Items: str()},
		"enroll_path":            str(),
		"agent_server":           str(),
		"agent_server_name":      str(),
		"renewal_ready":          {Type: "boolean"},
		"renewal_path":           str(),
		"renewal_authentication": str(),
		"data_handling":          str(),
		"blocked_reasons":        {Type: "array", Items: str()},
	}, "ready", "side_effects", "roles", "required_permissions", "enroll_path", "agent_server", "agent_server_name", "renewal_ready", "renewal_path", "renewal_authentication", "data_handling", "blocked_reasons")
	agentCertRevocationReq := object(map[string]*Schema{
		"agent": str(), "serial": str(), "fingerprint": str(), "reason": str(),
		"all": {Type: "boolean", Description: "Revoke every working certificate of this agent instead of one, for a host that is lost or was rebuilt. Do not send serial or fingerprint with it."},
	})
	agentCertRevocation := object(map[string]*Schema{
		"agent_id": uuid(), "agent": str(), "serial": str(), "fingerprint": str(),
		"reason": str(), "revoked_at": timestamp(),
		"serials": {Type: "array", Items: str(), Description: "The certificates that a request for all of them revoked, newest first."},
	}, "agent_id", "revoked_at")
	agentOffboardReq := object(map[string]*Schema{
		"reason": str(),
	})
	agentJobEndReq := object(map[string]*Schema{
		"reason": {Type: "string", Description: "Why the job is ended; kept in the audit log."},
	}, "reason")
	agentJobEndResp := object(map[string]*Schema{
		"agent_id": uuid(), "job_id": {Type: "integer"}, "kind": str(), "state": str(), "detail": str(),
	}, "agent_id", "job_id", "kind", "state", "detail")
	// A191: an operator's change to the roles an agent's next certificate
	// carries. Requires agents:relay.grant.
	agentRoleGrantReq := object(map[string]*Schema{
		"roles":  {Type: "array", Items: &Schema{Type: "string", Enum: []string{"host", "network", "observer", "gateway", "session-observer"}}, Description: "The complete role set the agent's next certificate carries; at least one."},
		"reason": str(),
	}, "roles")
	agentClockSkew := object(map[string]*Schema{
		"state":             {Type: "string", Enum: []string{"ok", "warning", "unreported"}, Description: "warning past agent_channel.clock_skew_warning; unreported when the newest heartbeat carried no clock reading."},
		"skew_seconds":      {Type: "number", Description: "The agent's clock minus the control plane's at the heartbeat; positive is ahead."},
		"threshold_seconds": {Type: "number"},
		"observed_at":       timestamp(),
		"detail":            str(),
	}, "state", "skew_seconds", "threshold_seconds", "observed_at", "detail")
	agentRoleGrant := object(map[string]*Schema{
		"roles":          {Type: "array", Items: &Schema{Type: "string", Enum: []string{"host", "network", "observer", "gateway", "session-observer"}}},
		"state":          {Type: "string", Enum: []string{"pending", "applied"}, Description: "pending until a renewal signs the roles into the agent's certificate."},
		"granted_at":     timestamp(),
		"event_id":       str(),
		"applied_serial": str(),
		"applied_at":     timestamp(),
		"detail":         str(),
	}, "roles", "state", "granted_at", "event_id", "detail")
	agentOffboardResp := object(map[string]*Schema{
		"agent":               ref("Agent"),
		"revocation_evidence": str(),
	}, "agent", "revocation_evidence")
	riskComponents := object(map[string]*Schema{
		"age": {Type: "number"}, "exposure": {Type: "number"}, "privilege": {Type: "number"},
		"rotation": {Type: "number"}, "owner": {Type: "number"}, "sensitivity": {Type: "number"},
	}, "age", "exposure", "privilege", "rotation", "owner", "sensitivity")
	credentialRisk := object(map[string]*Schema{
		"credential_id": uuid(), "subject": str(), "kind": str(),
		"privilege": {Type: "integer"}, "sensitivity": {Type: "integer"},
		"exposure": {Type: "integer"}, "owner_active": {Type: "boolean"},
		"expires_at": timestamp(), "score": {Type: "number"},
		"components":   ref("RiskComponents"),
		"key_findings": {Type: "array", Items: str(), Description: "Why the certificate's key itself must be replaced (weak, or on the distrust list). Present, it raises the score to that finding's floor whatever the factors say."},
	}, "credential_id", "subject", "kind", "privilege", "sensitivity", "exposure", "owner_active", "score", "components")
	credentialRiskList := object(map[string]*Schema{
		"credentials": {Type: "array", Items: ref("CredentialRisk")},
		"total":       {Type: "integer", Description: "every credential that the filters let through, listed here or not"},
		"critical":    {Type: "integer", Description: "those of them with a critical score"},
		"high":        {Type: "integer", Description: "those of them with a high score"},
	}, "credentials", "total", "critical", "high")
	contextualRiskSummary := object(map[string]*Schema{
		"certificates_analyzed": {Type: "integer", Description: "Certificates among the items analyzed; the list of certificate risk scores ranks exactly these."},
		"total_analyzed":        {Type: "integer"},
		"priorities":            {Type: "integer"},
		"critical":              {Type: "integer"},
		"high":                  {Type: "integer"},
		"medium":                {Type: "integer"},
		"low":                   {Type: "integer"},
		"high_blast_radius":     {Type: "integer"},
		"weak_crypto_context":   {Type: "integer"},
		"orphaned":              {Type: "integer"},
		"near_expiry":           {Type: "integer"},
		"recommendations":       {Type: "integer"},
	}, "total_analyzed", "certificates_analyzed", "priorities", "critical", "high", "medium", "low", "high_blast_radius", "weak_crypto_context", "orphaned", "near_expiry", "recommendations")
	urgentRiskProjectionSummary := object(map[string]*Schema{
		"analyzed": {Type: "integer"},
		"critical": {Type: "integer"},
		"high":     {Type: "integer"},
	}, "analyzed", "critical", "high")
	urgentRiskSummary := object(map[string]*Schema{
		"status":                {Type: "string", Enum: []string{"complete"}},
		"scope":                 str(),
		"included_projections":  {Type: "array", Items: str()},
		"unique_analyzed":       {Type: "integer"},
		"urgent":                {Type: "integer"},
		"critical":              {Type: "integer"},
		"high":                  {Type: "integer"},
		"credential_risk":       ref("UrgentRiskProjectionSummary"),
		"contextual_priorities": ref("UrgentRiskProjectionSummary"),
	}, "status", "scope", "included_projections", "unique_analyzed", "urgent", "critical", "high", "credential_risk", "contextual_priorities")
	contextualRiskPriority := object(map[string]*Schema{
		"rank":                      {Type: "integer"},
		"credential_id":             uuid(),
		"subject":                   str(),
		"kind":                      str(),
		"severity":                  {Type: "string", Enum: []string{"critical", "high", "medium", "low"}},
		"contextual_score":          {Type: "number"},
		"base_score":                {Type: "number"},
		"blast_radius":              {Type: "integer"},
		"resource_blast_radius":     {Type: "integer"},
		"workload_blast_radius":     {Type: "integer"},
		"credential_blast_radius":   {Type: "integer"},
		"crypto_asset_blast_radius": {Type: "integer"},
		"weak_crypto_context":       {Type: "integer"},
		"privilege":                 {Type: "integer"},
		"sensitivity":               {Type: "integer"},
		"owner_active":              {Type: "boolean"},
		"expires_at":                timestamp(),
		"components":                ref("RiskComponents"),
		"key_findings":              {Type: "array", Items: str(), Description: "Why the certificate's key itself must be replaced (weak, or on the distrust list)."},
		"priority_reasons":          {Type: "array", Items: str()},
		"evidence_refs":             {Type: "array", Items: str()},
		"recommended_action":        str(),
		"reason":                    {Type: "string", Description: "One sentence that says why this row ranks where it does, for example: Expired 6 days ago and still served at 10.0.0.5:443."},
		"places":                    {Type: "array", Items: str(), Description: "Every place the credential was seen, endpoints that serve it first."},
	}, "rank", "credential_id", "subject", "kind", "severity", "contextual_score", "base_score", "blast_radius", "resource_blast_radius", "workload_blast_radius", "credential_blast_radius", "crypto_asset_blast_radius", "weak_crypto_context", "privilege", "sensitivity", "owner_active", "components", "priority_reasons", "evidence_refs", "recommended_action")
	contextualRiskPriorities := object(map[string]*Schema{
		"capability":     str(),
		"generated_at":   timestamp(),
		"coverage":       {Type: "array", Items: str()},
		"summary":        ref("ContextualRiskSummary"),
		"urgent_summary": ref("UrgentRiskSummary"),
		"priorities":     {Type: "array", Items: ref("ContextualRiskPriority")},
	}, "capability", "generated_at", "coverage", "summary", "urgent_summary", "priorities")
	cbomScanReq := object(map[string]*Schema{
		"tls_endpoints":          {Type: "array", Items: str()},
		"host_configs":           {Type: "array", Items: str()},
		"allow_private_endpoint": {Type: "boolean", Description: "Request a private TLS probe; requires egress:private and an operator CBOM private egress ceiling."},
		"private_egress_cidrs":   {Type: "array", Items: str(), Description: "Exact CIDRs for this scan, each contained by the operator cbom.private_egress_cidrs ceiling."},
	})
	// X6: a CycloneDX CBOM taken into the inventory.
	cbomImportDocument := &Schema{Type: "object", Description: "a CycloneDX 1.4-1.7 BOM (bomFormat CycloneDX) with cryptographic-asset components or crypto library components",
		AdditionalProperties: &Schema{}}
	cbomReview := object(map[string]*Schema{
		"spec_version": {Type: "string", Enum: []string{"1.4", "1.5", "1.6", "1.7"}},
		"input_sha256": str(), "total": {Type: "integer"}, "next_offset": {Type: "integer"},
		"changes": {Type: "array", Items: object(map[string]*Schema{"path": str(), "reason": {Type: "string", Enum: []string{"classified", "document_identity", "location", "no_finding", "not_stored", "relationship", "supplier_fingerprint"}}}, "path", "reason")},
	}, "spec_version", "input_sha256", "total", "changes")
	cbomImport := object(map[string]*Schema{
		"review": cbomReview,
		"run_id": uuid(), "source": str(), "serial_number": str(), "version": {Type: "integer"},
		"components": {Type: "integer"}, "findings": {Type: "integer"},
		"asset_ids": {Type: "array", Items: str()},
		"certificate_ids": {Type: "array", Items: str(),
			Description: "certificate inventory rows of the BOM's certificates that name their SHA-256 fingerprint, recorded by this import or already held"},
		"retired_asset_ids": {Type: "array", Items: str(),
			Description: "inventory rows the source's earlier imports recorded and this BOM no longer lists, retired by this import; empty on a replay"},
		"replayed": {Type: "boolean", Description: "this BOM was imported before; nothing was written"},
	}, "run_id", "source", "version", "components", "findings", "asset_ids", "replayed")
	cbomScanPreview := object(map[string]*Schema{
		"capability": {Type: "string"}, "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"normalized_request": ref("CBOMScanRequest"), "source_count": {Type: "integer"},
		"tls_connection_limit": {Type: "integer"}, "host_read_selector_count": {Type: "integer"},
		"host_file_read_limit": {Type: "integer"}, "host_file_byte_limit": {Type: "integer"},
		"finding_write_limit": {Type: "integer"}, "worker_limit": {Type: "integer"},
		"queue_depth": {Type: "integer"}, "per_endpoint_timeout_seconds": {Type: "integer"},
		"outside_calls": {Type: "array", Items: str()}, "host_reads": {Type: "array", Items: str()},
		"durable_writes": {Type: "array", Items: str()}, "signer_calls": {Type: "integer"},
		"outbox_calls": {Type: "integer"}, "blockers": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()}, "safety_notes": {Type: "array", Items: str()},
	}, "capability", "ready", "effect_free", "normalized_request", "source_count", "tls_connection_limit",
		"host_read_selector_count", "host_file_read_limit", "host_file_byte_limit", "finding_write_limit",
		"worker_limit", "queue_depth", "per_endpoint_timeout_seconds", "outside_calls", "host_reads",
		"durable_writes", "signer_calls", "outbox_calls", "blockers", "recovery_steps", "safety_notes")
	cbomReport := object(map[string]*Schema{
		"sources":            {Type: "integer"},
		"findings":           {Type: "integer"},
		"weak":               {Type: "integer"},
		"quantum_vulnerable": {Type: "integer"},
		"out_of_policy":      {Type: "integer"},
		"failed":             {Type: "integer"},
	}, "sources", "findings", "weak", "quantum_vulnerable", "out_of_policy", "failed")
	cbomMigrationProgress := object(map[string]*Schema{
		"total_assets":              {Type: "integer"},
		"quantum_vulnerable_assets": {Type: "integer"},
		"out_of_policy_assets":      {Type: "integer"},
		"needs_attention_assets":    {Type: "integer", Description: "Assets that are out of policy or quantum vulnerable, each counted once."},
		"unknown_algorithm_assets":  {Type: "integer", Description: "Keys whose algorithm could not be read, such as a private key that needs its passphrase. They are in none of the other counts."},
		"post_quantum_ready_assets": {Type: "integer"},
		"percent_migrated":          {Type: "number"},
	}, "total_assets", "quantum_vulnerable_assets", "out_of_policy_assets", "unknown_algorithm_assets", "post_quantum_ready_assets", "percent_migrated")
	cbomAsset := object(map[string]*Schema{
		"certificate_fingerprint": {Type: "string", Description: "SHA-256 of the exact leaf observed for this certificate-key finding. Absent on historical or non-certificate observations; absence must not be inferred from a hostname or algorithm."},
		"id":                      uuid(), "kind": str(), "location": str(), "algorithm": str(),
		"key_bits": {Type: "integer"}, "protocol": str(), "cipher": str(), "library": str(),
		"strength": str(), "quantum_vulnerable": {Type: "boolean"}, "out_of_policy": {Type: "boolean"},
		"unknown_algorithm": {Type: "boolean", Description: "The key's algorithm could not be read, so quantum_vulnerable and out_of_policy say nothing about it."},
		"reasons":           {Type: "array", Items: str()}, "migration_target": str(),
		"migration_standard": str(), "migration_generation": str(),
		"observed_by":     {Type: "string", Description: "The agent whose report this fact came from; omitted for a fact the control plane read itself."},
		"observed_at":     {Type: "string", Format: "date-time", Description: "When the fact was last observed."},
		"config_source":   {Type: "string", Enum: []string{"default"}, Description: "default: a host-config fact the product reaches only through its built-in default, with nothing in the file stating it (X2-L7); absent for a stated fact."},
		"product_version": {Type: "string", Description: "With config_source default: the installed package whose default it is, as the host's package database names it (for example haproxy 2.8.5-1ubuntu3). On a crypto-library asset, which a host agent reported (X2-L5R): the library and its version (for example openssl 3.5.9)."},
	}, "id", "kind", "location", "strength", "quantum_vulnerable", "out_of_policy", "migration_target", "migration_standard", "migration_generation")
	cbomCycloneDXExport := object(map[string]*Schema{
		"spec_version": {Type: "string", Enum: []string{"1.6", "1.7"}},
		"components":   {Type: "integer", Description: "one cryptographic-asset component per inventory asset"},
		"bom":          {Type: "object", AdditionalProperties: &Schema{}, Description: "the CycloneDX 1.6 or 1.7 BOM, exactly the bytes signed_bom signs; it carries its own JSF signature (signature: RS256, the audit evidence keyId and publicKey, and the value over the BOM's RFC 8785 form), so the BOM alone verifies after reformatting"},
		"bom_sha256":   str(),
		"signed_bom":   {Type: "string", Description: "compact JWS over the BOM bytes under the audit evidence key; verify offline with trstctl-cli cbom verify-cyclonedx"},
		"public_jwks":  {Type: "object", AdditionalProperties: &Schema{}},
	}, "spec_version", "components", "bom", "bom_sha256", "signed_bom", "public_jwks")
	cbomCertKey := object(map[string]*Schema{
		"certificate_id": uuid(), "fingerprint": str(), "subject": str(), "status": str(), "algorithm": str(), "key_bits": {Type: "integer"},
		"signature_algorithm": {Type: "string", Description: "Algorithm the issuer signed the leaf with, when known."},
		"evidence":            {Type: "string", Enum: []string{"verified_leaf", "recorded_facts", "metadata_only", "unverified_leaf"}, Description: "verified_leaf means the retained public leaf matches the inventory fingerprint. recorded_facts means the key and its size were recorded when the certificate was seen and the leaf is not retained. Listener verification is separate."},
	}, "certificate_id", "fingerprint", "subject", "status", "evidence")
	cbomCertKeys := object(map[string]*Schema{"items": {Type: "array", Items: ref("CBOMCertificateKey")}, "next_cursor": str()}, "items")
	cbomTLSCoverage := object(map[string]*Schema{
		"location":         str(),
		"status":           {Type: "string", Enum: []string{"observed", "partial", "unassessed"}, Description: "A complete protocol and leaf-key observation, some evidence, or no saved TLS evidence for this attempt."},
		"attempted_at":     {Type: "string", Format: "date-time", Description: "Time the result was recorded."},
		"last_observed_at": {Type: "string", Format: "date-time", Description: "Most recent complete observation known in this response. The inventory also retains older successes after a failure."},
		"attempt_id":       str(), "owner": str(), "reason": str(), "next_step": str(),
		"reconciled": {Type: "boolean", Description: "The service was observed and older, absent facts were retired."},
	}, "location", "status", "attempted_at", "attempt_id", "owner", "reason", "next_step", "reconciled")
	cbomInventory := object(map[string]*Schema{
		"tls_coverage":           {Type: "array", Items: ref("CBOMTLSCoverage"), Description: "Latest recorded result per explicitly assessed TLS service. Failed observations appear even without an asset."},
		"tls_coverage_truncated": {Type: "boolean", Description: "The service list exceeded its limit. Open gaps are prioritized."},
		"certificate_keys":       ref("CBOMCertificateKeyPage"),
		"items":                  {Type: "array", Items: ref("CBOMAsset")},
		"migration_progress":     ref("CBOMMigrationProgress"),
	}, "items", "migration_progress")
	cbomScan := object(map[string]*Schema{
		"tls_coverage":       {Type: "array", Items: ref("CBOMTLSCoverage"), Description: "Outcomes from this request only. Read the inventory for historical success and owner information."},
		"report":             ref("CBOMReport"),
		"migration_progress": ref("CBOMMigrationProgress"),
		"observed_asset_ids": {Type: "array", Items: uuid(), Description: "Stable tenant-scoped asset IDs durably observed by this scan; use these for an exact independent inventory readback."},
	}, "report", "migration_progress", "observed_asset_ids")
	acmeDeviceAttestationPolicy := object(map[string]*Schema{
		"enabled":               {Type: "boolean"},
		"format":                {Type: "string", Enum: []string{"tpm"}},
		"attestation_roots_pem": {Type: "array", Items: str()},
		"allowed_identifiers":   {Type: "array", Items: str()},
		"allowed_algorithms":    {Type: "array", Items: &Schema{Type: "integer"}},
		"max_age":               str(),
	})
	hostKeyAttestationPolicy := object(map[string]*Schema{
		"required":              {Type: "boolean", Description: "Host-generated renewals under the profile make their key in the host's TPM, which attests it; the control plane signs no other key for them (TPM-O1)"},
		"format":                {Type: "string", Enum: []string{"tpm"}},
		"attestation_roots_pem": {Type: "array", Items: str(), Description: "Operator roots the TPM attestation key's certificate chains to (PEM)"},
	})
	adcsIssuerHealthSchema := object(map[string]*Schema{
		"id": str(), "name": str(),
		"status":                   {Type: "string", Enum: []string{"healthy", "degraded", "failing", "idle"}},
		"issued_in_window":         {Type: "integer"},
		"last_success_at":          timestamp(),
		"last_failure_at":          timestamp(),
		"last_failure_cause":       str(),
		"last_failure_summary":     str(),
		"last_failure_remediation": str(),
	}, "id", "name", "status", "issued_in_window")
	adcsIssuerHealthListSchema := object(map[string]*Schema{
		"items":       {Type: "array", Items: ref("ADCSIssuerHealth")},
		"window_days": {Type: "integer"},
		"guidance":    str(),
	}, "items", "window_days", "guidance")
	adcsModernizeRequestSchema := object(map[string]*Schema{
		"domain": str(), "template": str(),
		"dns_suffix":        {Type: "string", Description: "DNS domain certificates from the profile may name; defaults to the publishing CA's DNS domain"},
		"profile_name":      {Type: "string", Description: "defaults to adcs-<template>-modern"},
		"max_validity_days": {Type: "integer", Description: "A160-L2: the profile's validity ceiling in days, 1-90; omitted keeps 90. Never longer than the baseline."},
		"key_algorithms":    {Type: "array", Items: &Schema{Type: "string", Enum: []string{"ECDSA", "RSA"}}, Description: "A160-L2: narrows the allowed key algorithms to a non-empty subset of ECDSA and RSA; omitted keeps both."},
		"min_rsa_bits":      {Type: "integer", Description: "A160-L2: raises the RSA floor, 2048-16384; omitted keeps 2048. Only with RSA allowed."},
	}, "domain", "template")
	adcsModernizeChangeSchema := object(map[string]*Schema{"code": str(), "detail": str()}, "code", "detail")
	adcsModernizePlanSchema := object(map[string]*Schema{
		"capability": str(), "effect_free": {Type: "boolean"}, "ready": {Type: "boolean"},
		"domain": str(), "template": str(), "dns_suffix": str(), "profile_name": str(),
		"spec":     ref("CertificateProfileSpec"),
		"changes":  {Type: "array", Items: ref("ADCSModernizeChange")},
		"blockers": {Type: "array", Items: str()},
	}, "capability", "effect_free", "ready", "domain", "template", "dns_suffix", "profile_name", "spec", "changes", "blockers")
	adcsModernizeResultSchema := object(map[string]*Schema{
		"profile":     ref("Profile"),
		"approval_id": uuid(),
		"state":       {Type: "string", Enum: []string{"created", "awaiting_approval"}},
		"changes":     {Type: "array", Items: ref("ADCSModernizeChange")},
	}, "state", "changes")
	certificateProfileSpec := object(map[string]*Schema{
		"name":                    str(),
		"version":                 {Type: "integer"},
		"requires_approval":       {Type: "boolean"},
		"approval_covers":         {Type: "string", Enum: []string{"names", "rule"}, Description: "What the approval protects: names means the names the rule covers, whichever rule or way asks for them; rule means only requests under this rule. A new rule that needs approval gets names; one from before keeps rule until you change it"},
		"approval_exceptions":     {Type: "array", Description: "Requesters who may have some protected names without a second person. Changing them is a change to the rule, which a second person decides", Items: &Schema{Type: "object", Properties: map[string]*Schema{"by": str(), "names": {Type: "array", Items: str()}}, Required: []string{"by", "names"}}},
		"allowed_key_algorithms":  {Type: "array", Items: str()},
		"min_rsa_bits":            {Type: "integer", Description: "RSA key floor in bits; unset enforces 2048, and an explicit lower value is honored but raises a profile-rsa-floor-below-default finding"},
		"min_ecdsa_bits":          {Type: "integer"},
		"allowed_ekus":            {Type: "array", Items: str()},
		"max_validity":            {Type: "string", Description: "Longest lifetime a certificate under this profile may have, as a duration such as 8760h. Empty means no ceiling, and a client that names no lifetime still gets 30 days."},
		"default_validity":        {Type: "string", Description: "Lifetime of a certificate when the request names none, as a duration such as 8760h. Empty keeps 30 days, or max_validity when that is shorter. It must not exceed max_validity."},
		"allowed_protocols":       {Type: "array", Items: str()},
		"acme_auth_mode":          {Type: "string", Enum: []string{"public_trust", "trust_authenticated"}},
		"allow_wildcards":         {Type: "boolean", Description: "Permit ACME wildcard orders under this profile. Defaults to false. Wildcards always require DNS proof, including for trusted accounts."},
		"allowed_dns_suffixes":    {Type: "array", Items: str()},
		"allowed_ip_cidrs":        {Type: "array", Items: str()},
		"allowed_email_domains":   {Type: "array", Items: str()},
		"allowed_uri_prefixes":    {Type: "array", Items: str()},
		"allowed_subject_names":   {Type: "array", Items: str(), Description: "Code-signing profiles only: the publisher names a request's common name may take. A code-signing request carries a common name and no DNS name, so this list, not the DNS suffixes, decides which names the profile signs."},
		"acme_device_attestation": ref("ACMEDeviceAttestationPolicy"),
		"host_key_attestation":    ref("HostKeyAttestationPolicy"),
		"public_tls":              {Type: "boolean", Description: "The profile issues publicly trusted TLS server certificates; requires serverAuth, and the validity-readiness report flags a max_validity over the CA/Browser Forum's dated maximum"},
		"upstream_external_ca":    {Type: "string", Description: "Registry ID of a configured external authority such as an AD CS template. Choose only one authority. With both issuer fields empty, enrollment uses the platform CA."},
		"managed_ca_id":           {Type: "string", Format: "uuid", Description: "ID of an active private authority in this tenant. Select enrollment protocols from acme, est, scep and cmp. Requires issuers:write on the authority and explicit profile selection. Incompatible with upstream_external_ca and public_tls."},
		"ends_at":                 {Type: "string", Format: "date-time", Description: "When the rule stops. From then on it issues nothing and says so with this date. Empty means it stands until somebody changes it. Setting or lengthening it needs the same approval as any other change of the rule. Renewal plans and Home warn 14 days before it ends, with the identities that follow the rule."},
		"default_owner_id":        {Type: "string", Format: "uuid", Description: "ID of the team that answers for certificates this profile issues to clients that enroll by themselves. It applies when nothing else names an owner; a renewal keeps the owner of the certificate before it. The team must exist in this tenant, and it cannot be deleted while a profile names it."},
	})
	profile := object(map[string]*Schema{
		"id": uuid(), "name": str(), "version": {Type: "integer"},
		"active": {Type: "boolean"}, "created_by": str(), "spec": ref("CertificateProfileSpec"),
		"ends_at": {Type: "string", Format: "date-time", Description: "When the rule stops, from its spec."},
		"ended":   {Type: "boolean", Description: "True when the active rule has reached its end date and issues nothing."},
		"used_by": {Type: "array", Description: "Where the active version of the rule is used: the deployment default, SCEP challenge policies, ACME external account keys and identities that name it. At most 10 identities are listed; identity_count counts them all. Identities are left out for a caller without identities:read. Only the list carries it.", Items: object(map[string]*Schema{
			"kind": {Type: "string", Enum: []string{profileUseDeploymentDefault, profileUseSCEPPolicy, profileUseACMEKey, profileUseIdentity}}, "name": str(), "id": uuid(),
		}, "kind")},
		"open_ways":      {Type: "array", Items: str(), Description: "For a rule that needs approval and does not protect its names: the other rules and ways that give the same names to one person alone. Set approval_covers to names to close them"},
		"identity_count": {Type: "integer", Description: "How many identities that are neither revoked nor retired are issued and renewed under the rule. Only the list carries it."},
		"issuing_ca":     {Type: "string", Description: "Name of the private CA the active version issues from. Empty when the rule uses the deployment's own CA or an external one. Only the list carries it."},
		"warnings":       {Type: "array", Items: str(), Description: "What the author of a new version should know although it was saved, for example that no destination can use its lifetime. Only the answer to creating a version carries it."},
	}, "id", "name", "version")
	profileReq := object(map[string]*Schema{
		"expected_active_version": {Type: "integer", Description: "Positive active version used to prepare an edit. The server returns 409 without opening a review if the version is missing or has changed. Omit for a new rule."},
		"name":                    str(), "spec": ref("CertificateProfileSpec"),
	}, "name", "spec")
	profileEditApprovalDecision := &Schema{Type: "object", Properties: map[string]*Schema{
		"approver": str(), "decision": {Type: "string", Enum: []string{"approve", "deny", "withdraw"}}, "at": timestamp(), "reason": str(),
	}, Required: []string{"approver", "decision", "at"}}
	profileEditApprovalRecord := &Schema{Type: "object", Properties: map[string]*Schema{
		"id": uuid(), "kind": {Type: "string", Enum: []string{"profile_edit"}}, "resource": str(), "profile_name": str(),
		"spec": ref("CertificateProfileSpec"), "spec_sha256": str(),
		"requester": str(), "required_approvals": {Type: "integer"},
		"approvals":  {Type: "array", Items: ref("ProfileEditApprovalDecision")},
		"state":      {Type: "string", Enum: []string{"awaiting_approval", "approved", "issued", "denied", "expired", "superseded"}},
		"profile_id": uuid(), "created_at": timestamp(), "expires_at": timestamp(),
		"restored_from_version": {Type: "integer"}, "restore_reason": str(), "expected_active_version": {Type: "integer"},
	}, Required: []string{"id", "kind", "resource", "profile_name", "spec", "spec_sha256", "requester", "required_approvals", "approvals", "state", "created_at", "expires_at"}}
	profileEditApprovalDecisionReq := &Schema{Type: "object", Properties: map[string]*Schema{"reason": str(), "single_operator": {Type: "boolean"}}}
	profileApproval := object(map[string]*Schema{
		"approval_id": uuid(), "state": str(), "resource": str(),
		"code": {Type: "string", Enum: []string{"profile_approval_required"}}, "approval_request_id": uuid(), "approval_status": str(),
	}, "approval_id", "state", "resource", "code", "approval_request_id", "approval_status")
	profileRestoreReq := object(map[string]*Schema{
		"expected_active_version": {Type: "integer"},
		"reason":                  {Type: "string", MinLength: 1, MaxLength: 1000},
	}, "expected_active_version", "reason")
	profileRestorePreview := object(map[string]*Schema{
		"capability":               {Type: "string", Enum: []string{"certificate_profile_recovery"}},
		"operation":                {Type: "string", Enum: []string{"restore_as_new_version"}},
		"ready":                    {Type: "boolean"},
		"name":                     str(),
		"source_version":           {Type: "integer"},
		"active_version":           {Type: "integer"},
		"next_version":             {Type: "integer"},
		"reason":                   str(),
		"source_spec_digest":       str(),
		"request_fingerprint":      str(),
		"required_permission":      str(),
		"changes":                  {Type: "array", Items: str()},
		"risks":                    {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"source_spec":              ref("CertificateProfileSpec"),
	}, "capability", "operation", "ready", "name", "source_version", "active_version", "next_version", "reason", "source_spec_digest", "request_fingerprint", "required_permission", "changes", "risks", "verification_steps", "preview_writes", "preview_external_effects", "source_spec")

	// Served secrets/identity surface (GAP-006). The metadata view never carries a
	// value; the value/share/key views are the only places a secret leaves the
	// boundary, returned solely to the authorized caller (AN-8).
	secretCreateReq := object(map[string]*Schema{
		"name": str(), "owner_id": uuid(), "value": str(),
	}, "name", "value")
	secretStoreCreatePreview := object(map[string]*Schema{
		"capability": {Type: "string", Enum: []string{"F63"}},
		"operation":  {Type: "string", Enum: []string{"create"}},
		"ready":      {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"name": str(), "owner_id": uuid(), "next_version": {Type: "integer"},
		"required_permission": str(), "request_fingerprint": str(),
		"blockers":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"secret_data_handling":     str(),
	}, "capability", "operation", "ready", "effect_free", "name", "next_version", "required_permission", "request_fingerprint", "blockers", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "secret_data_handling")
	secretAccessPreviewReq := object(map[string]*Schema{
		"name": str(), "env_var": str(), "resolve": {Type: "boolean"},
	}, "name", "env_var", "resolve")
	secretAccessAPIRequest := object(map[string]*Schema{
		"method": {Type: "string", Enum: []string{"GET"}}, "path": str(),
	}, "method", "path")
	secretAccessBulkImport := object(map[string]*Schema{
		"available": {Type: "boolean"}, "reason": str(), "safe_path": str(),
	}, "available", "reason", "safe_path")
	secretAccessPreview := object(map[string]*Schema{
		"capability": {Type: "string", Enum: []string{"F64"}},
		"operation":  {Type: "string", Enum: []string{"read_for_process"}},
		"ready":      {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"name": str(), "version": {Type: "integer"}, "env_var": str(), "resolve_references": {Type: "boolean"},
		"required_permission": str(), "request_fingerprint": str(),
		"blockers":                 {Type: "array", Items: str()},
		"preview_reads":            {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_reads":            {Type: "array", Items: str()},
		"execute_data_flow":        {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"verification_steps":       {Type: "array", Items: str()},
		"cli_argv":                 {Type: "array", Items: str()},
		"api_request":              secretAccessAPIRequest,
		"typescript":               str(),
		"bulk_import":              secretAccessBulkImport,
		"secret_data_handling":     str(),
	}, "capability", "operation", "ready", "effect_free", "name", "env_var", "resolve_references", "required_permission", "request_fingerprint", "blockers", "preview_reads", "preview_writes", "preview_external_effects", "execute_reads", "execute_data_flow", "recovery_steps", "verification_steps", "cli_argv", "api_request", "typescript", "bulk_import", "secret_data_handling")
	secretRotateReq := object(map[string]*Schema{
		"value": str(),
	}, "value")
	totpSeedReplaceReq := object(map[string]*Schema{
		"seed": {Type: "string", Description: "The new base32 seed, as the identity provider's enrollment shows it; stored, never returned."},
		"code": {Type: "string", Description: "A code an authenticator made from the new seed now; it proves the seed and the clock before the seed is stored."},
	}, "seed", "code")
	upgradeFinding := object(map[string]*Schema{"code": str(), "detail": str()}, "code", "detail")
	upgradePreflight := object(map[string]*Schema{
		"recovery_mode":  {Type: "string", Enum: []string{"standalone", "external", "custom"}, Description: "Recovery procedure for the running installation. A live schema check does not verify an offline archive or the target binary."},
		"format":         {Type: "string", Enum: []string{"trstctl.upgrade-preflight.v1"}},
		"generated_at":   timestamp(),
		"ready":          {Type: "boolean"},
		"schema_version": {Type: "integer", Format: "int64"},
		"binary_version": {Type: "integer", Format: "int64"},
		"pending": {Type: "array", Items: object(map[string]*Schema{
			"version": {Type: "integer", Format: "int64"}, "name": str(), "destructive": {Type: "boolean"}, "transactional": {Type: "boolean"},
		}, "version", "name", "destructive", "transactional")},
		"checksum_mismatches": {Type: "array", Items: str()},
		"newer_than_binary":   {Type: "array", Items: &Schema{Type: "integer", Format: "int64"}},
		"read_model_complete_through_record": {Type: "integer", Format: "int64",
			Description: "The last record of the event log that the read model holds completely."},
		"invalid_indexes": {Type: "array", Items: str()},
		"lock_held":       {Type: "boolean"},
		"backup": object(map[string]*Schema{
			"configured": {Type: "boolean"}, "verified": {Type: "boolean"}, "taken_at": str(), "fresh": {Type: "boolean"}, "detail": str(),
		}, "configured", "verified", "fresh"),
		"blockers": {Type: "array", Items: upgradeFinding},
		"warnings": {Type: "array", Items: upgradeFinding},
		"rollback": object(map[string]*Schema{
			"method": {Type: "string", Enum: []string{"none", "rerun", "redeploy_previous_binary", "restore_backup"}}, "detail": str(),
		}, "method", "detail"),
	}, "format", "generated_at", "ready", "schema_version", "binary_version", "pending", "checksum_mismatches", "newer_than_binary",
		"invalid_indexes", "lock_held", "backup", "blockers", "warnings", "rollback")
	secretImportReq := object(map[string]*Schema{
		"prefix": str(), "values": {Type: "object", AdditionalProperties: str()},
	}, "values")
	secretMeta := object(map[string]*Schema{
		"name": str(), "owner_id": uuid(), "version": {Type: "integer"}, "created_at": timestamp(), "updated_at": timestamp(),
		"environment": {Type: "string", Description: "the project environment the name belongs to (<project>/<environment>/...); absent for a name outside the projects"},
	}, "name", "version")
	secretImportResp := object(map[string]*Schema{
		"batch_id": uuid(), "count": {Type: "integer"}, "items": {Type: "array", Items: ref("SecretMeta")},
	}, "batch_id", "count", "items")
	dynamicLeaseReq := object(map[string]*Schema{
		"provider": str(), "role": str(), "ttl_seconds": {Type: "integer"}, "preview_fingerprint": str(),
	}, "provider", "role", "ttl_seconds")
	dynamicSecretRequirement := object(map[string]*Schema{
		"key": str(), "label": str(),
		"kind":     {Type: "string", Enum: []string{"tenant", "identifier", "role_allowlist", "duration", "value", "network_policy", "credential_reference", "role_binding"}},
		"required": {Type: "boolean"}, "description": str(),
	}, "key", "label", "kind", "required", "description")
	dynamicSecretSupportedProvider := object(map[string]*Schema{
		"type":  {Type: "string", Enum: []string{"postgresql", "mysql", "mongodb", "aws-iam", "aws-sts", "gcp-iam", "azure-entra", "kubernetes", "redis", "ldap", "totp", "oauth-client-credentials", "clickhouse", "elasticsearch", "rabbitmq", "tailscale", "mongodb-atlas", "kafka", "couchbase", "milvus", "github-app", "snowflake", "aws-elasticache", "aws-memorydb", "ibm-api-connect", "mssql", "azure-sql", "auth0", "datadog", "openai", "unix", "cassandra", "oracle", "hana", "openrouter", "fireworks", "litellm", "supabase", "convex", "dbt", "cloudflare", "cloudflare-r2", "okta", "databricks", "windows", "iosxe", "junos", "eos", "fortigate", "bigip", "redfish", "esxi", "vcenter-sso", "okta-user", "entra-user", "google-workspace-user", "ssh-certificate"}},
		"label": str(), "purpose": str(), "authority": str(),
		"revocation":   {Type: "string", Enum: []string{"confirmed", "ttl_only"}},
		"requirements": {Type: "array", Items: ref("DynamicSecretProviderRequirement")},
	}, "type", "label", "purpose", "authority", "revocation", "requirements")
	dynamicSecretConfiguredProvider := object(map[string]*Schema{
		"static_rotation_roles": {Type: "array", Items: str(), Description: "Visible roles for which this running source permits stored credential rotation. Empty for a lease-only source. Preview still checks access and provider readiness."},
		"id":                    str(), "type": str(), "label": str(),
		"allowed_roles": {Type: "array", Items: str()}, "maximum_ttl_seconds": {Type: "integer"},
		"minimum_ttl_seconds": {Type: "integer", Description: "Shortest initial lifetime accepted by lease preview and issuance, in whole seconds. Earlier servers may omit this field. For a replacement token the limit applies to the total remaining lifetime after extension."},
		"ready":               {Type: "boolean"}, "configuration_revision": str(),
		"environment":         {Type: "string", Description: "the secrets environment the provider is placed in, <project>/<environment> (A235-L2); absent when it is the tenant's. In a restricted environment only its members see and use the provider."},
		"backend_expiry":      {Type: "string", Enum: []string{"directory"}, Description: "directory when the provider's lease credentials also expire in the backend on their own (A239-L2: an ldap provider with dynamic_entries, whose directory deletes each lease's entry when its time runs out, even if trstctl is down); absent otherwise."},
		"client_auth":         {Type: "string", Enum: []string{"client_secret_basic", "private_key_jwt"}, Description: "How an oauth-client-credentials provider's client authenticates to the authorization server (A239-L7): its secret over HTTP Basic, or a JWT it signs with its private key (RFC 7523); absent for other types."},
		"refresh_token_roles": {Type: "array", Items: &Schema{Type: "string"}, Description: "An oauth-client-credentials provider's roles whose leases are access tokens drawn with its refresh token (A239-L7, RFC 6749 section 6), narrowed to the role's scopes; the refresh token itself is never handed out or revoked."},
		"revocation":          {Type: "string", Enum: []string{"confirmed", "ttl_only", "deny_policy"}, Description: "Whether revoking a lease ends its credential before its native expiry (confirmed), it lapses only then (ttl_only), or a policy the provider enforces denies it before then (deny_policy: an AWS STS provider with revoke_with_deny_policy), for this provider as configured; an OAuth provider is confirmed only with a revocation endpoint."},
	}, "id", "type", "label", "allowed_roles", "maximum_ttl_seconds", "ready", "configuration_revision")
	dynamicSecretProviderCatalog := object(map[string]*Schema{
		"capability":                            {Type: "string", Enum: []string{"F65"}},
		"configuration_mode":                    {Type: "string", Enum: []string{"startup_static"}},
		"configuration_changes_require_restart": {Type: "boolean"},
		"secret_delivery":                       {Type: "string", Enum: []string{"file_or_secret_reference"}},
		"supported_providers":                   {Type: "array", Items: ref("DynamicSecretSupportedProvider")},
		"configured_providers":                  {Type: "array", Items: ref("DynamicSecretConfiguredProvider")},
		"blockers":                              {Type: "array", Items: str()}, "documentation_path": str(), "secret_data_handling": str(),
	}, "capability", "configuration_mode", "configuration_changes_require_restart", "secret_delivery", "supported_providers", "configured_providers", "blockers", "documentation_path", "secret_data_handling")
	dynamicLeasePreview := object(map[string]*Schema{
		"capability": {Type: "string", Enum: []string{"F65"}},
		"operation":  {Type: "string", Enum: []string{"issue_dynamic_secret_lease"}},
		"ready":      {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"provider_id": str(), "provider_type": str(), "provider_label": str(), "role": str(),
		"requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"}, "maximum_ttl_seconds": {Type: "integer"},
		"configuration_revision": str(), "required_permission": str(), "request_fingerprint": str(),
		"blockers": {Type: "array", Items: str()}, "preview_writes": {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()}, "execute_writes": {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()}, "recovery_steps": {Type: "array", Items: str()},
		"verification_steps": {Type: "array", Items: str()}, "cli_argv": {Type: "array", Items: str()}, "secret_data_handling": str(),
	}, "capability", "operation", "ready", "effect_free", "provider_id", "provider_type", "provider_label", "role", "requested_ttl_seconds", "effective_ttl_seconds", "maximum_ttl_seconds", "configuration_revision", "required_permission", "request_fingerprint", "blockers", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "cli_argv", "secret_data_handling")
	rotationProvider := str()
	rotationProvider.Description = "connector:<target> queues a connector rotation; dynamic-lease:<provider> queues a durable dynamic-lease rotation command on a configured postgresql, mysql, redis or aws-sts provider (role = key, old_ref = the published lease id or none); any other value names a configured dynamic-secret provider with allow_static_rotation and queues a durable static-provider rotation command."
	rotationTTL := &Schema{Type: "integer"}
	rotationTTL.Description = "The new lease's lifetime in seconds: required and positive for dynamic-lease:<provider>, bounded by the provider's maximum. Connector and static requests reject any supplied ttl_seconds with 400."
	rotationConsumers := &Schema{Type: "array", Items: str(),
		Description: "Static rotations (A240): consumer labels whose delivery reports (POST /api/v1/secrets/deliveries, state verified) must reach the new version before the predecessor retires. Requires retire_after_seconds."}
	rotationRetireAfter := &Schema{Type: "integer",
		Description: "Static rotations (A240): the approved deadline, in seconds after verification (0 to 2592000), at which the predecessor retires even if a named consumer never reports."}
	rotationAcknowledge := &Schema{Type: "boolean",
		Description: "Static rotations (A240): accept a single-phase provider, which invalidates the current credential when it issues the next; such a rotation is refused without it."}
	rotationAcceptForm := &Schema{Type: "boolean",
		Description: "Static rotations: accept that the rotation writes the secret's value in another form than the current one, for example a complete connection URL where a bare password was stored. Without it such a rotation is refused with 409 (code value_form_change)."}
	secretRotationReq := object(map[string]*Schema{
		"provider": rotationProvider, "key": str(), "old_ref": str(),
		"target": str(), "remote_key": str(), "ttl_seconds": rotationTTL,
		"consumers": rotationConsumers, "retire_after_seconds": rotationRetireAfter,
		"acknowledge_single_phase": rotationAcknowledge, "accept_value_form_change": rotationAcceptForm,
	}, "provider", "key", "old_ref")
	secretRotation := object(map[string]*Schema{
		"key": str(), "old_ref": str(), "new_ref": str(),
		"completed": {Type: "boolean"}, "queued": {Type: "boolean"}, "rolled_back": {Type: "boolean"},
		"rollback_attempted": {Type: "boolean"}, "rollback_failed": {Type: "boolean"},
		"rollback_error": str(), "failed_phase": str(), "error": str(),
		"command_id": uuid(), "phase": str(),
	}, "key", "old_ref", "new_ref", "completed", "queued", "rolled_back", "rollback_attempted", "rollback_failed")
	secretStaticRotation := object(map[string]*Schema{
		"id": uuid(), "provider": str(), "provider_type": str(), "key": str(), "old_ref": str(), "new_ref": str(),
		"phase":              {Type: "string", Enum: []string{"queued", "staged", "cutover", "verified", "completed", "rolled_back", "rollback_failed", "failed", "retire_pending"}},
		"terminal":           {Type: "boolean"},
		"last_failure_cause": {Type: "string", Enum: []string{"target_unreachable", "target_certificate_untrusted", "target_refused_sign_in", "target_refused_change", "awaiting_approval"}, Description: "Why the last delivery attempt stopped: the target could not be reached, its certificate is not trusted, it refused the sign-in, it refused the change, or the review of the change waits for a second person. Never the target's own text."},
		"attempts":           {Type: "integer", Description: "Delivery attempts made so far, shown while the command waits or after a stop with a cause."},
		"next_attempt_at":    timestamp(),
		"expected_version":   {Type: "integer"}, "result_version": {Type: "integer"}, "restored_version": {Type: "integer"},
		"verify_mode": str(), "error": str(), "schedule_id": uuid(),
		"ttl_seconds": {Type: "integer"}, "new_expires_at": timestamp(),
		"consumers": {Type: "array", Items: str()}, "retire_after_seconds": {Type: "integer"},
		"retire_approved_by": str(), "retire_not_before": timestamp(),
		"retirement_issue": {Type: "string", Enum: []string{"postgres_session_termination_denied"}, Description: "On an individual job, the latest recorded retirement attempt was denied permission to end a PostgreSQL session. Absence does not prove termination."},
		"credential_valid": {Type: "boolean", Description: "The successor passed its own verification."},
		"consumer_adoption": {Type: "string", Enum: []string{"not_requested", "pending", "adopted"},
			Description: "Whether every named consumer reported the result version verified; kept apart from credential_valid."},
		"consumer_states": {Type: "array", Items: object(map[string]*Schema{
			"consumer": str(), "verified_version": {Type: "integer"}, "adopted": {Type: "boolean"},
		}, "consumer", "verified_version", "adopted")},
		"rotation_phase":            {Type: "string", Enum: []string{"two_phase", "single_phase"}},
		"single_phase_acknowledged": {Type: "boolean"},
		"created_at":                timestamp(), "updated_at": timestamp(), "terminal_at": timestamp(),
	}, "id", "provider", "key", "old_ref", "new_ref", "phase", "terminal", "expected_version", "result_version", "restored_version", "credential_valid", "consumer_adoption", "created_at", "updated_at")
	secretRotationPreview := object(map[string]*Schema{
		"rotation_phase": {Type: "string", Enum: []string{"two_phase", "single_phase"}, Description: "Static provider behavior for this role. A single-phase replacement immediately invalidates the old credential, regardless of any retirement deadline."},
		"capability":     {Type: "string", Enum: []string{"F37"}},
		"ready":          {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"provider": str(), "key": str(), "old_ref": str(), "target": str(), "remote_key": str(),
		"current_version": {Type: "integer"}, "next_version": {Type: "integer"},
		"required_permission": str(), "request_fingerprint": str(),
		"current_value_form": str(), "new_value_form": str(), "new_value_description": str(), "value_form_change": {Type: "boolean"},
		"blockers":                 {Type: "array", Items: str()},
		"preview_writes":           {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()},
		"execute_writes":           {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps":           {Type: "array", Items: str()},
		"secret_data_handling":     str(),
	}, "capability", "ready", "effect_free", "provider", "key", "old_ref", "required_permission", "request_fingerprint", "blockers", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "secret_data_handling")
	secretRotationScheduleProvider := str()
	secretRotationScheduleProvider.Description = "connector:<target>, a configured dynamic-secret provider with allow_static_rotation whose allowed_roles lists the secret name (a durable static-provider command runs each due edge), or dynamic-lease:<provider> with ttl_seconds (each due edge issues a new lease of that TTL and revokes the one before; A201-L1). A provider that cannot run the rotation fails closed with 503 before persistence."
	secretRotationScheduleTTL := &Schema{Type: "integer", Description: "Lease lifetime in seconds each scheduled dynamic-lease rotation issues; required and positive for dynamic-lease:<provider>, refused (400) for every other provider (A201-L1)."}
	// A235: the secrets workspace.
	secretProjectSecret := object(map[string]*Schema{
		"name": str(), "key": str(), "version": {Type: "integer"}, "owner_id": str(), "owner": str(),
	}, "name", "key", "version", "owner")
	secretProjectEnvironment := object(map[string]*Schema{
		"slug": str(), "name": str(), "restricted": {Type: "boolean"},
		"access":  {Type: "string", Enum: []string{"open", "member", "restricted"}},
		"secrets": {Type: "array", Items: secretProjectSecret},
	}, "slug", "restricted", "access", "secrets")
	secretProjectMember := object(map[string]*Schema{
		"subject": str(), "role": {Type: "string", Enum: []string{"viewer", "developer", "admin"}},
		"environments": {Type: "array", Items: str()}, "granted_by": str(), "granted_at": timestamp(),
		"granted_via": {Type: "string", Enum: []string{"tenant_admin_exception"}, Description: "present when a tenant administrator made the grant for a project that had no administrator"},
		"reason":      {Type: "string", Description: "why the tenant administrator made the grant; present with granted_via"},
	}, "subject", "role", "environments", "granted_at")
	secretProjectResource := object(map[string]*Schema{
		"id": str(), "kind": str(), "name": str(), "status": str(), "not_after": timestamp(),
		"health": {Type: "string", Enum: []string{"ok", "expiring", "expired"}},
	}, "id", "kind", "name", "health")
	secretProjectOwnerResources := object(map[string]*Schema{
		"certificates": {Type: "integer"}, "identities": {Type: "integer"}, "certificates_needing_work": {Type: "integer"},
		"soonest_certificates": {Type: "array", Items: secretProjectResource}, "soonest_identities": {Type: "array", Items: secretProjectResource},
		"application_id": {Type: "string", Description: "A235-L5: the CMDB application the project's owner belongs to; the view then spans every owner of it"},
		"owners":         {Type: "integer", Description: "how many owners the view spans: 1, or every owner of the application"},
	}, "certificates", "identities", "certificates_needing_work", "soonest_certificates", "soonest_identities", "owners")
	secretProject := object(map[string]*Schema{
		"slug": str(), "name": str(), "owner_id": str(), "owner": str(), "created_by": str(), "created_at": timestamp(),
		"environments": {Type: "array", Items: secretProjectEnvironment}, "members": {Type: "array", Items: secretProjectMember},
		"owner_resources":            secretProjectOwnerResources,
		"can_manage_members":         {Type: "boolean", Description: "whether the caller may grant and revoke members: the project's admin role, or a tenant administrator for a project that has no administrator"},
		"member_change_needs_reason": {Type: "boolean", Description: "true when the caller acts as a tenant administrator for a project without an administrator: each change then carries a reason"},
		"manageable_environments":    {Type: "array", Items: str(), Description: "the environments a project admin restricted to some environments may grant and revoke; absent: every environment"},
	}, "slug", "owner", "created_at")
	secretProjectEnvironmentReq := object(map[string]*Schema{"slug": str(), "name": str(), "restricted": {Type: "boolean"}}, "slug")
	secretProjectRenameReq := object(map[string]*Schema{"name": {Type: "string", Description: "the new display name, 1-128 characters; the slug never changes (A235-L3)"}}, "name")
	secretProjectCreateReq := object(map[string]*Schema{
		"slug": str(), "name": str(), "owner_id": str(), "environments": {Type: "array", Items: secretProjectEnvironmentReq},
		"admins": {Type: "array", Items: str(), Description: "subjects that administer the new project: they alone decide who joins it (1-256 characters each, at most 10)"},
	}, "slug", "environments")
	secretProjectMemberReq := object(map[string]*Schema{
		"role": {Type: "string", Enum: []string{"viewer", "developer", "admin"}}, "environments": {Type: "array", Items: str()},
		"reason": {Type: "string", Description: "required of a tenant administrator who acts for a project that has no administrator (1-500 characters)"},
	}, "role")
	secretAccessLayer := object(map[string]*Schema{
		"layer":   {Type: "string", Enum: []string{"permission", "environment", "acl_policy"}},
		"allowed": {Type: "boolean"}, "detail": str(),
	}, "layer", "allowed", "detail")
	secretAccessExplain := object(map[string]*Schema{
		"project": str(), "subject": str(), "secret": str(),
		"action":      {Type: "string", Enum: []string{"read", "write"}},
		"credentials": {Type: "string", Enum: []string{"member", "api_tokens", "none"}, Description: "where the subject's permissions come from: its tenant member roles, the scopes of its live API tokens (answering to Vault ACL policies as the role api-token), or none"},
		"roles":       {Type: "array", Items: str()},
		"surfaces": {Type: "array", Items: object(map[string]*Schema{
			"surface":   {Type: "string", Enum: []string{"native", "vault_kv", "reference"}},
			"allowed":   {Type: "boolean"},
			"denied_by": {Type: "string", Enum: []string{"permission", "environment", "acl_policy"}, Description: "the first layer that denies; absent when every layer allows"},
			"layers":    {Type: "array", Items: secretAccessLayer},
		}, "surface", "allowed", "layers")},
	}, "project", "subject", "secret", "action", "credentials", "roles", "surfaces")
	secretRotationScheduleReq := object(map[string]*Schema{
		"name": str(), "provider": secretRotationScheduleProvider, "key": str(), "old_ref": str(),
		"interval_seconds": {Type: "integer"}, "enabled": {Type: "boolean"},
		"next_run_at": timestamp(),
		"consumers":   rotationConsumers, "retire_after_seconds": rotationRetireAfter,
		"acknowledge_single_phase": rotationAcknowledge, "accept_value_form_change": rotationAcceptForm,
		"ttl_seconds": secretRotationScheduleTTL,
	}, "name", "provider", "key", "old_ref", "interval_seconds")
	secretRotationRunStatuses := []string{
		"completed", "queued", "failed", "rolled_back", "rollback_failed", "retire_pending", "delivery_failed", "unsupported",
	}
	secretRotationScheduleLastRunStatus := str()
	secretRotationScheduleLastRunStatus.Enum = append([]string{""}, secretRotationRunStatuses...)
	secretRotationScheduleLastRunStatus.Description = "Empty means never run. delivery_failed proves the connector's canonical local successor committed. unsupported marks and disables a historical non-connector schedule without invoking its provider. retire_pending is retained compatibility evidence from pre-durable static histories. Generic failed does not advance old_ref."
	secretRotationSchedule := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "name": str(), "provider": str(),
		"key": str(), "old_ref": str(), "interval_seconds": {Type: "integer"},
		"enabled": {Type: "boolean"}, "next_run_at": timestamp(),
		"retired_at":  timestamp(),
		"last_run_id": uuid(), "last_run_at": timestamp(), "last_run_status": secretRotationScheduleLastRunStatus,
		"last_new_ref": str(), "last_error": str(),
		"consumers": {Type: "array", Items: str()}, "retire_after_seconds": {Type: "integer"},
		"single_phase_acknowledged": {Type: "boolean"},
		"value_form_accepted":       {Type: "boolean", Description: "The runs may change what the secret holds, for example from a password to a connection URL. Without it such a run fails with the reason and changes nothing."},
		"ttl_seconds":               {Type: "integer"},
		"created_at":                timestamp(), "updated_at": timestamp(),
	}, "id", "tenant_id", "name", "provider", "key", "old_ref", "interval_seconds", "enabled", "next_run_at", "last_run_status", "created_at", "updated_at")
	secretRotationScheduleRunStatus := str()
	secretRotationScheduleRunStatus.Enum = secretRotationRunStatuses
	secretRotationScheduleRunStatus.Description = "delivery_failed has explicit committed-successor authority. unsupported proves a historical non-connector row was disabled with zero provider calls. retire_pending is compatibility evidence from older static histories; generic failed carries no successor authority."
	secretRotationScheduleRun := object(map[string]*Schema{
		"schedule_id": uuid(), "run_id": uuid(), "due_at": timestamp(), "status": secretRotationScheduleRunStatus,
		"rotation": ref("SecretRotation"), "error": str(), "ran_at": timestamp(),
		"reconciled": {Type: "boolean", Description: "True when this response was reconstructed from the retained deterministic terminal event without re-running the child command."},
	}, "schedule_id", "run_id", "due_at", "status", "rotation", "ran_at", "reconciled")
	secretRotationDeferredReason := str()
	secretRotationDeferredReason.Enum = []string{"approval_pending", "command_in_flight", "command_claimed", "config_revision_unanchored"}
	secretRotationDeferredReason.Description = "Row-local retry state. The exact due edge and command identity remain unchanged for a later tick. config_revision_unanchored means a pre-evidence schedule was scanned and diagnosed without creating a child command or invoking a provider."
	secretRotationScheduleDeferred := object(map[string]*Schema{
		"schedule_id": uuid(), "reason": secretRotationDeferredReason, "due_at": timestamp(),
		"error": {Type: "string", Description: "Non-secret reason detail for this exact deferred due edge."},
	}, "schedule_id", "reason", "due_at")
	secretRotationDueRan := &Schema{Type: "integer", Description: "Durable run records written in this tick, including terminal row-local failures; maximum 50."}
	secretRotationDueScanned := &Schema{Type: "integer", Description: "Due schedule rows inspected from the durable fair UUID ring in this tick; maximum 500."}
	secretRotationRunLimitReached := &Schema{Type: "boolean", Description: "True when the full 50-run budget was consumed. The captured due ring was not proven exhausted, so another tick with a new Idempotency-Key may be required."}
	secretRotationScanLimitReached := &Schema{Type: "boolean", Description: "True when the full 500-row scan budget was consumed. The captured due ring was not proven exhausted, so another tick with a new Idempotency-Key may be required."}
	secretRotationDueComplete := &Schema{Type: "boolean", Description: "True only when the fixed PostgreSQL due-through UUID ring was proven exhausted without a subsystem/store/event/custody failure. False when either safety budget was consumed or a system failure stopped the tick."}
	secretRotationDuePartial := &Schema{Type: "boolean", Description: "True when at least one run or deferred row was recorded before a subsystem failure stopped this tick."}
	secretRotationDueRun := object(map[string]*Schema{
		"ran": secretRotationDueRan, "scanned": secretRotationDueScanned,
		"runs":              {Type: "array", Items: ref("SecretRotationScheduleRun")},
		"deferred":          {Type: "array", Items: ref("SecretRotationScheduleDeferred")},
		"run_limit_reached": secretRotationRunLimitReached, "scan_limit_reached": secretRotationScanLimitReached,
		"complete": secretRotationDueComplete, "partial": secretRotationDuePartial,
		"failed_schedule_id": {Type: "string", Format: "uuid", Description: "Due schedule at which a subsystem failure stopped the batch; omitted for scan/retention failures."},
		"system_error":       {Type: "string", Description: "Non-secret fail-stop detail. A 503 envelope is cached by the outer Idempotency-Key; retry with the same key is byte-identical and executes no child again. Use a new key to continue after repair."},
	}, "ran", "scanned", "runs", "deferred", "run_limit_reached", "scan_limit_reached", "complete", "partial")
	secretSyncReq := object(map[string]*Schema{
		"name": str(), "target": str(), "remote_key": str(), "preview_fingerprint": str(),
		"overwrite": {Type: "boolean", Description: "Replace a value at the target that trstctl did not deliver. Without it, a job to a target that can be read stops at such a value."},
	}, "name", "target")
	secretSyncPreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"name": str(), "secret_version": {Type: "integer"}, "target": str(), "remote_key": str(),
		"required_permission": str(), "request_fingerprint": str(),
		"value_kind": {Type: "string", Enum: []string{"text", "binary"}, Description: "Whether the value to be written is a text or bytes."},
		"at_target":  {Type: "string", Enum: []string{writeNew, writeChanged, writeSame, writeForeign, writeUnknown}, Description: "The key at the target: new; holding another value that trstctl delivered; holding this one; holding a value that trstctl did not write, which is not compared; or not readable."},
		"blockers":   {Type: "array", Items: str()}, "preview_reads": {Type: "array", Items: str()},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()},
		"execute_writes": {Type: "array", Items: str()}, "execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()}, "verification_steps": {Type: "array", Items: str()},
		"cli_argv": {Type: "array", Items: str()}, "secret_data_handling": str(),
	}, "capability", "operation", "ready", "effect_free", "name", "secret_version", "target", "remote_key",
		"required_permission", "blockers", "preview_reads", "preview_writes", "preview_external_effects",
		"execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "cli_argv", "secret_data_handling")
	secretSync := object(map[string]*Schema{
		"job_id": str(), "name": str(), "target": str(), "remote_key": str(),
		"enqueued": {Type: "boolean"}, "delivered": {Type: "boolean"},
	}, "job_id", "name", "target", "remote_key", "enqueued", "delivered")
	secretSyncJob := object(refusalSchema(map[string]*Schema{
		"job_id": str(), "name": str(), "secret_version": {Type: "integer"},
		"target": str(), "remote_key": str(),
		"status":   {Type: "string", Enum: []string{"pending", "delivered", "failed"}},
		"attempts": {Type: "integer"}, "requested_at": timestamp(),
		"updated_at": timestamp(), "delivered_at": timestamp(),
		"receiver_effect_state": {Type: "string", Enum: []string{"none", "effect_possible", "effect_settled", "failure_authorized", "failure_reconciled"}, Description: "Durable receiver authority behind the status. effect_possible after a delivery with more than one receiver start keeps the target lane closed until the receiver is read back or an operator settles it."},
		"receiver_io_starts":    {Type: "integer"},
		"blocked_by_job_id":     {Type: "string", Description: "The older command on the same target lane that still holds the FIFO barrier in front of this pending job."},
		"reconcilable":          {Type: "boolean", Description: "Whether this job's target can read its receiver back for reconciliation."},
		"last_error":            str(),
	}), "job_id", "name", "secret_version", "target", "remote_key", "status", "attempts", "requested_at", "updated_at", "receiver_io_starts", "reconcilable")
	secretSyncReconcileRequest := object(map[string]*Schema{
		"operator_verified": {Type: "boolean", Description: "True only when a person checked the destination; it must come with observed."},
		"observed":          {Type: "string", Enum: []string{"value_present", "value_absent"}, Description: "What the operator saw at the destination for this exact command's version."},
	})
	secretSyncReconcileResult := object(map[string]*Schema{
		"outcome": {Type: "string", Enum: []string{"delivered", "failed", "settled", "terminal"}, Description: "delivered or failed resolve a pending command from the receiver readback or attestation; settled releases a delivered multi-start command's lane; terminal means nothing was left to reconcile."},
		"detail":  str(), "job": ref("SecretSyncJob"),
	}, "outcome", "detail", "job")
	secretSyncTarget := object(map[string]*Schema{
		"id": str(), "name": str(), "platform": str(),
		"configured":      {Type: "boolean"},
		"delivery_mode":   str(),
		"auth_mode":       str(),
		"wire_format":     str(),
		"secret_handling": str(),
		"capabilities":    {Type: "array", Items: str()},
		"scoped_sync":     {Type: "boolean", Description: "A scoped sync plans against its keys: the destination lists, reads back (or is receipt-only) and deletes them. Any other configured target takes a scoped sync from its delivery receipts only, with adopt_existing and delete_scope none (A237-L2)."},
		"readback": {Type: "string", Enum: []string{"value", "digest", "receipt-only"},
			Description: "What a scoped sync reads back of a stored value: the value (hashed, never returned), the destination's digest, or nothing (receipt-only: the delivery receipt is the evidence and outside changes can't be seen). Absent when the target takes no scoped sync."},
		"proof": {Type: "string", Enum: []string{"locally-proven", "stand-in-only"},
			Description: "locally-proven: proven against the vendor's own software run locally or on a CI runner; stand-in-only: proven against a stand-in built from the vendor's API documentation."},
		"qualification": {Type: "string", Enum: []string{"discovered", "implemented", "served", "locally-proven", "vendor-qualified"},
			Description: "How far the target is proven (A242): discovered rows are in the integration catalog without an implementation, and say why in note."},
		"generic": {Type: "boolean", Description: "A generic delivery (the signed webhook, generic CI JSON): any receiver of the format, never counted as a native integration."},
		"note":    {Type: "string", Description: "For a discovered target, what it needs before it can be built."},
	}, "id", "name", "platform", "configured", "delivery_mode", "auth_mode", "wire_format", "secret_handling", "capabilities", "scoped_sync", "qualification", "generic")
	secretSyncTargetCatalog := object(map[string]*Schema{
		"capability":         str(),
		"served":             {Type: "boolean"},
		"generated_at":       timestamp(),
		"targets":            {Type: "array", Items: ref("SecretSyncTarget")},
		"configured_targets": {Type: "array", Items: str()},
		"outbox_mode":        str(),
		"evidence_refs":      {Type: "array", Items: str()},
		"residuals":          {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "targets", "configured_targets", "outbox_mode", "evidence_refs", "residuals")
	cloudSecretManagerProvider := object(map[string]*Schema{
		"id":                     str(),
		"name":                   str(),
		"platform":               str(),
		"discovery_supported":    {Type: "boolean"},
		"discovery_configured":   {Type: "boolean"},
		"discovery_source_kind":  str(),
		"discovery_source_count": {Type: "integer"},
		"discovery_read_ops":     {Type: "array", Items: str()},
		"sync_supported":         {Type: "boolean"},
		"sync_configured":        {Type: "boolean"},
		"sync_target_id":         str(),
		"sync_write_operation":   str(),
		"secret_handling":        str(),
		"capabilities":           {Type: "array", Items: str()},
		"evidence_refs":          {Type: "array", Items: str()},
	}, "id", "name", "platform", "discovery_supported", "discovery_configured", "discovery_source_count", "discovery_read_ops", "sync_supported", "sync_configured", "secret_handling", "capabilities", "evidence_refs")
	cloudSecretManagerSummary := object(map[string]*Schema{
		"total_providers":        {Type: "integer"},
		"discovery_supported":    {Type: "integer"},
		"discovery_configured":   {Type: "integer"},
		"sync_supported":         {Type: "integer"},
		"sync_configured":        {Type: "integer"},
		"fully_configured":       {Type: "integer"},
		"configured_connections": {Type: "integer"},
	}, "total_providers", "discovery_supported", "discovery_configured", "sync_supported", "sync_configured", "fully_configured", "configured_connections")
	cloudSecretManagerIntegration := object(map[string]*Schema{
		"capability":               str(),
		"served":                   {Type: "boolean"},
		"generated_at":             timestamp(),
		"summary":                  ref("CloudSecretManagerSummary"),
		"providers":                {Type: "array", Items: ref("CloudSecretManagerProvider")},
		"configured_providers":     {Type: "array", Items: str()},
		"configured_sync_targets":  {Type: "array", Items: str()},
		"discovery_mode":           str(),
		"outbox_mode":              str(),
		"secret_handling":          str(),
		"architecture_controls":    {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"residuals":                {Type: "array", Items: str()},
		"recommended_next_actions": {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "summary", "providers", "configured_providers", "configured_sync_targets", "discovery_mode", "outbox_mode", "secret_handling", "architecture_controls", "evidence_refs", "residuals", "recommended_next_actions")
	kubernetesSecretOperatorCRD := object(map[string]*Schema{
		"kind":         str(),
		"api_group":    str(),
		"api_version":  str(),
		"plural":       str(),
		"status":       str(),
		"owns":         {Type: "array", Items: str()},
		"evidence_ref": str(),
	}, "kind", "api_group", "api_version", "plural", "status", "owns", "evidence_ref")
	kubernetesSecretOperator := object(map[string]*Schema{
		"capability":               str(),
		"served":                   {Type: "boolean"},
		"generated_at":             timestamp(),
		"crds":                     {Type: "array", Items: ref("KubernetesSecretOperatorCRD")},
		"sync_flow":                {Type: "array", Items: str()},
		"reload_workloads":         {Type: "array", Items: str()},
		"secret_handling":          str(),
		"architecture_controls":    {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"residuals":                {Type: "array", Items: str()},
		"recommended_next_actions": {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "crds", "sync_flow", "reload_workloads", "secret_handling", "architecture_controls", "evidence_refs", "residuals", "recommended_next_actions")
	secretWorkloadInjectionCRD := object(map[string]*Schema{
		"kind":         str(),
		"api_group":    str(),
		"api_version":  str(),
		"plural":       str(),
		"status":       str(),
		"owns":         {Type: "array", Items: str()},
		"evidence_ref": str(),
	}, "kind", "api_group", "api_version", "plural", "status", "owns", "evidence_ref")
	secretWorkloadInjectionMode := object(map[string]*Schema{
		"id":              str(),
		"name":            str(),
		"delivered_by":    str(),
		"workload_change": str(),
		"secret_handling": str(),
		"capabilities":    {Type: "array", Items: str()},
	}, "id", "name", "delivered_by", "workload_change", "secret_handling", "capabilities")
	secretWorkloadInjection := object(map[string]*Schema{
		"capability":               str(),
		"served":                   {Type: "boolean"},
		"generated_at":             timestamp(),
		"crd":                      ref("SecretWorkloadInjectionCRD"),
		"modes":                    {Type: "array", Items: ref("SecretWorkloadInjectionMode")},
		"workload_kinds":           {Type: "array", Items: str()},
		"sidecar_command":          {Type: "array", Items: str()},
		"annotations":              {Type: "array", Items: str()},
		"sync_dependency":          str(),
		"secret_handling":          str(),
		"architecture_controls":    {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"residuals":                {Type: "array", Items: str()},
		"recommended_next_actions": {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "crd", "modes", "workload_kinds", "sidecar_command", "annotations", "sync_dependency", "secret_handling", "architecture_controls", "evidence_refs", "residuals", "recommended_next_actions")
	unvaultedSecretSummary := object(map[string]*Schema{
		"repository_sources":        {Type: "integer"},
		"third_party_sources":       {Type: "integer"},
		"cloud_secret_sources":      {Type: "integer"},
		"vault_providers_supported": {Type: "integer"},
		"vault_providers_visible":   {Type: "integer"},
		"sync_targets_configured":   {Type: "integer"},
		"leaked_secret_findings":    {Type: "integer"},
	}, "repository_sources", "third_party_sources", "cloud_secret_sources", "vault_providers_supported", "vault_providers_visible", "sync_targets_configured", "leaked_secret_findings")
	unvaultedSecretDetectionSource := object(map[string]*Schema{
		"id":               str(),
		"name":             str(),
		"source_kind":      str(),
		"configured_count": {Type: "integer"},
		"detection_mode":   str(),
		"secret_handling":  str(),
		"findings_kind":    str(),
		"capabilities":     {Type: "array", Items: str()},
		"evidence_refs":    {Type: "array", Items: str()},
	}, "id", "name", "source_kind", "configured_count", "detection_mode", "secret_handling", "findings_kind", "capabilities", "evidence_refs")
	unvaultedSecretVaultProvider := object(map[string]*Schema{
		"id":                     str(),
		"name":                   str(),
		"discovery_configured":   {Type: "boolean"},
		"discovery_source_count": {Type: "integer"},
		"sync_supported":         {Type: "boolean"},
		"sync_configured":        {Type: "boolean"},
		"augmentation_mode":      str(),
		"capabilities":           {Type: "array", Items: str()},
		"evidence_refs":          {Type: "array", Items: str()},
	}, "id", "name", "discovery_configured", "discovery_source_count", "sync_supported", "sync_configured", "augmentation_mode", "capabilities", "evidence_refs")
	unvaultedSecretPosture := object(map[string]*Schema{
		"capability":               str(),
		"served":                   {Type: "boolean"},
		"generated_at":             timestamp(),
		"summary":                  ref("UnvaultedSecretSummary"),
		"detection_sources":        {Type: "array", Items: ref("UnvaultedSecretDetectionSource")},
		"vault_providers":          {Type: "array", Items: ref("UnvaultedSecretVaultProvider")},
		"configured_vaults":        {Type: "array", Items: str()},
		"configured_sync_targets":  {Type: "array", Items: str()},
		"workflow":                 {Type: "array", Items: str()},
		"secret_handling":          str(),
		"architecture_controls":    {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"residuals":                {Type: "array", Items: str()},
		"recommended_next_actions": {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "summary", "detection_sources", "vault_providers", "configured_vaults", "configured_sync_targets", "workflow", "secret_handling", "architecture_controls", "evidence_refs", "residuals", "recommended_next_actions")
	kubernetesPostureSummary := object(map[string]*Schema{
		"controllers":          {Type: "integer"},
		"complete_controllers": {Type: "integer"},
		"stale_controllers":    {Type: "integer"},
		"observed":             {Type: "integer"},
		"ready":                {Type: "integer"},
		"pending":              {Type: "integer"},
		"failed":               {Type: "integer"},
	}, "controllers", "complete_controllers", "stale_controllers", "observed", "ready", "pending", "failed")
	kubernetesPostureController := object(map[string]*Schema{
		"controller_id":      str(),
		"cluster_id":         str(),
		"report_id":          str(),
		"reconcile_complete": {Type: "boolean"},
		"failure_code":       {Type: "string", Description: "Why the report is not complete: not_reconciled, reconcile_failed, or too_many, which means the cluster holds more objects than one report lists."},
		"total":              {Type: "integer", Description: "With too_many, how many objects the cluster holds. Observed is how many the report lists."},
		"last_sync":          timestamp(),
		"stale":              {Type: "boolean"},
		"observed":           {Type: "integer"},
		"ready":              {Type: "integer"},
		"pending":            {Type: "integer"},
		"failed":             {Type: "integer"},
	}, "controller_id", "cluster_id", "report_id", "reconcile_complete", "last_sync", "stale", "observed", "ready", "pending", "failed")
	kubernetesPostureObject := object(map[string]*Schema{
		"controller_id":    str(),
		"cluster_id":       str(),
		"namespace":        str(),
		"name":             str(),
		"uid":              str(),
		"resource_version": str(),
		"state":            {Type: "string", Enum: []string{"ready", "pending", "failed"}},
		"reason":           str(),
		"public_hash":      str(),
		"parent_uid":       str(),
		"parent_name":      str(),
	}, "controller_id", "cluster_id", "name", "uid", "resource_version", "state", "reason")
	kubernetesCSRSupportRule := object(map[string]*Schema{
		"api_group": str(), "resource": str(), "verbs": {Type: "array", Items: str()}, "scope": str(),
	}, "api_group", "resource", "verbs")
	kubernetesNoReportReason := &Schema{Type: "string", Enum: []string{KubernetesNoCluster},
		Description: "Why the lists are empty: no_cluster means that no cluster's controller has reported. Absent once one has."}
	kubernetesCertManagerRequests := object(map[string]*Schema{
		"reason":     kubernetesNoReportReason,
		"capability": str(), "served": {Type: "boolean"}, "generated_at": timestamp(), "last_sync": timestamp(),
		"summary":     ref("KubernetesPostureSummary"),
		"controllers": {Type: "array", Items: ref("KubernetesPostureController")},
		"objects":     {Type: "array", Items: ref("KubernetesPostureObject")},
	}, "capability", "served", "generated_at", "summary", "controllers", "objects")
	kubernetesCertManagerRequests.Description = "Latest enrolled-controller cert-manager CertificateRequest observations. A ready object includes its issued leaf hash and exact parent Certificate UID; this does not prove Secret delivery or listener state."
	kubernetesCertificates := object(kubernetesCertManagerRequests.Properties, kubernetesCertManagerRequests.Required...)
	kubernetesCertificates.Description = "Latest observations of trstctl's own Certificate objects by the enrolled controller of each cluster. A ready object includes the hash of the certificate that its Secret holds; this does not prove that a pod serves it."
	// Preserve the original descriptor fields and required set so older clients
	// remain source-compatible. The four posture fields are additive and optional
	// in the contract; a current server always emits them from controller-reported
	// state, and never derives served truth from these legacy descriptors.
	kubernetesCSRSupport := object(map[string]*Schema{
		"reason":                   kubernetesNoReportReason,
		"capability":               str(),
		"served":                   {Type: "boolean"},
		"generated_at":             timestamp(),
		"api_group":                str(),
		"api_version":              str(),
		"resource":                 str(),
		"signer_names":             {Type: "array", Items: str()},
		"controller_flow":          {Type: "array", Items: str()},
		"rbac_rules":               {Type: "array", Items: ref("KubernetesCSRSupportRule")},
		"status_fields":            {Type: "array", Items: str()},
		"architecture_controls":    {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"residuals":                {Type: "array", Items: str()},
		"recommended_next_actions": {Type: "array", Items: str()},
		"last_sync":                timestamp(),
		"summary":                  ref("KubernetesPostureSummary"),
		"controllers":              {Type: "array", Items: ref("KubernetesPostureController")},
		"objects":                  {Type: "array", Items: ref("KubernetesPostureObject")},
	}, "capability", "served", "generated_at", "api_group", "api_version", "resource", "signer_names", "controller_flow", "rbac_rules", "status_fields", "architecture_controls", "evidence_refs", "residuals", "recommended_next_actions")
	kubernetesTrustBundleDistribution := object(map[string]*Schema{
		"reason":                   kubernetesNoReportReason,
		"capability":               str(),
		"served":                   {Type: "boolean"},
		"generated_at":             timestamp(),
		"api_group":                str(),
		"api_version":              str(),
		"resource":                 str(),
		"distribution_targets":     {Type: "array", Items: str()},
		"controller_flow":          {Type: "array", Items: str()},
		"rbac_rules":               {Type: "array", Items: ref("KubernetesCSRSupportRule")},
		"status_fields":            {Type: "array", Items: str()},
		"architecture_controls":    {Type: "array", Items: str()},
		"evidence_refs":            {Type: "array", Items: str()},
		"residuals":                {Type: "array", Items: str()},
		"recommended_next_actions": {Type: "array", Items: str()},
		"last_sync":                timestamp(),
		"summary":                  ref("KubernetesPostureSummary"),
		"controllers":              {Type: "array", Items: ref("KubernetesPostureController")},
		"objects":                  {Type: "array", Items: ref("KubernetesPostureObject")},
	}, "capability", "served", "generated_at", "api_group", "api_version", "resource", "distribution_targets", "controller_flow", "rbac_rules", "status_fields", "architecture_controls", "evidence_refs", "residuals", "recommended_next_actions")
	kubernetesTrustRolloutRequest := object(map[string]*Schema{
		"name":            {Type: "string", Description: "Unreserved Kubernetes TrustBundle name, up to 63 characters. The agent also uses it as an ownership label."},
		"ca_bundle_pem":   {Type: "string", Description: "Public X.509 CERTIFICATE PEM blocks only. The control plane records re-encoded canonical PEM and its SHA-256."},
		"config_map_name": {Type: "string", Description: "Unreserved Kubernetes ConfigMap name. Defaults to the TrustBundle name."},
		"key":             {Type: "string", Description: "Kubernetes ConfigMap data key. Defaults to ca-bundle.pem."},
		"namespaces":      {Type: "array", Items: str(), Description: "Distinct Kubernetes namespaces that receive the ConfigMap after local agent opt-in, allowlist, and RBAC checks. Names beginning kube- are refused."},
		"clusters":        {Type: "array", Items: str(), Description: "Cluster ids that have reported Kubernetes controller posture, in rollout order; the first is the canary and the rest wait for it to be verified."},
	}, "name", "ca_bundle_pem", "namespaces", "clusters")
	kubernetesTrustRolloutCluster := object(map[string]*Schema{
		"cluster_id": str(), "position": {Type: "integer"}, "canary": {Type: "boolean"},
		"state":         {Type: "string", Enum: []string{"waiting", "dispatched", "verified", "failed"}, Description: "Verified means the cluster controller reported Ready for the bundle name and bundle_sha256. Check actual targets to verify the intended revision."},
		"reason":        str(),
		"report_id":     {Type: "string", Description: "The posture report that verified or failed the cluster."},
		"observed_hash": str(), "dispatched_at": timestamp(), "verified_at": timestamp(),
	}, "cluster_id", "position", "canary", "state")
	kubernetesTrustRollout := object(map[string]*Schema{
		"id": uuid(), "name": str(), "ca_bundle_pem": str(), "bundle_sha256": str(),
		"config_map_name": str(), "key": str(), "namespaces": {Type: "array", Items: str()},
		"state":             {Type: "string", Enum: []string{"running", "paused", "completed", "superseded"}},
		"verified_clusters": {Type: "integer"},
		"created_at":        timestamp(), "updated_at": timestamp(),
		"clusters": {Type: "array", Items: ref("KubernetesTrustRolloutCluster")},
	}, "id", "name", "ca_bundle_pem", "bundle_sha256", "config_map_name", "key", "namespaces", "state", "verified_clusters", "created_at", "updated_at", "clusters")
	kubernetesTrustRolloutList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("KubernetesTrustRollout")},
	}, "items")
	auditAnchorItem := object(map[string]*Schema{
		"through_sequence": {Type: "integer", Description: "The tenant-local audit record the anchored head covers through."},
		"chain_head":       {Type: "string", Description: "The tenant's full audit chain head through that record."},
		"anchored_at":      timestamp(), "token_serial": {Type: "integer"},
		"token_sha256": {Type: "string", Description: "SHA-256 of the RFC 3161 timestamp token."},
	}, "through_sequence", "chain_head", "anchored_at", "token_serial", "token_sha256")
	auditAnchoringStatus := object(map[string]*Schema{
		"state":            {Type: "string", Enum: []string{"anchoring", "failing", "off", "unlicensed"}},
		"detail":           str(),
		"cadence_seconds":  {Type: "integer", Description: "How often the full chain of every tenant whose log grew is timestamped; zero when anchoring is not running."},
		"last_run_at":      timestamp(),
		"anchor_count":     {Type: "integer"},
		"last_anchored_at": timestamp(),
		"anchors":          {Type: "array", Items: ref("AuditChainAnchor")},
		"verification":     str(),
	}, "state", "cadence_seconds", "anchor_count", "anchors", "verification")
	secretScanReq := object(map[string]*Schema{
		"path": str(), "mode": str(), "custom_rules_path": str(),
		"preview_fingerprint": {Type: "string", Description: "Optional server-keyed fingerprint returned by SecretScanPreview. When supplied, execution fails closed if tenant, caller, target, mode, custom rules, or scanner capabilities changed."},
	}, "path")
	secretScanPreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"target_path": str(), "mode": str(), "custom_rules": {Type: "boolean"}, "custom_rules_path": str(), "custom_rules_sha256": str(),
		"scanner": str(), "rules_active": {Type: "integer"}, "capabilities": {Type: "array", Items: str()},
		"required_permission": str(), "request_fingerprint": str(), "blockers": {Type: "array", Items: str()},
		"prerequisites": {Type: "array", Items: str()}, "preview_writes": {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()}, "execute_writes": {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()}, "recovery_steps": {Type: "array", Items: str()},
		"verification_steps": {Type: "array", Items: str()}, "cli_argv": {Type: "array", Items: str()},
		"secret_data_handling": str(),
	}, "capability", "operation", "ready", "effect_free", "target_path", "mode", "custom_rules", "scanner", "rules_active", "capabilities", "required_permission", "request_fingerprint", "blockers", "prerequisites", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "cli_argv", "secret_data_handling")
	secretScanFinding := object(map[string]*Schema{
		"rule_id": str(), "file": str(), "line": {Type: "integer"}, "credential_ref": str(),
	}, "rule_id", "file", "line", "credential_ref")
	secretScan := object(map[string]*Schema{
		"run_id": uuid(), "scanner": str(), "engine_version": str(),
		"mode": str(), "custom_rules": {Type: "boolean"},
		"capabilities": {Type: "array", Items: str()},
		"rules_active": {Type: "integer"}, "findings_count": {Type: "integer"},
		"findings": {Type: "array", Items: ref("SecretScanFinding")},
	}, "run_id", "scanner", "engine_version", "mode", "custom_rules", "capabilities", "rules_active", "findings_count", "findings")
	secretRepoProvider := object(map[string]*Schema{
		"id": str(), "name": str(),
		"realtime_triggers": {Type: "array", Items: str()},
		"auth_mode":         str(),
		"ingest_mode":       str(),
		"ref_types":         {Type: "array", Items: str()},
		"secret_handling":   str(),
		"outbox_mode":       str(),
	}, "id", "name", "realtime_triggers", "auth_mode", "ingest_mode", "ref_types", "secret_handling", "outbox_mode")
	secretRepoGate := object(map[string]*Schema{
		"id": str(), "command": str(), "artifact": str(), "required": {Type: "boolean"},
	}, "id", "command", "artifact", "required")
	secretRepoPosture := object(map[string]*Schema{
		"capability": str(), "served": {Type: "boolean"}, "generated_at": str(),
		"providers":             {Type: "array", Items: ref("SecretRepositoryScanProvider")},
		"webhook_paths":         {Type: "array", Items: str()},
		"queue_model":           str(),
		"scanner":               str(),
		"minimum_rules_active":  {Type: "integer"},
		"redaction_model":       str(),
		"event_flow":            {Type: "array", Items: str()},
		"release_gates":         {Type: "array", Items: ref("SecretRepositoryScanGate")},
		"operator_actions":      {Type: "array", Items: str()},
		"residuals":             {Type: "array", Items: str()},
		"evidence_refs":         {Type: "array", Items: str()},
		"architecture_controls": {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "providers", "webhook_paths", "queue_model", "scanner", "minimum_rules_active", "redaction_model", "event_flow", "release_gates", "operator_actions", "residuals", "evidence_refs", "architecture_controls")
	secretRepoWebhookReq := object(map[string]*Schema{
		"repository": str(), "clone_url": {Type: "string", Description: "HTTPS repository URL. Git resolves and pins every checked address, refuses redirects and proxies, and repeats the check before fetch."}, "checkout_path": str(), "ref": str(),
		"commit_sha": str(), "event": str(),
		"allow_private_clone":  {Type: "boolean", Description: "Request an operator-approved private HTTPS Git host; requires egress:private and private_egress_cidrs."},
		"private_egress_cidrs": {Type: "array", Items: str(), Description: "Exact private clone CIDRs within secrets.repository_clone_private_cidrs. Empty grants no private address."},
		"credential_ref":       {Type: "string", Description: "OD-1: a canonical tenant secret:// reference opened for one HTTPS clone; requires secrets:read as well as secrets:write and access to any restricted environment"},
		"credential_username":  {Type: "string", Description: "the user name the credential_ref token clones with; default by provider: x-access-token (GitHub), oauth2 (GitLab), x-token-auth (Bitbucket)"},
		"annotation": {Type: "object", Description: "A174-L5: GitHub only — write each finding back as a code scanning analysis of its own for the push's commit_sha and ref (refs/...), with a token reference that may upload code scanning results.",
			Properties: map[string]*Schema{
				"base_url": str(), "token_ref": str(),
				"allow_private_endpoint": {Type: "boolean"}, "private_egress_cidrs": {Type: "array", Items: str()},
				"auto": {Type: "boolean", Description: "Upload each new finding without an operator."},
			}, Required: []string{"base_url", "token_ref"}},
	}, "repository")
	secretRepoWebhookReceipt := object(map[string]*Schema{
		"capability": str(), "provider": str(), "repository": str(), "source_id": uuid(),
		"run_id": uuid(), "queued": {Type: "boolean"}, "status": str(),
		"outbox_destination": str(), "scanner": str(), "discovery_run_path": str(),
		// A native hook's push of several branches or tags queues a scan
		// each (OD-3): every queued run, and the refs past the bound.
		"runs": {Type: "array", Items: object(map[string]*Schema{
			"ref": str(), "run_id": uuid(), "discovery_run_path": str(),
		}, "ref", "run_id", "discovery_run_path")},
		"refs_not_scanned": {Type: "integer"},
	}, "capability", "provider", "repository", "source_id", "run_id", "queued", "status", "outbox_destination", "scanner", "discovery_run_path")
	thirdPartySecretScanProvider := object(map[string]*Schema{
		"id": str(), "name": str(),
		"artifact_kinds":  {Type: "array", Items: str()},
		"ingest_mode":     str(),
		"secret_handling": str(),
		"outbox_mode":     str(),
	}, "id", "name", "artifact_kinds", "ingest_mode", "secret_handling", "outbox_mode")
	thirdPartySecretScanPosture := object(map[string]*Schema{
		"capability": str(), "served": {Type: "boolean"}, "generated_at": str(),
		"providers":             {Type: "array", Items: ref("ThirdPartySecretScanProvider")},
		"ingest_paths":          {Type: "array", Items: str()},
		"queue_model":           str(),
		"scanner":               str(),
		"minimum_rules_active":  {Type: "integer"},
		"redaction_model":       str(),
		"event_flow":            {Type: "array", Items: str()},
		"release_gates":         {Type: "array", Items: ref("SecretRepositoryScanGate")},
		"operator_actions":      {Type: "array", Items: str()},
		"residuals":             {Type: "array", Items: str()},
		"evidence_refs":         {Type: "array", Items: str()},
		"architecture_controls": {Type: "array", Items: str()},
	}, "capability", "served", "generated_at", "providers", "ingest_paths", "queue_model", "scanner", "minimum_rules_active", "redaction_model", "event_flow", "release_gates", "operator_actions", "residuals", "evidence_refs", "architecture_controls")
	thirdPartySecretScanIngestReq := object(map[string]*Schema{
		"source": str(), "artifact_path": str(), "artifact_kind": str(), "event": str(), "credential_ref": str(),
		"signature_path": str(), "signer_public_key_pem": str(), "require_signature": {Type: "boolean"},
		"delete_artifact_after_scan": {Type: "boolean"},
		"annotation": object(map[string]*Schema{
			"system":   {Type: "string", Enum: []string{"github", "gitlab"}, Description: "CI logs only: where the run's commit lives."},
			"base_url": str(), "token_ref": str(), "username_ref": str(),
			"allow_private_endpoint": {Type: "boolean"}, "private_egress_cidrs": {Type: "array", Items: str()},
			"repo": str(), "commit_sha": str(), "repository": str(), "digest": str(),
			"auto": {Type: "boolean", Description: "Annotate each new finding without an operator."},
		}, "base_url", "token_ref"),
		"collect": {Type: "object", Description: "N6: read the content from the provider instead of artifact_path, in the layout of its export — an image (registry: repository and a tag or sha256 digest, every platform, config and layer files, digests checked), Slack channel history (channels, a bot token reference), Jira issues (jql, a token reference), CI logs (system github or gitlab, repo, a token reference), and (OD-4) Microsoft Teams channel messages (team, channels, a Microsoft Graph token reference) or Confluence content (cql, a token reference; base_url includes the site's context path). Credentials are operator-approved references; a private endpoint needs allow_private_endpoint, its CIDRs and the private-egress permission.",
			Properties: map[string]*Schema{
				"base_url": str(), "token_ref": str(), "username_ref": str(),
				"repository": str(), "reference": str(), "channels": {Type: "array", Items: str()}, "jql": str(),
				"team":      {Type: "string", Description: "Teams: the team's ID (a GUID); channels are its channel IDs (19:...@thread.tacv2)"},
				"cql":       {Type: "string", Description: "Confluence: the pages, blog posts and comments to read, as a CQL query"},
				"system":    {Type: "string", Enum: []string{"github", "gitlab"}, Description: "CI logs: the system the runs or jobs are read from"},
				"repo":      {Type: "string", Description: "CI logs: a GitHub owner/name, or a GitLab project's ID or path"},
				"since":     {Type: "string", Description: "lookback for Slack history, Jira issues, CI runs, Teams messages and Confluence content, such as 720h"},
				"max_items": {Type: "integer"}, "max_bytes": {Type: "integer"},
				"allow_private_endpoint": {Type: "boolean"}, "private_egress_cidrs": {Type: "array", Items: str()},
			}, Required: []string{"base_url"}},
	}, "source")
	thirdPartySecretScanReceipt := object(map[string]*Schema{
		"capability": str(), "provider": str(), "source": str(), "source_id": uuid(),
		"run_id": uuid(), "queued": {Type: "boolean"}, "status": str(),
		"outbox_destination": str(), "scanner": str(), "discovery_run_path": str(),
	}, "capability", "provider", "source", "source_id", "run_id", "queued", "status", "outbox_destination", "scanner", "discovery_run_path")
	dynamicLeaseRenewReq := object(map[string]*Schema{
		"extend_seconds": {Type: "integer"},
	}, "extend_seconds")
	leaseFailureCause := &Schema{Type: "string", Enum: []string{"target_unreachable", "target_certificate_untrusted", "target_refused_sign_in", "target_refused_change"}, Description: "Why a pending lease is not issued yet: the provider's database could not be reached, its certificate is not trusted, it refused the sign-in, or it refused the change. Never the target's own text."}
	dynamicLease := object(refusalSchema(map[string]*Schema{
		"id": str(), "provider": str(), "role": str(), "state": str(), "last_failure_cause": leaseFailureCause,
		"credential": {Type: "string", Description: "Reveal-once provider credential on issue. A Kubernetes renewal returns a replacement bound token with a new lease ID after predecessor revocation completes. Metadata reads omit this field."}, "issued_at": timestamp(), "expires_at": timestamp(),
		"hard_expires_at":    {Type: "string", Format: "date-time", Description: "Original lease renewal ceiling. Not proof of native credential expiry."},
		"native_expires_at":  {Type: "string", Format: "date-time", Description: "The credential's own expiry, which native_expiry_kind names: an AWS STS session expiration returned by the provider (or an hour after it when role_chaining is set, the longest a session chained from it can run), or an OAuth or GitHub App token's expiry. An early lease revoke of an AWS session remains pending until this time unless the provider has revoke_with_deny_policy, which denies the exact session through its role sooner; an OAuth token without a revocation endpoint, or a token whose credential is not at hand, lapses then."},
		"native_expiry_kind": {Type: "string", Enum: []string{"aws_session", "oauth_token", "github_app_token"}, Description: "Whose native expiry native_expires_at is (OD-5)."},
		"role_chaining":      {Type: "boolean", Description: "The AWS STS session was issued able to assume other roles (the provider has allow_role_chaining). Without it the session's policy denies sts:AssumeRole, so nothing chained from it outlives its revocation."},
		"requested_by":       {Type: "string", Description: "The subject whose request opened the lease; absent for a lease from before it was recorded."},
		"revocation_method":  {Type: "string", Enum: []string{"deny_policy", "native_expiry", "token_revoked"}, Description: "For a lease whose revocation completed, how its credential ended: deny_policy when an inline policy on an AWS STS session's role, read back before completion, denies that one session (aws:userid) before its expiry — AWS enforces the denial; token_revoked when the provider confirmed a GitHub App or OAuth token ended when it was presented (GitHub's DELETE /installation/token, an RFC 7009 revocation endpoint); native_expiry when the session or token lapsed at its own expiry. Absent for other providers, which remove the credential themselves."},
		"revocation_status":  {Type: "string", Enum: []string{"none", "pending", "completed", "failed"}, Description: "Provider revocation progress. Revoked lease state alone acknowledges queuing, not provider removal. After failed, POST revoke with a fresh Idempotency-Key queues a new audited provider-removal attempt; replaying the old key returns its original receipt."},
		"revoked_at":         timestamp(), "revocation_completed_at": timestamp(),
		"revocation_attempts":        {Type: "integer", Description: "While revocation_status is pending: how often the provider was tried."},
		"revocation_last_cause":      leaseFailureCause,
		"revocation_next_attempt_at": {Type: "string", Format: "date-time", Description: "While revocation_status is pending: when the next try is."},
	}), "id", "provider", "role", "state", "issued_at", "expires_at")
	transitKeyReq := object(map[string]*Schema{
		"name": str(), "kind": {Type: "string", Enum: []string{"aead", "hmac", "sign"}, Description: "aead encrypts and decrypts, hmac computes and checks a MAC, sign signs and verifies."},
	}, "name", "kind")
	transitRotateReq := object(map[string]*Schema{
		"name": str(),
	}, "name")
	transitKey := object(map[string]*Schema{
		"name": str(), "kind": {Type: "string", Enum: []string{"aead", "hmac", "sign"}}, "version": {Type: "integer"},
		"min_available_version": {Type: "integer", Description: "Oldest retained version; versions below it were trimmed and can no longer decrypt or verify."},
	}, "name", "kind", "version")
	transitTrimReq := object(map[string]*Schema{
		"name":                  str(),
		"min_available_version": {Type: "integer", Description: "Oldest version the key keeps. Every version below it is destroyed, irreversibly."},
	}, "name", "min_available_version")
	transitDeleteReq := object(map[string]*Schema{
		"name":         str(),
		"confirm_name": {Type: "string", Description: "The key's name again. Deleting destroys every version irreversibly."},
	}, "name", "confirm_name")
	transitKeyDeleted := object(map[string]*Schema{
		"name": str(), "deleted": {Type: "boolean"},
	}, "name", "deleted")
	transitKeyList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("TransitKey")},
	}, "items")
	kmipClient := object(map[string]*Schema{
		"id":   str(),
		"name": str(),
		"state": {Type: "string", Enum: []string{"awaiting_enrollment", "enrollment_expired", "enrolled", "enrolled_reenrolling"},
			Description: "enrolled once a client's first KMIP request bound its certificate with the enrollment; enrolled_reenrolling while a new enrollment waits for the client's next certificate."},
		"fingerprint":           {Type: "string", Description: "SHA-256 of the bound certificate's DER."},
		"subject":               str(),
		"not_after":             timestamp(),
		"enrolled_at":           timestamp(),
		"enrollment_expires_at": timestamp(),
		"created_at":            timestamp(),
		"detail":                str(),
	}, "id", "name", "state", "created_at", "detail")
	kmipClientList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("KMIPClient")},
	}, "items")
	kmipClientRegisterRequest := object(map[string]*Schema{
		"name": {Type: "string", Description: "1 to 128 printable characters naming the client, such as the appliance."},
	}, "name")
	kmipClientEnrollment := object(map[string]*Schema{
		"client": ref("KMIPClient"),
		"enrollment": object(map[string]*Schema{
			"username":   {Type: "string", Description: "The KMIP username: the registration's ID."},
			"password":   {Type: "string", Description: "The KMIP password, shown once; the server keeps only its SHA-256."},
			"expires_at": timestamp(),
		}, "username", "password", "expires_at"),
	}, "client", "enrollment")
	transitKeyVersion := object(map[string]*Schema{
		"version": {Type: "integer"}, "current": {Type: "boolean"},
		"fact_id":     {Type: "string", Description: "ID of the event that records this version's create or rotate fact (A126). Absent for a version saved before facts existed and not yet reconciled."},
		"recorded":    {Type: "boolean", Description: "The event log records this version's lifecycle fact."},
		"recorded_at": timestamp(),
	}, "version", "current", "recorded")
	transitKeyVersionList := object(map[string]*Schema{
		"name": str(), "kind": str(), "versions": {Type: "array", Items: ref("TransitKeyVersion")},
	}, "name", "kind", "versions")
	transitServicePosture := object(map[string]*Schema{
		"served": {Type: "boolean"}, "persistence_configured": {Type: "boolean"},
		"restore_state": str(), "recovery_ready": {Type: "boolean"}, "detail": str(), "recovery": str(),
	}, "served", "persistence_configured", "restore_state", "recovery_ready", "detail")
	kmipPosture := object(map[string]*Schema{
		"state": str(), "configured": {Type: "boolean"}, "served": {Type: "boolean"},
		"listening": {Type: "boolean"}, "tenant_bound": {Type: "boolean"}, "address": str(),
		"transport": str(), "profile": str(), "objects": {Type: "array", Items: str()},
		"operations": {Type: "array", Items: str()}, "detail": str(), "recovery": str(),
		"client_registrations": {Type: "boolean", Description: "The listener serves every tenant's registered clients (/api/v1/kmip/clients)."},
	}, "state", "configured", "served", "listening", "tenant_bound", "transport", "profile", "objects", "operations", "detail", "client_registrations")
	transitPosture := object(map[string]*Schema{
		"checked_at": timestamp(), "effect_free": {Type: "boolean"},
		"transit": ref("TransitServicePosture"), "kmip": ref("KMIPPosture"),
		"recovery_steps": {Type: "array", Items: str()}, "proof": {Type: "array", Items: str()},
	}, "checked_at", "effect_free", "transit", "kmip", "recovery_steps", "proof")
	transitEncryptReq := object(map[string]*Schema{
		"key": str(), "plaintext": {Type: "string", Format: "byte"}, "aad": {Type: "string", Format: "byte"},
	}, "key", "plaintext")
	transitCiphertextReq := object(map[string]*Schema{
		"key": str(), "ciphertext": str(), "aad": {Type: "string", Format: "byte"},
	}, "key", "ciphertext")
	transitCiphertext := object(map[string]*Schema{
		"ciphertext": str(), "version": {Type: "integer"},
	}, "ciphertext", "version")
	transitPlaintext := object(map[string]*Schema{
		"plaintext": {Type: "string", Format: "byte"},
	}, "plaintext")
	transitHMACReq := object(map[string]*Schema{
		"key": str(), "data": {Type: "string", Format: "byte"},
	}, "key", "data")
	transitHMAC := object(map[string]*Schema{
		"hmac": {Type: "string", Format: "byte"},
	}, "hmac")
	transitSignReq := object(map[string]*Schema{
		"key": str(), "message": {Type: "string", Format: "byte"},
	}, "key", "message")
	transitSignature := object(map[string]*Schema{
		"signature": {Type: "string", Format: "byte"}, "public_der": {Type: "string", Format: "byte"},
	}, "signature", "public_der")
	transitVerifyReq := object(map[string]*Schema{
		"message": {Type: "string", Format: "byte"}, "signature": {Type: "string", Format: "byte"}, "public_der": {Type: "string", Format: "byte"},
	}, "message", "signature", "public_der")
	transitVerify := object(map[string]*Schema{
		"valid": {Type: "boolean"},
	}, "valid")
	codeSigningReq := object(map[string]*Schema{
		"key_id": str(), "artifact_type": str(), "digest": {Type: "string", Format: "byte"}, "preview_fingerprint": str(),
		"artifact_name": {Type: "string", MaxLength: 256, Description: "What is signed, such as the file name. The approval review shows it. Printable text without control characters."},
		"reason":        {Type: "string", MaxLength: 512, Description: "Why this artifact is signed. The approval review shows it. Printable text without control characters."},
		"payload":       {Type: "string", Format: "byte", Description: "The signed bytes themselves, when they say what is signed, such as cosign's image payload. digest must be their SHA-256. The approval review shows the repository and image digest read from them. At most 64 KiB."},
	}, "key_id", "artifact_type", "digest")
	codeSigningKeylessReq := object(map[string]*Schema{
		"artifact_type": str(), "digest": {Type: "string", Format: "byte"},
		"identity_method": str(), "identity_payload": {Type: "string", Format: "byte"},
		"fulcio_san": str(), "fulcio_issuer": str(), "preview_fingerprint": str(),
	}, "artifact_type", "digest", "identity_method", "identity_payload")
	codeSigningPreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "mode": {Type: "string", Enum: []string{"key", "keyless"}},
		"ready": {Type: "boolean"}, "effect_free": {Type: "boolean"}, "artifact_type": str(), "digest_sha256": str(),
		"key_id": str(), "identity_method": str(), "required_permission": str(),
		"request_fingerprint": str(), "configuration_fingerprint": str(), "signing_algorithm": str(),
		"transparency_destination": str(), "approval_required": {Type: "boolean"},
		"transparency": {Type: "string", Enum: []string{"not_logged"}, Description: "present when the installation publishes to no transparency log"},
		"blockers":     {Type: "array", Items: str()}, "preview_reads": {Type: "array", Items: str()},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()},
		"execute_writes": {Type: "array", Items: str()}, "execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()}, "verification_steps": {Type: "array", Items: str()},
		"cli_argv": {Type: "array", Items: str()}, "secret_data_handling": str(),
	}, "capability", "operation", "mode", "ready", "effect_free", "artifact_type", "digest_sha256",
		"required_permission", "request_fingerprint", "configuration_fingerprint", "approval_required", "blockers",
		"preview_reads", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects",
		"recovery_steps", "verification_steps", "cli_argv", "secret_data_handling")
	codeSigningKeyCertificate := object(map[string]*Schema{
		"key_id": str(), "algorithm": str(), "public_key_der": {Type: "string", Format: "byte"},
		"chain_pem": str(), "leaf_fingerprint": str(), "not_after": timestamp(), "code_signing_eku": {Type: "boolean"},
		"source":      {Type: "string", Enum: []string{"attached", "configured"}},
		"attached_by": str(), "attached_at": timestamp(),
	}, "key_id", "algorithm", "public_key_der", "chain_pem", "leaf_fingerprint", "not_after", "code_signing_eku", "source")
	codeSigningKeyCertificateAttach := object(map[string]*Schema{"chain_pem": str()}, "chain_pem")
	codeSigningKeyCertificateDetached := object(map[string]*Schema{
		"key_id": str(), "leaf_fingerprint": str(), "configured_chain_served": {Type: "boolean"},
	}, "key_id", "leaf_fingerprint", "configured_chain_served")
	codeSigningKeyStatus := object(map[string]*Schema{
		"key_id": str(), "state": {Type: "string", Enum: []string{"active", "disabled", "revoked", "retired", "ended", "not_yet_valid"}, Description: "only an active key signs"}, "algorithm": str(),
		"source":                 {Type: "string", Enum: []string{"configuration", "api"}},
		"compromised":            {Type: "boolean", Description: "a certificate for the key was revoked, or is being revoked, for keyCompromise"},
		"certificate_revoked_at": timestamp(), "certificate_revocation_reason": str(), "certificate_ends_soon": {Type: "boolean"},
		"replaces": str(), "replaced_by": str(), "retired_at": timestamp(),
		"location":    {Type: "string", Description: "signer for a key held in the isolated signer, or the name of the HSM or KMS provider that holds it"},
		"disabled_by": str(), "disabled_reason": str(), "disabled_at": timestamp(),
		"certificate_source":  {Type: "string", Enum: []string{"attached", "configured"}},
		"certificate_subject": str(), "certificate_issuer": str(), "certificate_fingerprint": str(),
		"certificate_not_after": timestamp(), "last_used_at": timestamp(),
	}, "key_id", "state", "algorithm", "source", "location")
	codeSigningKeyCreateRequest := object(map[string]*Schema{
		"key_id":    {Type: "string", Description: "letters, digits, dots, underscores and hyphens, up to 64"},
		"algorithm": {Type: "string", Enum: []string{"ecdsa-p256", "rsa-2048", "rsa-3072", "rsa-4096"}, Description: "default ecdsa-p256"},
	}, "key_id")
	codeSigningKeyExchangeRequest := object(map[string]*Schema{
		"new_key_id":   str(),
		"reason":       {Type: "string", Description: "why the key is exchanged, at most 500 characters"},
		"ca_id":        {Type: "string", Description: "the trstctl CA that issues the new key's certificate; required when the old key has one"},
		"profile_name": {Type: "string", Description: "the code-signing profile; required with ca_id"},
		"common_name":  str(),
		"ttl_seconds":  {Type: "integer"},
	}, "new_key_id", "reason")
	codeSigningKeyList := object(map[string]*Schema{
		"items": {Type: "array", Items: &Schema{Ref: "#/components/schemas/CodeSigningKeyStatus"}},
	}, "items")
	codeSigningKeyStateRequest := object(map[string]*Schema{"reason": {Type: "string", Description: "why the key is switched off or on again, at most 500 characters"}}, "reason")
	codeSigningKeyIssueRequest := object(map[string]*Schema{
		"ca_id":        {Type: "string", Description: "the trstctl CA that issues the certificate"},
		"profile_name": {Type: "string", Description: "the code-signing profile the certificate is issued under"},
		"common_name":  {Type: "string", Description: "the publisher name; optional when the profile lists exactly one"},
		"ttl_seconds":  {Type: "integer", Description: "validity asked for; default 90 days, or the profile's ceiling if lower"},
	}, "ca_id", "profile_name")
	codeSigningKeyCSRRequest := object(map[string]*Schema{"common_name": str()}, "common_name")
	codeSigningKeyCSR := object(map[string]*Schema{"key_id": str(), "csr_pem": str()}, "key_id", "csr_pem")
	codeSigningSignature := object(map[string]*Schema{
		"operation_id": {Type: "string", Description: "the signing operation; read its transparency entry by it (P9-L2)"},
		"algorithm":    str(), "key_id": str(), "artifact_name": str(), "certificate_serial": str(), "artifact_type": str(), "digest": {Type: "string", Description: "the signed digest in hex"},
		"signature": {Type: "string", Format: "byte"}, "public_key_der": {Type: "string", Format: "byte"},
		"fulcio_san": str(), "fulcio_issuer": str(), "transparency_destination": str(),
		"transparency": {Type: "string", Enum: []string{"not_logged"}, Description: "present when the installation publishes to no transparency log"},
	}, "algorithm", "artifact_type", "signature", "public_key_der")
	// Managed-key (BYOK/HSM) lifecycle schemas (CRYPTO-005). public_der is the PKIX
	// public key (base64 in JSON); the private material is never represented here.
	managedKeyGenerateReq := object(map[string]*Schema{
		"provider":  {Type: "string", Enum: []string{"aws", "azure-key-vault", "gcp-kms", "pkcs11", "tpm2", "yubihsm2"}},
		"algorithm": {Type: "string", Enum: []string{"RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521"}},
	}, "provider", "algorithm")
	managedKeyProviderIDs := []string{"aws", "azure-key-vault", "gcp-kms", "pkcs11", "tpm2", "yubihsm2"}
	managedKeyCustodyRequirement := object(map[string]*Schema{
		"key": str(), "label": str(), "kind": {Type: "string", Enum: []string{"value", "secret_file"}},
		"required": {Type: "boolean"}, "environment_variable": str(), "description": str(),
	}, "key", "label", "kind", "required", "environment_variable", "description")
	managedKeyCustodyProvider := object(map[string]*Schema{
		"id": {Type: "string", Enum: managedKeyProviderIDs}, "label": str(), "custody": str(),
		"requirements": {Type: "array", Items: &Schema{Ref: "#/components/schemas/ManagedKeyCustodyRequirement"}},
	}, "id", "label", "custody", "requirements")
	managedKeyCustodyPlan := object(map[string]*Schema{
		"enabled": {Type: "boolean"}, "lifecycle_attached": {Type: "boolean"}, "ready": {Type: "boolean"},
		"configured_provider": {Type: "string", Enum: append([]string{""}, managedKeyProviderIDs...), Description: "The default provider a key goes to when neither the request nor the tenant names one."},
		"configured_providers": {Type: "array", Items: &Schema{Type: "string", Enum: managedKeyProviderIDs},
			Description: "Every provider the deployment runs at once; a key may be generated under any of them unless the tenant is pinned."},
		"tenant_provider":    {Type: "string", Enum: managedKeyProviderIDs, Description: "The provider the caller's tenant is pinned to; absent when the tenant chooses per key."},
		"configuration_mode": {Type: "string", Enum: []string{"startup_static"}},
		"secret_delivery":    {Type: "string", Enum: []string{"file_reference_only"}},
		"restart_required":   {Type: "boolean"}, "security_boundary": str(),
		"providers": {Type: "array", Items: &Schema{Ref: "#/components/schemas/ManagedKeyCustodyProvider"}},
		"blockers":  {Type: "array", Items: str()},
	}, "enabled", "lifecycle_attached", "ready", "configured_provider", "configured_providers", "configuration_mode", "secret_delivery", "restart_required", "security_boundary", "providers", "blockers")
	managedKeyGenerationPreviewReq := object(map[string]*Schema{
		"provider":  {Type: "string", Enum: managedKeyProviderIDs},
		"algorithm": {Type: "string", Enum: []string{"RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521"}},
	}, "provider", "algorithm")
	managedKeyGenerationPreview := object(map[string]*Schema{
		"ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"provider": {Type: "string", Enum: managedKeyProviderIDs}, "provider_label": str(), "algorithm": str(),
		"configuration_mode": {Type: "string", Enum: []string{"startup_static"}}, "restart_required": {Type: "boolean"},
		"extractable": {Type: "boolean"}, "private_key_location": str(), "required_permission": str(), "approval_required": {Type: "boolean"},
		"requirements":   {Type: "array", Items: &Schema{Ref: "#/components/schemas/ManagedKeyCustodyRequirement"}},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()},
		"execution_writes": {Type: "array", Items: str()}, "execution_external_effects": {Type: "array", Items: str()},
		"proof": {Type: "array", Items: str()}, "blockers": {Type: "array", Items: str()},
	}, "ready", "effect_free", "provider", "provider_label", "algorithm", "configuration_mode", "restart_required", "extractable", "private_key_location", "required_permission", "approval_required", "requirements", "preview_writes", "preview_external_effects", "execution_writes", "execution_external_effects", "proof", "blockers")
	managedKeyActionReq := object(map[string]*Schema{
		"key_id":   str(),
		"provider": {Type: "string", Description: "The key's provider, as the inventory reports it; needed only when the handle exists under more than one provider."},
	}, "key_id")
	managedKeyApprovalReq := object(map[string]*Schema{
		"key_id": str(), "action": {Type: "string", Enum: managedKeyApprovalActions},
		"request_id": uuid(), "intent_digest": str(),
		"single_operator": {Type: "boolean", Description: "The requester approving their own request under the tenant's single-operator mode; refused otherwise and under regulated governance."},
	}, "key_id", "action", "request_id", "intent_digest")
	managedKeyApproval := object(map[string]*Schema{
		"resource": str(), "action": {Type: "string", Enum: managedKeyCanonicalApprovalActions},
		"approver": str(), "approvals": {Type: "integer"},
	}, "resource", "action", "approver", "approvals")
	managedKeyState := &Schema{Type: "string", Description: "States: active, superseded, revoked, deletion_pending, zeroized. deletion_pending means the provider accepted deletion and signing is blocked, but provider-held key material may remain during its retention window; zeroized means local device destruction was confirmed."}
	managedKey := object(map[string]*Schema{
		"provider": {Type: "string", Description: "The provider holding the key."},
		"key_id":   str(), "algorithm": str(), "version": {Type: "integer"}, "state": managedKeyState,
		"public_der":         {Type: "string", Format: "byte"},
		"extractable":        {Type: "boolean"},
		"custody_status":     {Type: "string", Enum: []string{"not_checked", "pending", "verified", "unavailable"}},
		"custody_checked_at": timestamp(),
	}, "provider", "key_id", "algorithm", "version", "state")
	managedKeyRecord := object(map[string]*Schema{
		"provider": str(), "key_id": str(), "algorithm": str(), "version": {Type: "integer"},
		"state": managedKeyState, "public_der": {Type: "string", Format: "byte"},
		"extractable": {Type: "boolean"}, "created_at": timestamp(), "updated_at": timestamp(),
		"custody_status":     {Type: "string", Enum: []string{"not_checked", "pending", "verified", "unavailable"}},
		"custody_checked_at": timestamp(),
		"provider_created_at": {Type: "string", Format: "date-time",
			Description: "When the provider itself created the key, as a lifecycle result reported it (cloud KMS providers); absent until one does."},
		"provider_deletion_at": {Type: "string", Format: "date-time",
			Description: "When the provider will destroy the key's material, once destruction is scheduled (cloud KMS providers)."},
		"compromised": {Type: "boolean", Description: "a certificate for the key was revoked, or is being revoked, for keyCompromise"},
	}, "provider", "key_id", "algorithm", "version", "state", "extractable", "created_at", "updated_at", "custody_status")
	managedKeyRecordList := object(map[string]*Schema{
		"items": {Type: "array", Items: ref("ManagedKeyRecord")}, "next_cursor": str(),
	}, "items", "next_cursor")
	managedKeyOperation := object(map[string]*Schema{
		"operation_id": str(), "status": {Type: "string", Enum: []string{"queued", "completed", "failed"}},
		"status_url": str(), "provider": str(), "action": str(), "key_id": str(),
		"result_key_id": str(), "updated_at": timestamp(),
		"failure_code": {Type: "string", Enum: []string{"signer_capacity", "deletion_pending", "operation_failed"}, Description: "Failure category on a failed operation. The response never includes a raw provider error."},
		"next_action":  {Type: "string", Description: "Recovery guidance for a failed operation or queued cloud key creation awaiting confirmation. Search hints identify expected objects only. Replaying the accepted request returns its original receipt."},
		"audit_url":    {Type: "string", Description: "Tenant audit events filtered by this operation ID, for callers with audit:read."},
	}, "operation_id", "status", "status_url")
	secretValue := object(map[string]*Schema{
		"name": str(), "value": str(), "version": {Type: "integer"},
	}, "name", "value")
	shareReq := object(map[string]*Schema{
		"value": str(), "ttl_seconds": {Type: "integer"},
		"preview_fingerprint": {Type: "string", Description: "Optional server-keyed fingerprint returned by SharePreview. When supplied, creation fails closed if the reviewed lifetime changed."},
	}, "value")
	sharePreviewReq := object(map[string]*Schema{
		"ttl_seconds": {Type: "integer", Description: "Requested lifetime in seconds. Zero selects the 24-hour default; explicit values must be between 60 seconds and 7 days."},
	})
	sharePreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"requested_ttl_seconds": {Type: "integer"}, "effective_ttl_seconds": {Type: "integer"},
		"required_permission": str(), "request_fingerprint": str(), "sensitive_change_approval_configured": {Type: "boolean", Description: "An approval recorder is configured. Use secret_change_approval_required for enforcement on changes to stored secrets."},
		"secret_change_approval_required": secretChangePolicy,
		"blockers":                        {Type: "array", Items: str()}, "preview_writes": {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()}, "execute_writes": {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()}, "recovery_steps": {Type: "array", Items: str()},
		"verification_steps": {Type: "array", Items: str()}, "cli_argv": {Type: "array", Items: str()},
		"secret_data_handling": str(),
	}, "capability", "operation", "ready", "effect_free", "requested_ttl_seconds", "effective_ttl_seconds",
		"required_permission", "request_fingerprint", "sensitive_change_approval_configured", "blockers", "preview_writes",
		"preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "cli_argv", "secret_data_handling")
	shareToken := object(map[string]*Schema{
		"token": str(), "expires_at": timestamp(),
	}, "token")
	shareRedeemReq := object(map[string]*Schema{
		"token": str(),
	}, "token")
	shareValue := object(map[string]*Schema{
		"value": str(),
	}, "value")
	secretRecoverReq := object(map[string]*Schema{
		"at":      {Type: "string", Format: "date-time", Description: "recover the version that was current at this time; give this or version"},
		"version": {Type: "integer", Description: "recover this version; give this or at"},
	})
	secretHistory := object(map[string]*Schema{
		"name": str(), "version": {Type: "integer", Description: "the version read; with value"}, "value": str(),
		"versions": {Type: "array", Description: "every stored version, newest first, when the read names no version; carries no value", Items: object(map[string]*Schema{
			"version":    {Type: "integer"},
			"written_at": timestamp(),
			"written_by": {Type: "string", Description: "the subject that wrote the version; absent for a version from before it was kept"},
			"written_via": {Type: "string", Enum: []string{"person", "rotation", "recovery", "import", "promotion", "restore", "undelete"},
				Description: "by what the version was written; absent for a version from before it was kept"},
			"recovered_from_version": {Type: "integer", Description: "the version a recovery copied"},
		}, "version", "written_at")},
	}, "name")
	pkiSecretReq := object(map[string]*Schema{
		"common_name": {
			Type:        "string",
			Description: "Deprecated server-side-keygen mode: trstctl generates and returns the subject key, and records issuance.server_side_keygen before doing so.",
		},
		"csr_pem": {
			Type:        "string",
			Description: "Recommended requester-key mode: one self-signed PKCS#10 PEM request. trstctl signs it and never receives or returns the matching private key.",
		},
		"ttl_seconds": {Type: "integer"},
		"role":        {Type: "string", Description: "The certificate rule to issue under. An organization that has certificate rules is held to one; left out, the default rule or the only rule applies."},
		"preview_fingerprint": {
			Type:        "string",
			Description: "Optional server-keyed fingerprint returned by preview. When supplied, execution fails closed if the reviewed tenant, principal, CA, custody input, profile, or TTL changed.",
		},
	})
	pkiSecretReq.OneOf = []*Schema{{Required: []string{"common_name"}}, {Required: []string{"csr_pem"}}}
	pkiSecretPrerequisite := object(map[string]*Schema{
		"id": str(), "ready": {Type: "boolean"}, "detail": str(), "remediation": str(),
	}, "id", "ready", "detail")
	pkiSecretPreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"custody_mode": str(), "common_name": str(), "dns_names": {Type: "array", Items: str()}, "requested_ttl_seconds": {Type: "integer"},
		"effective_ttl_seconds": {Type: "integer"}, "profile": str(), "ca_certificate_sha256": str(),
		"role": str(), "role_version": {Type: "integer"}, "approval_required": {Type: "boolean"}, "warnings": {Type: "array", Items: str()},
		"csr_sha256": str(), "subject_key_algorithm": str(), "subject_key_bits": {Type: "integer"},
		"required_permission":  {Type: "string", Description: "Primary route permission retained for existing callers. Use required_permissions for the full set."},
		"required_permissions": {Type: "array", Items: str(), Description: "All permissions checked for both preview and issuance."},
		"request_fingerprint":  str(), "vault_path": str(),
		"prerequisites": {Type: "array", Items: &Schema{Ref: "#/components/schemas/PKISecretPrerequisite"}},
		"blockers":      {Type: "array", Items: str()}, "preview_writes": {Type: "array", Items: str()},
		"preview_external_effects": {Type: "array", Items: str()}, "execute_writes": {Type: "array", Items: str()},
		"execute_external_effects": {Type: "array", Items: str()}, "recovery_steps": {Type: "array", Items: str()},
		"verification_steps": {Type: "array", Items: str()}, "cli_argv": {Type: "array", Items: str()},
		"secret_data_handling": str(),
	}, "capability", "operation", "ready", "effect_free", "custody_mode", "common_name", "dns_names", "requested_ttl_seconds",
		"effective_ttl_seconds", "profile", "subject_key_algorithm", "subject_key_bits", "required_permission", "required_permissions",
		"request_fingerprint", "vault_path", "prerequisites", "blockers", "preview_writes", "preview_external_effects",
		"execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "cli_argv", "secret_data_handling")
	pkiSecret := object(map[string]*Schema{
		"certificate_id": uuid(), "serial": str(), "common_name": str(), "certificate": str(), "private_key": str(),
		"role": str(), "issuing_ca": str(), "warnings": {Type: "array", Items: str()},
	}, "certificate_id", "serial", "common_name", "certificate")
	machineLoginReq := object(map[string]*Schema{
		"method": str(), "credential": str(),
		"preview_fingerprint": {Type: "string", Description: "Optional tenant- and method-bound fingerprint from the authenticated preview route. When supplied, login fails closed if method configuration, enabled state, or session lifetime changed."},
		"replaces":            {Type: "string", Description: "Optional ID of an earlier session of the same principal and method, ended once this login succeeds: for a client that kept a session's ID but lost its token, such as a restarted CSI plugin. Another principal's session, or one already ended, is left as it is."},
	}, "credential")
	machineLoginPreviewReq := object(map[string]*Schema{
		"method": {Type: "string", Description: "Exact configured machine-auth method name. Empty selects the builtin token method for compatibility."},
	})
	machineLoginPrerequisite := object(map[string]*Schema{
		"id": str(), "ready": {Type: "boolean"}, "detail": str(), "remediation": str(),
	}, "id", "ready", "detail")
	machineLoginPreview := object(map[string]*Schema{
		"capability": str(), "operation": str(), "ready": {Type: "boolean"}, "effect_free": {Type: "boolean"},
		"method": {Ref: "#/components/schemas/MachineAuthMethod"}, "tenant_binding": str(), "credential_format": str(),
		"session_ttl_seconds": {Type: "integer"}, "required_permission": str(), "request_fingerprint": str(),
		"prerequisites": {Type: "array", Items: &Schema{Ref: "#/components/schemas/MachineLoginPrerequisite"}},
		"blockers":      {Type: "array", Items: str()}, "preview_reads": {Type: "array", Items: str()},
		"preview_writes": {Type: "array", Items: str()}, "preview_external_effects": {Type: "array", Items: str()},
		"execute_writes": {Type: "array", Items: str()}, "execute_external_effects": {Type: "array", Items: str()},
		"recovery_steps": {Type: "array", Items: str()}, "verification_steps": {Type: "array", Items: str()},
		"cli_argv": {Type: "array", Items: str()}, "secret_data_handling": str(),
		"single_use":       {Type: "boolean", Description: "The credential logs in once: OIDC, JWT, Kubernetes, GCP, Azure and AWS IAM proofs are replay-guarded."},
		"credential_reuse": {Type: "string", Description: "Whether the same credential logs in again, in plain words."},
	}, "capability", "operation", "ready", "effect_free", "method", "tenant_binding", "credential_format", "single_use", "credential_reuse",
		"session_ttl_seconds", "required_permission", "request_fingerprint", "prerequisites", "blockers", "preview_reads",
		"preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps",
		"verification_steps", "cli_argv", "secret_data_handling")
	machineLoginResp := object(map[string]*Schema{
		"session_id": str(),
		"principal":  str(),
		"method":     str(),
		"scopes":     {Type: "array", Items: str()},
		"expires_at": timestamp(),
		"token":      {Type: "string", Description: "One-time opaque bearer for this scoped machine session. The server stores only its hash; copy it before dismissing the response."},
		"replaced":   {Type: "boolean", Description: "The earlier session the request named in replaces was ended."},
	}, "session_id", "principal", "method", "scopes", "expires_at", "token")

	// Served AI / RCA / NL-query / MCP surface (SURFACE-003). Every request is
	// allow-listed and typed (no raw SQL/Cypher); every answer is grounded in cited
	// REAL records (citations reference actual rows/events), and no key material
	// appears in any response (AN-8). The surfaces a query may name are the typed
	// query-layer surfaces.
	// surfaces is a plain string array (the allow-listed values — owners, certificates,
	// graph, cbom, log — are validated server-side and fail closed on an unknown name);
	// kept un-enumerated so the generated FE type is a clean string[] rather than a
	// union-array.
	aiQueryReq := object(map[string]*Schema{
		"surfaces": {Type: "array", Items: str()},
		"subject":  str(),
		"question": str(),
		"limit":    {Type: "integer"},
	}, "surfaces")
	rcaReq := object(map[string]*Schema{
		"subject": str(), "question": str(),
	}, "question")
	aiAnswer := object(map[string]*Schema{
		"text":            str(),
		"citations":       {Type: "array", Items: str()},
		"sufficient":      {Type: "boolean"},
		"grounded":        {Type: "boolean"},
		"model_generated": {Type: "boolean", Description: "The text opens with a model-written summary: advisory and unverified. The citations are the control plane's own records."},
	}, "text", "sufficient")
	aiStatus := object(map[string]*Schema{
		"enabled":               {Type: "boolean"},
		"model_configured":      {Type: "boolean"},
		"model_mode":            str(),
		"model_name":            str(),
		"runtime":               str(),
		"provider":              str(),
		"endpoint_host":         str(),
		"egress":                str(),
		"pii_egress":            str(),
		"redaction":             str(),
		"residual_refusal_gate": {Type: "boolean"},
		"mcp_identity":          str(),
		"mcp_write_tools":       {Type: "boolean"},
		"rate_max":              {Type: "integer"},
		"rate_window_seconds":   {Type: "integer"},
	}, "enabled", "model_configured", "model_mode", "egress", "pii_egress", "redaction", "residual_refusal_gate")
	mcpToolList := object(map[string]*Schema{
		"identity":      str(),
		"read_only":     {Type: "boolean"},
		"tools":         {Type: "array", Items: str()},
		"descriptions":  {Type: "object", AdditionalProperties: str(), Description: "What each listed tool does."},
		"impact":        {Type: "object", AdditionalProperties: &Schema{Type: "string", Enum: []string{"read", "change", "destructive"}}, Description: "Impact per visible tool. Destructive operations require independent approval."},
		"result_schema": {Type: "object", AdditionalProperties: &Schema{}, Description: "The published JSON Schema (draft-07) every tool result conforms to; MCP clients use it as each tool's output schema."},
		"set":           {Type: "string", Enum: []string{"all", "everyday"}, Description: "Present when the request names q, names, set, limit or schemas: the set the answer was taken from."},
		"total":         {Type: "integer", Description: "Present with set: how many tools matched before limit."},
		"truncated":     {Type: "boolean", Description: "True when limit left matching tools out."},
		"input_schemas": {Type: "object", AdditionalProperties: &Schema{Type: "object", AdditionalProperties: &Schema{}}, Description: "With schemas=true: one JSON Schema per listed tool. It holds only the members the tool takes (path_params, query, body, subject, identity_id, csr_pem, reason, idempotency_key). An oversized or cyclic part is a plain object that names its schema in GET /api/v1/openapi.json. The MCP bridge sends idempotency_key as the Idempotency-Key header."},
	}, "read_only", "tools")
	mcpFinding := object(map[string]*Schema{
		"finding_id":   {Type: "string", Description: "Stable for the same fact: the same evidence yields the same ID on every call."},
		"kind":         str(),
		"summary":      str(),
		"evidence_ids": {Type: "array", Items: str(), Description: "The records the finding rests on, as kind:id references a caller can read back."},
		"source":       {Type: "string", Description: "The record set the finding was read from."},
		"observed_at":  {OneOf: []*Schema{{Type: "string", Format: "date-time"}, {Type: "null"}}, Description: "The time the source recorded the evidence, or null when the source carries no timestamp."},
		"confidence":   {Type: "string", Enum: []string{"verified", "observed", "recorded", "inferred"}, Description: "verified: an observation whose signature the control plane checked; observed: reported from outside trstctl's own record without a checked signature; recorded: trstctl's record of its own action or an operator's statement; inferred: a correlation that can be wrong, such as a match by name only."},
		"attributes":   {Type: "object", AdditionalProperties: str()},
	}, "finding_id", "kind", "summary", "evidence_ids", "source", "observed_at", "confidence")
	mcpToolCall := object(map[string]*Schema{
		"path_params":     {Type: "object", AdditionalProperties: str(), Description: "Named path values for a route-backed tool. Use id for an exact inventory record."},
		"query":           {Type: "object", AdditionalProperties: str(), Description: "Named filters and paging arguments for the selected tool. Pass next_cursor as cursor with the same filters."},
		"body":            {Type: "object", AdditionalProperties: &Schema{}, Description: "JSON object for a permitted operation that takes a request body. Inventory reads have no body."},
		"subject":         str(),
		"identity_id":     {Type: "string", Description: "The lifecycle identity issue_certificate and rotate_certificate act on, through the lifecycle gate (policy and dual control)."},
		"csr_pem":         {Type: "string", Description: "issue_certificate: the subject's PKCS#10 request, so the subject key never reaches trstctl."},
		"reason":          str(),
		"authority_id":    {Type: "string", Description: "No longer accepted: the write tools never issue directly from a CA authority; a call that sends it is refused."},
		"ttl_seconds":     {Type: "integer", Description: "Unused since the write tools act on lifecycle identities."},
		"previous_serial": {Type: "string", Description: "Unused since the write tools act on lifecycle identities."},
	})
	mcpToolResult := object(map[string]*Schema{
		"next_cursor":         {Type: "string", Description: "Opaque token for the next page of the same search. Keep the current filters when using it."},
		"schema":              {Type: "string", Description: "The published result schema this result conforms to (trstctl.mcp.tool-result/v1)."},
		"generated_at":        timestamp(),
		"findings":            {Type: "array", Items: ref("MCPFinding"), Description: "Structured findings behind the narrative, each with evidence IDs, source, time and confidence."},
		"sufficient":          {Type: "boolean", Description: "False when the evidence does not support an answer, the token could not read part of it, or the findings were truncated."},
		"truncated":           {Type: "boolean"},
		"tool":                str(),
		"citations":           {Type: "array", Items: str()},
		"text":                str(),
		"outcome":             {Type: "string", Enum: []string{"queued", "proposed"}, Description: "A certificate write's result: queued (the lifecycle transition is recorded and its CA call is in the outbox) or proposed (dual control applies; nothing was executed, and approval_request_id waits for a distinct approver)."},
		"identity_id":         str(),
		"approval_request_id": str(),
		"certificate_pem":     {Type: "string", Description: "Never set since the write tools act on lifecycle identities."},
		"serial":              {Type: "string", Description: "Never set since the write tools act on lifecycle identities."},
		"not_after":           timestamp(),
	}, "schema", "tool", "text", "generated_at", "findings")

	return map[string]*Schema{
		"Problem":                               problemSchema,
		"ManagedKeyApprovalProblem":             managedKeyApprovalProblem,
		"CapabilityLicensePosture":              capabilityLicensePosture,
		"CapabilityViewStage":                   capabilityViewStage,
		"CapabilityUnavailableAction":           capabilityUnavailableAction,
		"CapabilityRuntimeOperation":            capabilityRuntimeOperation,
		"CapabilityViewActions":                 capabilityViewActions,
		"CapabilityViewItem":                    capabilityViewItem,
		"CapabilityView":                        capabilityView,
		"EnterpriseSupportCoverage":             enterpriseSupportCoverage,
		"EnterpriseSupportStatus":               enterpriseSupportStatus,
		"EnterpriseSupportTier":                 enterpriseSupportTier,
		"EnterpriseSupportSLATarget":            enterpriseSupportSLATarget,
		"EnterpriseProfessionalService":         enterpriseProfessionalService,
		"ManagedOfferingStatus":                 managedOfferingStatus,
		"PlatformDistributionStatus":            platformDistributionStatus,
		"PlatformRunMode":                       platformRunMode,
		"PlatformHostArchive":                   platformHostArchive,
		"PlatformAirGap":                        platformAirGap,
		"ScaleOrchestrationPlan":                scaleOrchestrationPlan,
		"ScaleBand":                             scaleBand,
		"ScaleExecutionLane":                    scaleExecutionLane,
		"ScaleShardPlan":                        scaleShardPlan,
		"ScaleBackpressureRule":                 scaleBackpressureRule,
		"ScaleReleaseGate":                      scaleReleaseGate,
		"ScaleUnitEconomics":                    scaleUnitEconomics,
		"ScaleTenantIsolation":                  scaleTenantIsolation,
		"ScaleDatastorePosture":                 scaleDatastorePosture,
		"ScaleSignerPosture":                    scaleSignerPosture,
		"ScaleProjectionPosture":                scaleProjectionPosture,
		"ScaleHotPathSLO":                       scaleHotPathSLO,
		"ScaleCapacityTier":                     scaleCapacityTier,
		"ActiveActiveIssuancePlan":              activeActiveIssuancePlan,
		"IssuanceRegion":                        issuanceRegion,
		"TenantWriteFence":                      tenantWriteFence,
		"RegionalIssuanceLane":                  regionalIssuanceLane,
		"RegionalFailoverStep":                  regionalFailoverStep,
		"ManagedTenantProvisionRequest":         managedTenantReq,
		"ManagedTenant":                         managedTenant,
		"NHIReviewItemRequest":                  nhiReviewItemReq,
		"NHIReviewCampaignStartRequest":         nhiReviewCampaignStartReq,
		"NHIReviewDecisionRequest":              nhiReviewDecisionReq,
		"NHIReviewRevocationRetryRequest":       nhiReviewRevocationRetryReq,
		"NHIReviewItem":                         nhiReviewItem,
		"NHIReviewCampaign":                     nhiReviewCampaign,
		"NHIReviewCampaignList":                 list("NHIReviewCampaign"),
		"NHIReviewGenerateRequest":              nhiReviewGenerateReq,
		"NHIReviewGenerateResponse":             nhiReviewGenerateResp,
		"PQCMigrationCampaignStartRequest":      pqcCampaignStartReq,
		"PQCMigrationCampaignUpdateRequest":     pqcCampaignUpdateReq,
		"PQCMigrationCampaignReadinessRequest":  pqcCampaignReadinessReq,
		"PQCMigrationFindingDispositionRequest": campaignFindingDispositionReq,
		"PQCMigrationCampaignCloseRequest":      pqcCampaignCloseReq,
		"PQCMigrationCampaignFinding":           pqcCampaignFinding,
		"PQCMigrationCampaignClosure":           pqcCampaignClosure,
		"PQCMigrationCampaign":                  pqcCampaign,
		"PQCMigrationCampaignList":              list("PQCMigrationCampaign"),
		"PQCPilotTarget":                        pqcPilotTarget,
		"PQCPilotWaveRequest":                   pqcPilotWaveReq,
		"PQCPilotStartRequest":                  pqcPilotStartReq,
		"PQCPilotResult":                        pqcPilotResult,
		"PQCPilotTraffic":                       pqcPilotTraffic,
		"PQCPilotVerdict":                       pqcPilotVerdict,
		"PQCPilotWave":                          pqcPilotWave,
		"PQCPilot":                              pqcPilot,
		"PQCPilotList":                          list("PQCPilot"),
		"AccessChangeRequestCreateRequest":      accessChangeRequestCreateReq,
		"AccessChangeDecisionRequest":           accessChangeDecisionReq,
		"AccessChangeDecision":                  accessChangeDecision,
		"AccessChangeRequest":                   accessChangeRequest,
		"AccessChangeRequestList":               list("AccessChangeRequest"),
		"AgentDiscoveryCapability":              agentDiscoveryCapability,
		"Agent":                                 agent,
		"AgentPresence":                         agentPresence,
		"AgentWorkloadAPIStatus":                agentWorkloadAPIStatus,
		"AgentEnrollmentProxyStatus":            agentEnrollmentProxyStatus,
		"AgentRelayCapability":                  agentRelayCapability,
		"AgentReportedCapability":               agentReportedCapability,
		"AgentLiveClaim":                        agentLiveClaim,
		"AgentHeldJob":                          agentHeldJob,
		"AgentSitesServed":                      agentSites,
		"AgentList":                             agentList,
		"EnrollmentTokenRequest":                enrollmentTokenReq,
		"EnrollmentToken":                       enrollmentToken,
		"EnrollmentPlanPreview":                 enrollmentPlanPreview,
		"AgentCertRevocationRequest":            agentCertRevocationReq,
		"AgentCertRevocation":                   agentCertRevocation,
		"AgentOffboardRequest":                  agentOffboardReq,
		"AgentJobEndRequest":                    agentJobEndReq,
		"AgentJobEndResponse":                   agentJobEndResp,
		"AgentRoleGrantRequest":                 agentRoleGrantReq,
		"AgentRoleGrant":                        agentRoleGrant,
		"AgentClockSkew":                        agentClockSkew,
		"AgentOffboardResponse":                 agentOffboardResp,
		"RiskComponents":                        riskComponents,
		"CredentialRisk":                        credentialRisk,
		"CredentialRiskList":                    credentialRiskList,
		"ContextualRiskSummary":                 contextualRiskSummary,
		"UrgentRiskProjectionSummary":           urgentRiskProjectionSummary,
		"UrgentRiskSummary":                     urgentRiskSummary,
		"ContextualRiskPriority":                contextualRiskPriority,
		"ContextualRiskPriorities":              contextualRiskPriorities,
		"CBOMScanRequest":                       cbomScanReq,
		"CBOMScanPreview":                       cbomScanPreview,
		"CBOMReport":                            cbomReport,
		"CBOMMigrationProgress":                 cbomMigrationProgress,
		"CBOMAsset":                             cbomAsset,
		"CBOMCertificateKey":                    cbomCertKey,
		"CBOMCertificateKeyPage":                cbomCertKeys,
		"CBOMTLSCoverage":                       cbomTLSCoverage,
		"CBOMInventory":                         cbomInventory,
		"CBOMCycloneDXExport":                   cbomCycloneDXExport,
		"CBOMScan":                              cbomScan,
		"CBOMImportDocument":                    cbomImportDocument,
		"CBOMImport":                            cbomImport,
		"IdentityIssuanceResult":                identityIssuanceResult,
		"EndpointDestinationCertificate":        endpointDestinationCertificate,
		"FirstIssuanceRetryRequest":             firstIssuanceRetryRequest,
		"FirstIssuanceRetry":                    firstIssuanceRetry,
		"IdentityDeploymentEvidence":            identityDeploymentEvidence,
		"Certificate":                           certificate,
		"RenewalWait":                           renewalWaitSchema,
		"CertificateKeyObservation":             certificateKeyObservation,
		"VerificationSuggestions":               verificationSuggestions,
		"VerificationSuggestion":                verificationSuggestion,
		"VerificationSuggestionEvidence":        verificationSuggestionEvidence,
		"VerificationAddressConfirmation":       verificationAddressConfirmation,
		"CertificateTransparencyEntry":          certificateTransparencyEntry,
		"CertificateDERRecoveryRecord":          certificateDERRecoveryRecord,
		"CertificateDERRecoveryRequest":         certificateDERRecoveryRequest,
		"CertificateDERRecovery":                certificateDERRecovery,
		"KubernetesCertificateProvenance":       kubernetesCertificateProvenance,
		"CertificateIngest":                     certificateIngest,
		"CertificateList": object(map[string]*Schema{
			"items":       {Type: "array", Items: ref("Certificate")},
			"next_cursor": str(),
			"total":       {Type: "integer", Description: "How many certificates match the search, status and expiry window in all. The first page carries it; later pages leave it out."},
		}, "items"),
		"CertificateHealthSummary":   certificateHealthSummary,
		"CertificateExpiryBucket":    certificateExpiryBucket,
		"CertificateSourceHealth":    certificateSourceHealth,
		"CertificateHealthItem":      certificateHealthItem,
		"CertificateHealthDashboard": certificateHealthDashboard,
		"CertificateReport":          certificateReport,
		"WorkloadCertificate": object(map[string]*Schema{
			"serial": str(), "not_after": {Type: "string", Format: "date-time"}, "revoked": {Type: "boolean"},
		}, "serial", "not_after", "revoked"),
		"WorkloadIdentity": object(map[string]*Schema{
			"spiffe_id": str(), "host": str(), "entry_present": {Type: "boolean"}, "selectors": {Type: "array", Items: str()},
			"lifetime_seconds": {Type: "integer"}, "certificates": {Type: "array", Items: ref("WorkloadCertificate")},
			"last_issued_at": {Type: "string", Format: "date-time"}, "held": {Type: "boolean"}, "held_by": str(),
			"held_at": {Type: "string", Format: "date-time"}, "reason": str(),
			"host_took_change_at": {Type: "string", Format: "date-time"}, "host_up_to_date": {Type: "boolean"},
		}, "spiffe_id", "host", "entry_present", "certificates", "held", "host_up_to_date"),
		"WorkloadIdentityList": object(map[string]*Schema{"items": {Type: "array", Items: ref("WorkloadIdentity")}}, "items"),
		"WorkloadIdentityRevokeRequest": object(map[string]*Schema{
			"spiffe_id": str(), "serial": str(), "reason": str(),
		}, "spiffe_id"),
		"WorkloadIdentityReleaseRequest": object(map[string]*Schema{"spiffe_id": str(), "reason": str()}, "spiffe_id", "reason"),
		"WorkloadRevocationPlan": object(map[string]*Schema{
			"spiffe_id": str(), "certificates": {Type: "array", Items: ref("WorkloadCertificate")},
			"hosts": {Type: "array", Items: str()}, "held": {Type: "boolean"},
			"last_expiry": {Type: "string", Format: "date-time"}, "consequences": {Type: "array", Items: str()},
		}, "spiffe_id", "certificates", "hosts", "held", "last_expiry", "consequences"),
		"RevocationNotices": object(map[string]*Schema{
			"notices": {Type: "array", Items: str(), Description: "One sentence for each kind of CA whose certificates name no revocation address, with the setting that gives them one. Empty when every kind has one."},
		}, "notices"),
		"CertificateDayCount":     object(map[string]*Schema{"day": {Type: "string", Description: "date in UTC, such as 2026-12-31"}, "count": {Type: "integer"}}, "day", "count"),
		"RogueCertificateSummary": rogueCertificateSummary,
		"RogueCertificateFinding": rogueCertificateFinding,
		"RogueCertificateRevokeRequest": object(map[string]*Schema{
			"discovery_id": uuid(),
			"authority_id": {Type: "string", Description: "The external CA that issued the certificate; it must revoke by serial"},
			"reason":       {Type: "string", Description: "An RFC 5280 revocation reason, for example keyCompromise or superseded"},
		}, "discovery_id", "authority_id", "reason"),
		"RogueIssuerRevocation": object(map[string]*Schema{
			"discovery_id": uuid(),
			"authority_id": str(),
			"serial":       str(),
			"reason":       str(),
			"status":       {Type: "string", Enum: []string{"queued", "revoked", "failed"}},
			"requested_at": timestamp(),
			"revoked_at":   timestamp(),
			"attempts":     {Type: "integer"},
			"last_error":   str(),
		}, "discovery_id", "authority_id", "serial", "reason", "status", "attempts"),
		"RogueCertificatePosture":           rogueCertificatePosture,
		"CRLDistributionShard":              crlDistributionShard,
		"CRLDistribution":                   crlDistribution,
		"CRLDistributionList":               list("CRLDistribution"),
		"CTLogSubmissionRequest":            ctLogSubmissionReq,
		"CTLogSubmissionLog":                ctLogSubmissionLog,
		"CTLogSubmissionNote":               ctLogSubmissionNote,
		"CTLogSubmission":                   ctLogSubmission,
		"DiscoverySource":                   discoverySource,
		"DiscoverySourceRequest":            discoverySourceReq,
		"DiscoverySourceList":               list("DiscoverySource"),
		"DiscoveryCapabilityField":          discoveryCapabilityField,
		"DiscoveryCapabilityProvider":       discoveryCapabilityProvider,
		"DiscoveryCapability":               discoveryCapability,
		"DiscoveryCapabilityCatalog":        discoveryCapabilityCatalog,
		"DiscoveryPlanPreview":              discoveryPlanPreview,
		"DiscoverySegment":                  discoverySegment,
		"DiscoverySegmentRequest":           discoverySegmentReq,
		"DiscoverySchedule":                 discoverySchedule,
		"DiscoveryScheduleRequest":          discoveryScheduleReq,
		"DiscoveryScheduleList":             list("DiscoverySchedule"),
		"DiscoverySegmentList":              list("DiscoverySegment"),
		"DiscoveryRun":                      discoveryRun,
		"DiscoveryRunRequest":               discoveryRunReq,
		"DiscoveryRunList":                  list("DiscoveryRun"),
		"DiscoveryFinding":                  discoveryFinding,
		"DiscoveryFindingTriageRequest":     discoveryFindingTriageReq,
		"DiscoveryFindingResolutionRequest": discoveryFindingResolutionReq,
		"DiscoveryFindingSecretMoveRequest": discoveryFindingSecretMoveReq,
		"DiscoveryFindingList": object(map[string]*Schema{
			"items":       {Type: "array", Items: ref("DiscoveryFinding")},
			"next_cursor": str(),
			"totals":      ref("DiscoveryFindingTotals"),
		}, "items"),
		"DiscoveryFindingTotals": object(map[string]*Schema{
			"findings":  {Type: "integer", Description: "Every finding the request's filters match."},
			"unmanaged": {Type: "integer", Description: "Findings still unmanaged, leaving out those their source no longer reports (removed_at)."},
			"high_risk": {Type: "integer", Description: "Unmanaged findings with a risk score of 70 or more."},
			"kinds":     {Type: "integer", Description: "Distinct finding kinds among the unmanaged findings."},
			"drift":     {Type: "integer", Description: "Findings recorded under drift sources."},
		}, "findings", "unmanaged", "high_risk", "kinds", "drift"),
		"DiscoveryMonitoringSummary":           discoveryMonitoringSummary,
		"DiscoveryMonitoringSource":            discoveryMonitoringSource,
		"DiscoveryMonitoring":                  discoveryMonitoring,
		"DiscoveryCoverage":                    discoveryCoverage,
		"CoverageCandidate":                    coverageCandidate,
		"CoverageCandidates":                   coverageCandidates,
		"ACMEUpstreamAuthorization":            acmeUpstreamAuthorization,
		"DeploymentTriState":                   deploymentTriState,
		"RenewalSLO":                           renewalSLO,
		"EndpointVerification":                 endpointVerification,
		"EndpointVerificationSummary":          endpointVerificationSummary,
		"EndpointVerificationList":             endpointVerificationList,
		"RevocationEndpointHealth":             revocationEndpointHealth,
		"RevocationHealthSummary":              revocationHealthSummary,
		"RevocationHealth":                     revocationHealth,
		"RevocationProbeNow":                   revocationProbeNow,
		"RevocationRelayWait":                  revocationRelayWait,
		"RevocationRelayWaits":                 revocationRelayWaits,
		"RevocationCacheStatus":                revocationCacheStatus,
		"RevocationCacheSummary":               revocationCacheSummary,
		"RevocationCachePosture":               revocationCachePosture,
		"EndpointKeyCustody":                   endpointKeyCustody,
		"EndpointCustodySummary":               endpointCustodySummary,
		"EndpointKeyCustodyList":               endpointKeyCustodyList,
		"ACMEUpstreamAuthorizationList":        acmeUpstreamAuthorizationList,
		"IssuerCapability":                     issuerCapability,
		"IssuerCapabilityMatrix":               issuerCapabilityMatrix,
		"DiscoverySegmentCoverage":             discoverySegmentCoverage,
		"DiscoveryProvenanceSummary":           discoveryProvenanceSummary,
		"DiscoveryUnknown":                     discoveryUnknown,
		"DiscoveryCoverageClass":               discoveryCoverageClass,
		"CTMonitoringRequest":                  ctMonitoringReq,
		"CTMonitoringLog":                      ctMonitoringLog,
		"CTMonitoringSummary":                  ctMonitoringSummary,
		"CTMonitoring":                         ctMonitoring,
		"DriftRemediationDecisionRequest":      driftRemediationDecisionReq,
		"DriftRemediationSummary":              driftRemediationSummary,
		"DriftRemediationFinding":              driftRemediationFinding,
		"DriftRemediation":                     driftRemediation,
		"DriftRemediationDecision":             driftRemediationDecision,
		"NHIInventoryItem":                     nhiInventoryItem,
		"NHIInventoryRecordSummary":            nhiInventoryRecordSummary,
		"NHIInventory":                         nhiInventory,
		"NHIShadowSummary":                     nhiShadowSummary,
		"NHIShadowFinding":                     nhiShadowFinding,
		"NHIShadowPosture":                     nhiShadowPosture,
		"NHIPolicyComplianceSummary":           nhiPolicyComplianceSummary,
		"NHIPolicyComplianceFinding":           nhiPolicyComplianceFinding,
		"NHIPolicyCompliance":                  nhiPolicyCompliance,
		"NHIOverPrivilegeSummary":              nhiOverPrivilegeSummary,
		"NHIOverPrivilegeFinding":              nhiOverPrivilegeFinding,
		"NHIOverPrivilegePosture":              nhiOverPrivilegePosture,
		"NHIStaleThresholds":                   nhiStaleThresholds,
		"NHIStaleSummary":                      nhiStaleSummary,
		"NHIStaleFinding":                      nhiStaleFinding,
		"NHIStaleUsage":                        nhiStaleUsage,
		"NHIStaleUsageSource":                  nhiStaleUsageSource,
		"NHIStalePosture":                      nhiStalePosture,
		"NHIStaticThresholds":                  nhiStaticThresholds,
		"NHIStaticSummary":                     nhiStaticSummary,
		"NHIStaticFinding":                     nhiStaticFinding,
		"NHIStaticPosture":                     nhiStaticPosture,
		"NHIExposureSummary":                   nhiExposureSummary,
		"NHIExposureFinding":                   nhiExposureFinding,
		"NHIExposurePosture":                   nhiExposurePosture,
		"NHIExposureReachability":              nhiExposureReachability,
		"NHIExposureReachabilityProbe":         nhiExposureReachabilityProbe,
		"NHIExposureProbeRequest":              nhiExposureProbeRequest,
		"NHIExposureProbeEndpoint":             nhiExposureProbeEndpoint,
		"NHIExposureProbeResult":               nhiExposureProbeResult,
		"NHIExposureAttackPath":                nhiExposureAttackPath,
		"NHIExposureAttackPathAddress":         nhiExposureAttackPathAddress,
		"NHIAttackPathRequest":                 nhiAttackPathRequest,
		"NHIAttackPathResult":                  nhiAttackPathResult,
		"NHIStaleHandoffRequest":               nhiStaleHandoffRequest,
		"NHIStaleHandoffItem":                  nhiStaleHandoffItem,
		"NHIStaleHandoffResult":                nhiStaleHandoffResult,
		"NHIPostureAutomationSummary":          nhiPostureAutomationSummary,
		"NHIPostureAutomationRun":              nhiPostureAutomationRun,
		"NHIPostureAutomationItem":             nhiPostureAutomationItem,
		"NHIPostureAutomation":                 nhiPostureAutomation,
		"NHIDecommissionSignal":                nhiDecommissionSignal,
		"NHIDecommissionRequest":               nhiDecommissionRequest,
		"NHIDecommissionSummary":               nhiDecommissionSummary,
		"NHIDecommissionItem":                  nhiDecommissionItem,
		"NHIDecommissionResponse":              nhiDecommissionResponse,
		"OwnershipAttributionOwner":            ownershipAttributionOwner,
		"OwnershipAttributionItem":             ownershipAttributionItem,
		"OwnershipAttribution":                 ownershipAttribution,
		"ACMEDNS01ProviderCatalogItem":         acmeDNS01ProviderCatalogItem,
		"ACMEDNS01ProviderCatalog":             acmeDNS01ProviderCatalog,
		"ACMEDNS01ProviderConfigRequest":       acmeDNS01ProviderConfigReq,
		"ACMEDNS01ProviderConfig":              acmeDNS01ProviderConfig,
		"ACMEDNS01ProviderConfigList":          acmeDNS01ProviderConfigList,
		"ACMEDNS01PreflightRequest":            acmeDNS01PreflightReq,
		"ACMEDNS01PreflightCheck":              acmeDNS01PreflightCheck,
		"ACMEDNS01CAAPolicyRecord":             acmeDNS01CAAPolicyRecord,
		"ACMEDNS01CAAPolicyEvidence":           acmeDNS01CAAPolicyEvidence,
		"ACMEDNS01Preflight":                   acmeDNS01Preflight,
		"ACMEDNS01QualificationRequest":        acmeDNS01QualificationReq,
		"ACMEDNS01QualificationCheck":          acmeDNS01QualificationCheck,
		"ACMEDNS01QualificationPreview":        acmeDNS01QualificationPreview,
		"ACMEDNS01QualificationRun":            acmeDNS01QualificationRun,
		"ACMEDNS01QualificationRunList":        acmeDNS01QualificationRunList,
		"ACMEARIWindow":                        acmeARIWindow,
		"ACMEARIPostureSummary":                acmeARIPostureSummary,
		"ACMEARICertificatePosture":            acmeARICertificatePosture,
		"ACMEARIPosture":                       acmeARIPosture,
		"ACMEARIRefresh":                       object(map[string]*Schema{"certificate_id": uuid()}, "certificate_id"),
		"MDMSCEPPolicyRequest":                 mdmSCEPPolicyReq,
		"MDMSCEPPolicy":                        mdmSCEPPolicy,
		"MDMSCEPPolicyList":                    mdmSCEPPolicyList,
		"MDMSCEPPolicyPreview":                 mdmSCEPPolicyPreview,
		"MDMSCEPTelemetry":                     mdmSCEPTelemetry,
		"MDMSCEPStatus":                        mdmSCEPStatus,
		"MDMSCEPChallengeRotated":              mdmSCEPChallengeRotated,
		"MDMSCEPChallengeRotationPreview":      mdmSCEPChallengeRotationPreview,
		"DRArtifactFailure":                    drArtifactFailure,
		"DRDrill":                              drDrill,
		"DRPosture":                            drPosture,
		"RestoreNotice":                        restoreNotice,
		"EnrollmentDiagnostic":                 enrollmentDiagnostic,
		"EnrollmentDiagnosticList":             enrollmentDiagnosticList,
		"EnrollmentDiagnosticVerification":     enrollmentDiagnosticVerification,
		"EnrollmentDiagnosticSupportAggregate": enrollmentDiagnosticSupportAggregate,
		"EnrollmentDiagnosticsSupportAddendum": enrollmentDiagnosticsSupportAddendum,
		"ConnectorSupportRow":                  connectorSupportRow,
		"ConnectorRelayParity":                 connectorRelayParity,
		"ConnectorCatalogItem":                 connectorCatalogItem,
		"RelayPluginGrant":                     relayPluginGrant,
		"RelayPluginEntry":                     relayPluginEntry,
		"RelayPluginModule":                    relayPluginModule,
		"RelayPluginModuleInput":               relayPluginModuleInput,
		"RelayPluginModuleHealth":              relayPluginModuleHealth,
		"RelayPluginRuntime":                   relayPluginRuntime,
		"ConnectorCatalog":                     connectorCatalog,
		"DeploymentTargetRequest":              deploymentTargetReq,
		"DeploymentTarget":                     deploymentTarget,
		"DeploymentTargetList":                 list("DeploymentTarget"),
		"IdentityConnectorTargetRequest":       identityConnectorTargetReq,
		"EndpointIssuer":                       endpointIssuer,
		"EndpointBindingRequest":               endpointBindingReq,
		"EndpointBindingPlanRequest":           endpointBindingPlanReq,
		"EndpointBindingTarget":                endpointBindingTarget,
		"EndpointBindingCustody":               endpointBindingCustody,
		"EndpointBindingPreview":               endpointBindingPreview,
		"EndpointBindingBatchRequest":          endpointBindingBatchReq,
		"EndpointBindingBatchPreview":          endpointBindingBatchPreview,
		"EndpointBinding":                      endpointBinding,
		"ConnectorTargetActionRequest":         connectorTargetActionReq,
		"SoftwareKeyPermissionRequest":         softwareKeyPermissionReq,
		"EndpointContainmentRequest":           endpointContainmentReq,
		"EndpointContainmentPreview":           endpointContainmentPreview,
		"EndpointHostReadiness":                endpointHostReadiness,
		"EndpointRecoveryCheckRequest":         endpointRecoveryCheckReq,
		"EndpointRecoveryCheck":                endpointRecoveryCheck,
		"EndpointRecoveryReadiness":            endpointRecoveryReadiness,
		"InstallationCheckRequest":             installationCheckReq,
		"InstallationCheck":                    installationCheck,
		"InstallationCheckPreview":             installationCheckPreview,
		"InstallationRenewalKeyOption":         installationRenewalKeyOption,
		"ConnectorDelivery":                    connectorDelivery,
		"HostDeliveryRetry":                    hostDeliveryRetry,
		"HostDeliveryRetryAccepted":            object(map[string]*Schema{"receipt_id": uuid(), "status": {Type: "string", Enum: []string{"queued"}}, "retry": ref("HostDeliveryRetry")}, "receipt_id", "status", "retry"),
		"ConnectorDeliveryList":                attentionList("ConnectorDelivery"),
		"ConnectorWorkCancellation":            connectorWorkCancellation,
		"RogueInstalledTarget":                 rogueInstalledTarget,
		"RogueCertificateTakedownRequest":      rogueCertificateTakedownReq,
		"KeyCompromisePlanRequest":             keyCompromisePlanRequest,
		"KeyCompromiseCertificate":             keyCompromiseCertificate,
		"KeyCompromiseExcludedCertificate":     keyCompromiseExcludedCertificate,
		"KeyCompromisePlan":                    keyCompromisePlan,
		"KeyCompromiseExecutionRequest":        keyCompromiseExecutionRequest,
		"KeyCompromiseResult":                  keyCompromiseResult,
		"KeyCompromiseRetryRequest":            keyCompromiseRetryRequest,
		"KeyCompromiseRevocationAttempt":       keyCompromiseRevocationAttempt,
		"AlertRecipient":                       alertRecipient,
		"HomeCount":                            homeCount,
		"HomeAttention":                        homeAttention,
		"NotificationChannel":                  notificationChannel,
		"NotificationChannelList": object(map[string]*Schema{
			"items":      {Type: "array", Items: ref("NotificationChannel")},
			"links_work": {Type: "boolean", Description: "True when the installation knows its public address (server.public_origin), so links in mails and chat messages are whole addresses. When false they name the page and what to look for in words."},
		}, "items", "links_work"),
		"NotificationChannelRequest":            notificationChannelReq,
		"NotificationChannelTestRequest":        notificationChannelTestReq,
		"NotificationChannelTest":               notificationChannelTest,
		"NotificationDigestPreview":             notificationDigestPreview,
		"NotificationRoutingPolicyRequest":      notificationRoutingPolicyReq,
		"NotificationRoutingPolicy":             notificationRoutingPolicy,
		"NotificationRoutingPolicyList":         list("NotificationRoutingPolicy"),
		"NotificationRoutingPolicyPreview":      notificationRoutingPolicyPreview,
		"NotificationRoutingPreview":            notificationRoutingPreview,
		"Notification":                          notification,
		"ExpiryResponse":                        expiryResponse,
		"ExpiryResolutionRequest":               expiryResolutionRequest,
		"NotificationDelivery":                  notificationDelivery,
		"NotificationList":                      notificationList,
		"PolicyDryRunRequest":                   policyDryRunReq,
		"PolicyDryRunTrace":                     policyDryRunTrace,
		"PolicyDryRunInputSummary":              policyDryRunInputSummary,
		"PolicyDryRun":                          policyDryRun,
		"PolicyVersionRequest":                  policyVersionReq,
		"PolicyVersionActionRequest":            policyVersionActionReq,
		"PolicyVersion":                         policyVersion,
		"PolicyVersionListSummary":              policyVersionListSummary,
		"PolicyVersionList":                     policyVersionList,
		"OutboxCircuit":                         outboxCircuit,
		"CodeSigningIdentity":                   codeSigningIdentity,
		"CodeSigningIdentityList":               codeSigningIdentityList,
		"CodeSigningRekorBundle":                codeSigningRekorBundle,
		"SSHFleetHost":                          sshFleetHost,
		"SSHFleetInventory":                     sshFleetInventory,
		"SSHHostCertificate":                    sshHostCertificate,
		"SSHHostTrust":                          sshHostTrust,
		"SSHHostTrustSummary":                   sshHostTrustSummary,
		"SSHHostTrustView":                      sshHostTrustView,
		"SystemDependency":                      systemDependency,
		"SystemExtension":                       systemExtension,
		"SystemRegionPeer":                      systemRegionPeer,
		"SystemConnection":                      systemConnection,
		"IdempotencyResultProtectionReadout":    idempotencyResultProtection,
		"CertificateKeyAttestation":             certificateKeyAttestation,
		"TenantKeyDomainMigrateRequest":         tenantKeyDomainMigrateRequest,
		"TenantKeyDomainRotateRequest":          tenantKeyDomainRotateRequest,
		"TenantKeyDomainSealReceipt":            tenantKeyDomainSealReceipt,
		"TenantKeyDomainStatus":                 tenantKeyDomainStatus,
		"DeploymentKEKRotateRequest":            deploymentKEKRotateRequest,
		"DeploymentKEKRotation":                 deploymentKEKRotation,
		"DeploymentKEKStatus":                   deploymentKEKStatus,
		"SystemReadout":                         systemReadout,
		"SystemReplica":                         systemReplica,
		"BulkheadPool":                          bulkheadPool,
		"BulkheadStats":                         bulkheadStats,
		"OutboxCircuitList":                     list("OutboxCircuit"),
		"RotationRun":                           rotationRun,
		"RotationRunList":                       attentionList("RotationRun"),
		"LifecycleAutomationScheduler":          lifecycleAutomationScheduler,
		"LifecycleAutomationSummary":            lifecycleAutomationSummary,
		"LifecycleAutomationItem":               lifecycleAutomationItem,
		"LifecycleAutomationControl":            lifecycleAutomationControl,
		"LifecycleAutomationPlan":               lifecycleAutomationPlan,
		"ValidityReadinessRequirements":         validityRequirements,
		"ValidityReadinessScheduler":            validityScheduler,
		"ValidityReadinessStep":                 validityStep,
		"ValidityReadinessCertificateStep":      validityCertificateStep,
		"ValidityReadinessCertificate":          validityCertificate,
		"ValidityReadinessProfileStep":          validityProfileStep,
		"ValidityReadinessProfile":              validityProfile,
		"ValidityReadinessReport":               validityReport,
		"ValidityReadinessExport":               validityExport,
		"CryptoRiskDeadline":                    cryptoRiskDeadline,
		"CryptoRiskPlanAction":                  cryptoRiskPlanAction,
		"CryptoRiskItem":                        cryptoRiskItem,
		"CryptoRiskChange":                      cryptoRiskChange,
		"CryptoRiskReport":                      cryptoRiskReport,
		"CryptoRiskExport":                      cryptoRiskExport,
		"AssuranceCredential":                   assuranceCredential,
		"AssuranceDiscovery":                    assuranceDiscovery,
		"AssuranceOwner":                        assuranceOwner,
		"AssuranceProfile":                      assuranceProfile,
		"AssuranceApproval":                     assuranceApproval,
		"AssuranceIssuance":                     assuranceIssuance,
		"AssuranceDeployment":                   assuranceDeployment,
		"AssuranceVerification":                 assuranceVerification,
		"AssuranceExternalObservation":          assuranceExternalObservation,
		"AssuranceLink":                         assuranceLink,
		"AssuranceRenewalRun":                   assuranceRenewalRun,
		"AssuranceRenewals":                     assuranceRenewals,
		"AssuranceRevocation":                   assuranceRevocation,
		"AssuranceAuditReference":               assuranceAuditReference,
		"AssuranceRecord":                       assuranceRecord,
		"CertificateAssuranceRecord":            certificateAssuranceRecord,
		"ObserverRequest":                       observerRequest,
		"Observer":                              observer,
		"ObserverList":                          object(map[string]*Schema{"items": {Type: "array", Items: ref("Observer")}}, "items"),
		"ObservationRequest":                    observationRequest,
		"Observation":                           observation,
		"ObservationList":                       object(map[string]*Schema{"items": {Type: "array", Items: ref("Observation")}}, "items"),
		"IncidentExecutionRequest":              incidentExecutionReq,
		"IncidentExecution":                     incidentExecution,
		"IncidentExecutionList":                 list("IncidentExecution"),
		"OutboxReconciliationConflict":          outboxReconciliationConflict,
		"OutboxReconciliationConflictList":      outboxReconciliationConflictList,
		"RemediationPlaybook":                   remediationPlaybook,
		"RemediationPlaybookCatalog":            remediationPlaybookCatalog,
		"RemediationPlaybookRunRequest":         remediationPlaybookRunReq,
		"RemediationPlaybookRun":                remediationPlaybookRun,
		"RemediationPlaybookRunList":            list("RemediationPlaybookRun"),
		"OwnerRemediationSummary":               ownerRemediationSummary,
		"OwnerRemediationAction":                ownerRemediationAction,
		"OwnerRemediationQueue":                 ownerRemediationQueue,
		"OwnerRemediationAcceptRequest":         ownerRemediationAcceptReq,
		"OwnerRemediationRun":                   ownerRemediationRun,
		"FleetReissuanceHealthGate":             fleetHealthGate,
		"FleetReissuanceBatch":                  fleetBatch,
		"FleetReissuanceRequest":                fleetReissuanceReq,
		"FleetReissuancePreview":                fleetReissuancePreview,
		"FleetReissuanceActionRequest":          fleetReissuanceActionReq,
		"FleetReissuanceTakeBackRequest":        fleetReissuanceTakeBackReq,
		"FleetReissuanceSite":                   fleetRunSiteSchema,
		"FleetReissuanceRun":                    fleetReissuanceRun,
		"FleetReissuanceRunList":                list("FleetReissuanceRun"),
		"FleetReissuanceEvidence":               fleetReissuanceEvidence,
		"ServiceNowTicketRequest":               serviceNowTicketReq,
		"ServiceNowTicketCloseRequest":          serviceNowTicketCloseReq,
		"ITSMTicket":                            itsmTicket,
		"ResponseIntegrationDestinationRequest": responseIntegrationDestinationReq,
		"ResponseIntegrationDispatchRequest":    responseIntegrationDispatchReq,
		"ResponseIntegrationQueuedDestination":  responseIntegrationQueuedDestination,
		"ResponseIntegrationDispatch":           responseIntegrationDispatch,
		"Role":                                  role,
		"RoleList":                              list("Role"),
		"TenantCustomRoleRequest":               tenantCustomRoleRequest,
		"OIDCTenantMapping":                     oidcTenantMapping,
		"OIDCMappingStatus":                     oidcMappingStatus,
		"Member":                                member,
		"MemberRequest":                         memberReq,
		"MemberProfileRequest":                  memberProfileReq,
		"MemberList":                            list("Member"),
		"SSOPerson":                             ssoPerson,
		"SSOPersonList":                         list("SSOPerson"),
		"SSOPersonSessionsEnded":                ssoSessionsEnded,
		"OffboardMemberRequest":                 offboardMemberReq,
		"OffboardMemberResponse":                offboardMemberResp,
		"APIToken":                              apiToken,
		"APITokenList":                          list("APIToken"),
		"APITokenCreateRequest":                 apiTokenCreateReq,
		"OwnAPIKeyRequest": object(map[string]*Schema{"scopes": {Type: "array", Items: str()}, "expires_at": {Type: "string", Format: "date-time", Description: "Left out, the key lasts as long as the organization allows."},
			"assistant": {Type: "boolean", Description: "Ask for a key for your own assistant. It works only with the assistant interface."},
			"name":      {Type: "string", Description: "What the records call your assistant; \"assistant\" when left out."}}),
		"PersonalKeySetting": object(map[string]*Schema{"enabled": {Type: "boolean"}, "max_lifetime_days": {Type: "integer", Description: "Longest life of a personal key, 1 to 366 days; 30 unless the organization says otherwise."}, "sign_in_days": {Type: "integer", Description: "For a person without a member record: their own keys rest when the last sign-in is older than this, 1 to 366 days; 30 unless the organization says otherwise."},
			"assistant_keys": {Type: "string", Enum: []string{"off", "read", "propose"}, Description: "Which keys people make for their own assistants: none, keys that only read (the default), or also keys that propose changes. A change that leaves it out keeps it."}}, "enabled"),
		"SignInCheckSetting": object(map[string]*Schema{"interval_minutes": {Type: "integer", Description: "How often the source of an open session is asked again, 1 to 720 minutes; 15 unless the organization says otherwise."},
			"silence_minutes": {Type: "integer", Description: "How long a session goes on when its source gives no answer, 0 to 720 minutes; 60 unless the organization says otherwise."}}, "interval_minutes", "silence_minutes"),
		"SignInChecks": object(map[string]*Schema{
			"interval_minutes": {Type: "integer"}, "silence_minutes": {Type: "integer"},
			"asked_again": {Type: "string", Enum: []string{"works", "not_yet_known", "not_possible"}, Description: "Whether the OpenID Connect provider could be asked again at the last sign-in."},
			"way":         {Type: "string", Enum: []string{"refresh", "userinfo", "introspection", "directory", "none"}},
			"detail":      {Type: "string"}, "last_asked_at": timestamp(), "last_answer": {Type: "string"},
			"waiting_sessions":      {Type: "integer", Description: "Open sessions whose source gives no answer now."},
			"backchannel_announced": {Type: "boolean", Description: "Whether the provider announces back-channel logout. It still has to be given the address of this server."},
			"backchannel_path":      {Type: "string"},
			"scim_members":          {Type: "boolean", Description: "Whether at least one member was created through SCIM."},
		}, "interval_minutes", "silence_minutes", "asked_again", "waiting_sessions", "backchannel_announced", "backchannel_path", "scim_members"),
		"SignInCheckTest":                object(map[string]*Schema{"way": {Type: "string"}, "answer": {Type: "string"}, "detail": {Type: "string"}}, "way", "answer"),
		"APITokenCreateResponse":         apiTokenCreateResp,
		"APITokenRevokeRequest":          apiTokenRevokeReq,
		"HoneyToken":                     honeyToken,
		"HoneyTokenList":                 list("HoneyToken"),
		"DecoySecret":                    decoySecret,
		"DecoySecretList":                list("DecoySecret"),
		"DecoySecretRegisterRequest":     decoySecretRegisterReq,
		"DatabaseDecoy":                  databaseDecoy,
		"DatabaseDecoyList":              list("DatabaseDecoy"),
		"DecoyFile":                      decoyFile,
		"DecoyFileList":                  list("DecoyFile"),
		"KubernetesDecoy":                kubernetesDecoy,
		"KubernetesDecoyList":            list("KubernetesDecoy"),
		"KubernetesDecoyRegistration":    kubernetesDecoyRegistration,
		"KubernetesDecoyRegisterRequest": kubernetesDecoyRegisterReq,
		"KubernetesAuditEventList":       kubernetesAuditEventList,
		"KubernetesAuditReport":          kubernetesAuditReport,
		"DatabaseDecoyCreateRequest":     databaseDecoyCreateReq,
		"DatabaseDecoyCreateResponse":    databaseDecoyCreateResp,
		"BrokerAgent":                    brokerAgent,
		"WorkloadAttesterTrustSourceTestRequest": object(map[string]*Schema{
			"payload_base64": {Type: "string", Format: "byte", Description: "the workload's proof; it is read and not kept"},
		}, "payload_base64"),
		"WorkloadAttesterTrustSourceTestResult": object(map[string]*Schema{
			"accepted": {Type: "boolean"}, "subject": str(), "selectors": {Type: "array", Items: str()},
			"reason": {Type: "string", Description: "why the proof was refused; empty when accepted"},
		}, "accepted", "subject", "selectors", "reason"),
		"BrokerAgentList":                          brokerAgentList,
		"BrokerAgentRegistrationRequest":           brokerAgentRegistrationReq,
		"BrokerAgentReleaseRequest":                brokerAgentReleaseReq,
		"BrokerAgentWithdrawRequest":               brokerAgentWithdrawReq,
		"BrokerAgentResult":                        brokerAgentResult,
		"BrokerAgentWithdrawal":                    brokerAgentWithdrawal,
		"BrokerAgentWithdrawalPreview":             brokerAgentWithdrawalPreview,
		"BrokerAgentIdentityRevokeRequest":         brokerAgentIdentityRevokeReq,
		"HoneyTokenCreateRequest":                  honeyTokenCreateReq,
		"HoneyTokenCreateResponse":                 honeyTokenCreateResp,
		"AWSHoneyAccount":                          awsHoneyAccount,
		"AWSHoneyAccountCatalog":                   awsHoneyAccountCatalog,
		"AWSHoneyToken":                            awsHoneyToken,
		"AWSHoneyTokenList":                        list("AWSHoneyToken"),
		"AWSHoneyTokenCreateRequest":               awsHoneyTokenCreateReq,
		"AWSHoneyTokenPreview":                     awsHoneyTokenPreview,
		"AWSHoneyTokenCreateResponse":              awsHoneyTokenCreateResp,
		"AWSHoneyScan":                             awsHoneyScan,
		"AWSHoneyUse":                              awsHoneyUse,
		"AWSHoneyTokenDetail":                      awsHoneyTokenDetail,
		"AuditEvent":                               auditEvent,
		"AuditReadableEvent":                       auditReadableEvent,
		"AuditArchivedPrefix":                      auditArchivedPrefix,
		"AuditAbout":                               auditAbout,
		"AuditEventList":                           auditEventList,
		"AuditTimestampInfo":                       auditTimestampInfo,
		"AuditTimestampToken":                      auditTimestampToken,
		"AuditAnchor":                              auditAnchor,
		"AuditBundle":                              auditBundle,
		"AuditVerificationKeySet":                  auditVerificationKeySet,
		"AuditFeedRequest":                         auditFeedRequest,
		"AuditFeed":                                auditFeed,
		"AuditFeedPreview":                         auditFeedPreview,
		"AuditFeedList":                            auditFeedList,
		"ComplianceEvidencePack":                   complianceEvidencePack,
		"CertificateCustodySummary":                certificateCustodySummary,
		"CustodyOriginCounts":                      custodyOriginCounts,
		"CustodyStorageCounts":                     custodyStorageCounts,
		"CustodyExportabilityCounts":               custodyExportabilityCounts,
		"UnrecordedCustodyCertificate":             unrecordedCustodyCertificate,
		"ComplianceReportScheduleRequest":          complianceReportScheduleReq,
		"ComplianceReportSchedulePreview":          complianceReportSchedulePreview,
		"ComplianceReportSchedule":                 complianceReportSchedule,
		"ComplianceReportScheduleList":             list("ComplianceReportSchedule"),
		"ComplianceReportRun":                      complianceReportRun,
		"ComplianceReportLegalHoldRequest":         complianceReportLegalHoldRequest,
		"ArchiveLegalHold":                         archiveLegalHold,
		"ArchiveLegalHoldRequest":                  archiveLegalHoldRequest,
		"ArchiveLegalHoldList":                     list("ArchiveLegalHold"),
		"ComplianceReportDispatch":                 complianceReportDispatch,
		"ComplianceReportTicket":                   complianceReportTicket,
		"ComplianceReportRunDispatch":              complianceReportRunDispatch,
		"ComplianceReportRunList":                  list("ComplianceReportRun"),
		"ScheduledComplianceArtifact":              scheduledComplianceArtifact,
		"ComplianceInventorySummary":               complianceInventorySummary,
		"ComplianceInventoryReport":                complianceInventoryReport,
		"NHIComplianceSummary":                     nhiComplianceSummary,
		"NHIComplianceFramework":                   nhiComplianceFramework,
		"NHIComplianceControl":                     nhiComplianceControl,
		"NHIComplianceReport":                      nhiComplianceReport,
		"PrivacySubjectErasureRequest":             privacyErasureReq,
		"PolicyTryRequest":                         policyTryReq,
		"PolicyTry":                                policyTry,
		"EventProtectionRequest":                   eventProtectionReq,
		"EventProtectionStatus":                    eventProtectionStatus,
		"EventProtectionPlan":                      eventProtectionPlan,
		"EventProtectionAccepted":                  eventProtectionAccepted,
		"AuditArchiveSegment":                      auditArchiveSegment,
		"AuditArchiveSegmentList":                  auditArchiveSegmentList,
		"AuditArchiveDownload":                     auditArchiveDownload,
		"PrivacySubjectErasurePreview":             privacySubjectErasurePreview,
		"PrivacyErasureSelectors":                  privacyErasureSelectors,
		"PrivacySubjectErasure":                    privacySubjectErasure,
		"PrivacySubjectErasureList":                list("PrivacySubjectErasure"),
		"PrivacyRetentionCutoffs":                  privacyRetentionCutoffs,
		"PrivacyRetentionRun":                      privacyRetentionRun,
		"PrivacyRetentionPreview":                  privacyRetentionPreview,
		"PrivacyRetentionRunList":                  list("PrivacyRetentionRun"),
		"PrivacyArchiveErasureAttestationRequest":  privacyArchiveErasureReq,
		"PrivacyArchiveErasureAttestation":         privacyArchiveErasure,
		"PrivacyArchiveErasureAttestationList":     list("PrivacyArchiveErasureAttestation"),
		"PrivacyCatalogEntry":                      privacyCatalogEntry,
		"PrivacyCatalog":                           privacyCatalog,
		"PrivacySubjectExportRequest":              privacySubjectExportReq,
		"PrivacySubjectExport":                     privacySubjectExport,
		"Attestation":                              attestation,
		"AttestedSVIDRequest":                      attestedSVIDReq,
		"AttestedSVIDPreview":                      attestedSVIDPreview,
		"AttestedSVID":                             attestedSVID,
		"WorkloadAttesterTrustSourceRequest":       workloadAttesterTrustSourceReq,
		"WorkloadAttesterTrustSourceRotateRequest": workloadAttesterTrustSourceRotateReq,
		"WorkloadAttesterTrustSourceRevokeRequest": workloadAttesterTrustSourceRevokeReq,
		"WorkloadAttesterTrustSource":              workloadAttesterTrustSource,
		"WorkloadAttesterTrustSourceList":          list("WorkloadAttesterTrustSource"),
		"WorkloadAttesterTrustSourceRotated":       workloadAttesterTrustSourceRotated,
		"WorkloadAttesterTrustSourceRevoked":       workloadAttesterTrustSourceRevoked,
		"SecretSyncWorkloadIdentitySourceRequest":  secretSyncWorkloadIdentitySourceReq,
		"SecretSyncWorkloadIdentitySource":         secretSyncWorkloadIdentitySource,
		"SecretSyncWorkloadIdentitySourceList":     list("SecretSyncWorkloadIdentitySource"),
		"SSHStatus":                                sshStatus,
		"SSHRevocationReach":                       sshRevocationReach,
		"SSHTrustRolloutRequest":                   sshTrustRolloutReq,
		"SSHTrustRollout":                          sshTrustRollout,
		"SSHCertificateRequest":                    sshCertificateReq,
		"SSHCertificatePreview":                    sshCertificatePreview,
		"SSHCertificate":                           sshCertificate,
		"SSHAttestedUserCertRequest":               sshAttestedUserCertReq,
		"SSHAttestedUserCertPreview":               sshAttestedUserCertPreview,
		"SSHAttestedUserCert":                      sshAttestedUserCert,
		"SSHRevokeCertificateRequest":              sshRevokeCertReq,
		"PKISecretLeafPEM":                         {Type: "string", Description: "one PEM CERTIFICATE block: the public leaf of a historical PKI-secret mint; at most 64 KiB"},
		"PKISecretLeafRecovery": object(map[string]*Schema{
			"certificate_id":    uuid(),
			"serial":            str(),
			"fingerprint":       str(),
			"original_event_id": str(),
			"evidence":          {Type: "string", Enum: []string{"retained_v2_leaf", "operator_public_leaf"}},
			"already_recovered": {Type: "boolean"},
		}, "certificate_id", "serial", "fingerprint", "original_event_id", "evidence", "already_recovered"),
		"CASerialRevocationRequest": object(map[string]*Schema{"serial": str(), "confirm_serial": str(), "reason": str()}, "serial", "confirm_serial", "reason"),
		"CASerialRevocation":        object(map[string]*Schema{"ca_id": uuid(), "serial": str(), "reason": str()}, "ca_id", "serial", "reason"),
		"CertificateTakeBackRequest": object(map[string]*Schema{
			"certificates_pem": {Type: "string", Description: "one or many PEM certificates that a CA of this installation signed"},
			"audit_exports":    {Type: "array", Items: str(), Description: "signed audit exports from before the loss, each as the saved file"},
		}),
		"CertificateTakeBackResult": object(map[string]*Schema{
			"items": {Type: "array", Items: object(map[string]*Schema{
				"outcome": {Type: "string", Enum: []string{TakenBack, TakeBackAlreadyKnown, TakeBackRefused}},
				"subject": str(), "sans": {Type: "array", Items: str()}, "serial": str(), "fingerprint": str(),
				"not_after": timestamp(), "ca_id": str(), "certificate_id": str(), "proof": str(), "detail": str(),
				"revoked_at": timestamp(), "revocation_reason": str(),
				"newer_certificate_id": str(), "newer_serial": str(), "owner_id": str(), "identity_id": str(),
			}, "outcome", "subject", "sans", "serial", "fingerprint")},
			"taken_back": {Type: "integer"}, "already_in_inventory": {Type: "integer"}, "refused": {Type: "integer"},
		}, "items", "taken_back", "already_in_inventory", "refused"),
		"SSHKRLBinary":         {Type: "string", Format: "binary", Description: "a predecessor control plane's OpenSSH binary KRL, as its /ssh/krl served it or a host installed it; at most 4 MiB"},
		"SSHKRLAdoption":       sshKRLAdoption,
		"SSHKRLAdoptionRecord": sshKRLAdoptionRecord,
		"SSHKRLAdoptionList": object(map[string]*Schema{
			"items":                 {Type: "array", Items: ref("SSHKRLAdoptionRecord")},
			"reset_keys_configured": {Type: "boolean", Description: "false: this control plane pins no reset key and accepts no reset"},
		}, "items", "reset_keys_configured"),
		"SSHKRLResetRequest": object(map[string]*Schema{
			"reset": {Type: "string", Format: "byte", Description: "the signed reset `trstctl-agent --ssh-krl-reset-sign` wrote"},
		}, "reset"),
		"SSHKRLReset": object(map[string]*Schema{
			"adoption_id":     str(),
			"release_sha256":  str(),
			"reset_by":        str(),
			"reset_not_after": {Type: "string", Format: "date-time"},
			"krl":             ref("SSHStatus"),
		}, "adoption_id", "release_sha256", "reset_by", "reset_not_after", "krl"),
		"SSHKRLFleet":                    sshKRLFleet,
		"SSHKRLHost":                     sshKRLHost,
		"SSHHostRetireRequest":           sshHostRetireReq,
		"SSHHostRetirement":              sshHostRetirement,
		"BrokerAgentIdentityRequest":     brokerAgentIdentityReq,
		"BrokerAgentIdentityPreview":     brokerAgentIdentityPreview,
		"BrokerIssuanceFacts":            brokerIssuanceFacts,
		"BrokerAgentIdentityHistory":     brokerIdentityHistory,
		"BrokerAgentIdentityHistoryList": brokerIdentityHistoryList,
		"BrokerAgentIdentity":            brokerAgentIdentity,
		"EphemeralCredentialRequest":     ephemeralCredentialReq,
		"EphemeralCredentialPreview":     ephemeralCredentialPreview,
		"EphemeralCredential":            ephemeralCredential,
		"EphemeralAPIKeyRequest":         ephemeralAPIKeyReq,
		"EphemeralAPIKeyPreview":         ephemeralAPIKeyPreview,
		"EphemeralAPIKey":                ephemeralAPIKey,
		"EphemeralApprovalRequest":       ephemeralApprovalReq,
		"EphemeralApproval":              ephemeralApproval,
		"PAMSessionRequest":              pamSessionReq,
		"PAMTargetRequest":               pamTargetReq,
		"PAMTargetUpdateRequest":         pamTargetUpdateReq,
		"PAMTarget":                      pamTarget,
		"PAMTargetList":                  list("PAMTarget"),
		"PAMTargetDisableRequest":        object(map[string]*Schema{"reason": str()}, "reason"),
		"PAMSessionActivationRequest":    pamActivationReq,
		"PAMApprovalRequest":             pamApprovalRequest,
		"PAMRequestProgress":             pamRequestProgress,
		"PAMOwnRequest":                  pamOwnRequest,
		"PAMSession":                     pamSession,
		"PAMAccessTemplate":              pamTemplate,
		"PAMCommandRule":                 pamCommandRuleSchema(false),
		"PAMFrozenCommandRule":           pamCommandRuleSchema(true),
		"PAMCommandPolicy":               pamCommandPolicySchema(),
		"PAMCommandAction":               pamCommandActionSchema(),
		"PAMCommandActionList":           list("PAMCommandAction"),
		"PAMAccessTemplateList":          object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMAccessTemplate")}}, "items"),
		"PAMAccessTemplateRequest": object(map[string]*Schema{
			"command_rules": {Type: "array", Items: ref("PAMCommandRule")},
			"name":          str(), "reason": str(), "required_approvals": {Type: "integer"}, "max_ttl_seconds": {Type: "integer"},
			"require_recording":             {Type: "boolean", Description: "refuse an unrecorded session and every check-out through the template"},
			"desktop_clipboard":             {Type: "string", Enum: []string{"deny", "to_target", "from_target", "both"}, Description: "remote desktop clipboard policy (A269); deny when unset"},
			"web_sign_in":                   ref("PAMWebSignIn"),
			"reauthenticate_within_seconds": {Type: "integer", Description: "make the template high-risk (A277): a fresh sign-in no older than this many seconds (60-3600) before a session or check-out reveal; 0 requires none"},
			"revision":                      {Type: "integer", Description: "the revision being replaced (PUT only)"},
		}, "name", "reason", "required_approvals", "max_ttl_seconds"),
		"PAMSignIn": object(map[string]*Schema{
			"provider_id": str(), "fingerprint": str(), "account": str(), "at": timestamp(),
			"earliest":     {Type: "string", Format: "date-time", Description: "the earliest the sign-in can have happened, when the target dates it by the collection that first saw it (a MySQL connection)"},
			"source":       {Type: "string", Description: "the client address the target recorded"},
			"method":       {Type: "string", Description: "how it signed in: password, publickey(-cert), keyboard-interactive, database, a Windows logon type"},
			"key_id":       {Type: "string", Description: "an SSH certificate's key ID and serial"},
			"ref":          {Type: "string", Description: "the target-side record: a process, connection or logon id"},
			"collector":    {Type: "string", Description: "what read it: sshd, windows_security_4624, pg_stat_activity, performance_schema_threads, sys_dm_exec_sessions"},
			"last_seen_at": timestamp(),
			"explained_by": object(map[string]*Schema{
				"kind": {Type: "string", Enum: []string{"gateway_session", "session", "checkout", "rotation_check", "health_check"}},
				"ref":  str(),
			}, "kind"),
		}, "provider_id", "fingerprint", "account", "at", "last_seen_at"),
		"PAMSignInList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMSignIn")}}, "items"),
		"CertificationResult": object(map[string]*Schema{
			"artifact":  {Type: "string", Enum: []string{"access-certification-result"}},
			"result":    {Type: "object", Description: "the completed campaign's canonical result: campaign, requester, reviewer, completion, counts and every item's decision, with the evidence it was shown, among it the accounts and hosts each person could open and the approval behind each"},
			"signature": {Type: "string", Description: "the audit key's signature over result; verify it with GET /api/v1/audit/verification-keys"},
		}, "artifact", "result", "signature"),
		"PAMAccountFlag": object(map[string]*Schema{
			"target_type": str(), "target_id": str(),
			"reasons":             {Type: "array", Items: &Schema{Type: "string", Enum: []string{"orphaned", "unused"}}, Description: "orphaned: the owner is gone (none, deleted or offboarded); unused: no session or check-out past pam.unused_after"},
			"detail":              str(),
			"owner_id":            {Type: "string", Description: "the owner when flagged, if any"},
			"last_used_at":        timestamp(),
			"flagged_at":          timestamp(),
			"status":              {Type: "string", Enum: []string{"open", "cleared", "actioned"}},
			"cleared_at":          timestamp(),
			"action":              {Type: "string", Enum: []string{"reassign", "rotate_disable"}},
			"action_owner_id":     str(),
			"action_rotation_id":  {Type: "string", Description: "the rotation command a rotate_disable action queued for the account's vaulted credential"},
			"action_reason":       str(),
			"approval_request_id": uuid(),
			"actioned_by":         str(),
			"actioned_at":         timestamp(),
		}, "target_type", "target_id", "reasons", "flagged_at", "status"),
		"PAMAccountFlagList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMAccountFlag")}}, "items"),
		"PAMAccountActionRequest": object(map[string]*Schema{
			"request_id":          uuid(),
			"action":              {Type: "string", Enum: []string{"reassign", "rotate_disable"}},
			"owner_id":            {Type: "string", Format: "uuid", Description: "reassign only: the new owner"},
			"rotation_old_ref":    {Type: "string", Description: "rotate_disable of an account its provider rotates between two: the account its consumers use now"},
			"reason":              str(),
			"approval_request_id": {Type: "string", Format: "uuid", Description: "apply only: the approved request"},
			"intent_digest":       {Type: "string", Description: "apply only: the approved intent's digest"},
		}, "request_id", "action", "reason"),
		"PAMAccountActionReview": object(map[string]*Schema{
			"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(), "status": str(),
			"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"}, "expires_at": timestamp(),
		}, "request_id", "approval_request_id", "intent_digest", "status", "approval_count", "required_approvals", "expires_at"),
		"PAMRecordingSearchHit": object(map[string]*Schema{
			"session_id": uuid(), "target_type": str(), "target_id": str(), "subject": str(), "session_started_at": timestamp(),
			"at_millis": {Type: "integer", Description: "milliseconds into the session's recording"},
			"conn":      {Type: "integer", Description: "the connection within the session"},
			"source":    {Type: "string", Enum: []string{"command", "sql", "result", "output", "index", "request"}, Description: "what the line is: an SSH exec command, a SQL statement, a SQL result, terminal output, a remote desktop index entry or another recorded request"},
			"kind":      {Type: "string", Description: "the recorded event's kind (exec, query, row, window title …)"},
			"text":      {Type: "string", Description: "the matching line, masked, at most 240 characters around the match"},
		}, "session_id", "target_type", "target_id", "subject", "session_started_at", "at_millis", "conn", "source", "text"),
		"PAMRecordingSearchResult": object(map[string]*Schema{
			"items":             {Type: "array", Items: ref("PAMRecordingSearchHit")},
			"sessions_searched": {Type: "integer", Description: "recordings read, newest sessions first"},
			"truncated":         {Type: "boolean", Description: "a bound (lines returned or bytes read) stopped the search before every recording was read"},
		}, "items", "sessions_searched", "truncated"),
		"PAMWebConsoleRoute": object(map[string]*Schema{
			"url":                 {Type: "string", Description: "the console's origin (https://host[:port]), or the path it lives under on that origin (A273-O3), without user information, query or fragment (A273)"},
			"ca_pem":              {Type: "string", Description: "PEM certificates the console's certificate is checked against; none: the system roots"},
			"server_name":         {Type: "string", Description: "the name the console's certificate is checked against; none: the URL's host"},
			"sign_in_url":         {Type: "string", Description: "the origin of the identity provider the console signs its users in through (A273-O1); a single sign-on follows the console's sign-in to it and no other origin"},
			"sign_in_ca_pem":      {Type: "string", Description: "PEM certificates the identity provider's certificate is checked against; none: the system roots"},
			"sign_in_server_name": {Type: "string", Description: "the name the identity provider's certificate is checked against; none: its URL's host"},
		}, "url"),
		"PAMWebSignIn": object(map[string]*Schema{
			"mode":            {Type: "string", Enum: []string{"form", "sso", "header", "basic"}, Description: "how the access gateway signs in to a web console for the operator (A273): its own sign-in form, its identity provider's sign-in form (sso, A273-O1), a header token, or HTTP basic authentication"},
			"login_path":      {Type: "string", Description: "form, sso: the console's sign-in page (a path); a single sign-on starts there"},
			"username_field":  {Type: "string", Description: "form, sso: the username field's name (sso: on the identity provider's form)"},
			"password_field":  {Type: "string", Description: "form, sso: the password field's name (sso: on the identity provider's form)"},
			"header":          {Type: "string", Description: "header: the header the vaulted token goes in"},
			"header_prefix":   {Type: "string", Description: "header: text before the token (e.g. Bearer and a space)"},
			"browser_cookies": {Type: "array", Items: str(), Description: "up to eight cookies the browser may hold (a console's double-submit CSRF token), never a session cookie; every other cookie stays at the gateway"},
			"sign_out_path":   {Type: "string", Description: "form, sso: the console's sign-out page (a path under the console's own); the gateway calls it with the session's cookies when the session ends"},
			"sign_out_method": {Type: "string", Enum: []string{"get", "post"}, Description: "how the sign-out page is called; none: get"},
		}, "mode"),
		"PAMAccessTemplateDeleted": object(map[string]*Schema{"id": uuid(), "deleted": {Type: "boolean"}}, "id", "deleted"),
		"PAMEmergencyResponders": object(map[string]*Schema{"subjects": {Type: "array", Items: str()},
			"single_operator": {Type: "boolean", Description: "PUT only: the tenant's only operator names themself (single-operator mode is on and no other member can operate the tenant; refused under regulated governance)"}}, "subjects"),
		"PAMEmergencyGrant": pamEmergencyGrant,
		"PAMEmergencySessionRequest": object(map[string]*Schema{
			"target_type": {Type: "string", Enum: []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "kubernetes", "mongodb", "mysql", "postgres", "rdp", "redis", "snowflake", "ssh", "netdevice", "webconsole"}},
			"target_id":   str(), "role": str(), "reason": str(), "method": str(), "payload_base64": str(),
			"ttl_seconds":    {Type: "integer", Description: "at most 3600: an emergency session lasts an hour at most"},
			"ssh_public_key": str(), "ssh_principal": str(),
		}, "target_type", "target_id", "role", "reason", "method", "payload_base64"),
		"PAMEmergencyGrantList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMEmergencyGrant")}}, "items"),
		"PAMDiscoverySource": object(map[string]*Schema{
			"provider_id": str(), "provider_type": str(),
			"interval_seconds": {Type: "integer", Description: "0 scans on demand only; otherwise at least 3600"},
			"saved_by":         str(), "saved_at": timestamp(), "last_run": pamDiscoveryRun,
		}, "provider_id", "provider_type", "interval_seconds", "saved_at"),
		"PAMDiscoverySourceList":    object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMDiscoverySource")}}, "items"),
		"PAMDiscoverySourceRequest": object(map[string]*Schema{"interval_seconds": {Type: "integer", Description: "0 scans on demand only; otherwise at least 3600"}}, "interval_seconds"),
		"PAMDiscoverySourceDeleted": object(map[string]*Schema{"provider_id": str(), "deleted": {Type: "boolean"}}, "provider_id", "deleted"),
		"PAMDiscoveryRun":           pamDiscoveryRun,
		"PAMDiscoveryRunList":       object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMDiscoveryRun")}}, "items"),
		"PAMDiscoveryChange": object(map[string]*Schema{
			"change": {Type: "string", Enum: []string{"added", "removed", "changed"}}, "account": object(pamDiscoveredAccountInfo, "key", "name", "kind", "privileges", "disabled"),
		}, "change", "account"),
		"PAMDiscoveredAccount":     object(pamDiscoveredAccount, "id", "provider_id", "key", "name", "kind", "privileges", "disabled", "first_seen_at", "last_seen_at", "status"),
		"PAMDiscoveredAccountList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMDiscoveredAccount")}}, "items"),
		"PAMDiscoveryImportRequest": object(map[string]*Schema{
			"request_id": uuid(), "account_ids": {Type: "array", Items: uuid(), Description: "1-100 staged accounts"},
			"folder":      {Type: "string", Description: "1-64 lowercase letters, digits, - or _"},
			"template_id": {Type: "string", Format: "uuid", Description: "an access template the folder's accounts will be governed by"},
			"reason":      str(), "approval_request_id": {Type: "string", Format: "uuid", Description: "when applying: the approval's ID"},
			"intent_digest": {Type: "string", Description: "when applying: the approval's intent digest"},
		}, "request_id", "account_ids", "folder", "reason"),
		"PAMDiscoveryImportReview": object(map[string]*Schema{
			"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(),
			"status":         {Type: "string", Enum: []string{"pending", "approved", "denied", "expired", "consumed", "superseded"}},
			"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"}, "expires_at": timestamp(), "accounts": {Type: "integer"},
		}, "request_id", "approval_request_id", "intent_digest", "status", "approval_count", "required_approvals", "expires_at", "accounts"),
		"PAMDiscoveryDismissRequest": object(map[string]*Schema{"reason": str()}, "reason"),
		"PAMImportedAccount": object(map[string]*Schema{
			"id": uuid(), "provider_id": str(), "key": str(), "name": str(), "kind": str(), "privileges": {Type: "array", Items: str()},
			"folder": str(), "template_id": {Type: "string", Format: "uuid"}, "reason": str(), "request_id": uuid(), "approval_request_id": uuid(),
			"imported_by": str(), "imported_at": timestamp(),
		}, "id", "provider_id", "key", "name", "kind", "privileges", "folder", "reason", "request_id", "approval_request_id", "imported_by", "imported_at"),
		"PAMImportedAccountList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMImportedAccount")}}, "items"),
		"PAMCheckoutRequest": object(map[string]*Schema{
			"request_id": uuid(), "target_type": {Type: "string", Enum: []string{"postgres", "mysql", "windows_local", "account", "breakglass"}}, "target_id": str(), "reason": str(),
			"template_id": {Type: "string", Format: "uuid", Description: "optional access template; a target folder's template cannot be overridden"},
			"ttl_seconds": {Type: "integer", Description: "how long the revealed credential lives before the account is rotated: 60 seconds up to the broker's longest session"},
		}, "request_id", "target_type", "target_id", "reason", "ttl_seconds"),
		"PAMCheckoutRevealRequest": object(map[string]*Schema{
			"approval_request_id": uuid(), "intent_digest": {Type: "string", Description: "the approval's intent digest"},
		}, "approval_request_id", "intent_digest"),
		"PAMCheckoutReview": object(map[string]*Schema{
			"request_id": uuid(), "approval_request_id": uuid(), "intent_digest": str(),
			"status":         {Type: "string", Enum: []string{"pending", "approved", "denied", "expired", "consumed", "superseded"}},
			"approval_count": {Type: "integer"}, "required_approvals": {Type: "integer"}, "expires_at": timestamp(),
		}, "request_id", "approval_request_id", "intent_digest", "status", "approval_count", "required_approvals", "expires_at"),
		"PAMCheckout": object(map[string]*Schema{
			"request_id": uuid(), "target_type": str(), "target_id": str(), "provider_id": str(), "account_secret": str(), "secret_version": {Type: "integer"},
			"requested_by": str(), "reason": str(), "approval_request_id": uuid(), "revealed_at": timestamp(), "expires_at": timestamp(),
			"status":   {Type: "string", Enum: []string{"revealed", "checked_in", "expired", "pending", "approved", "denied", "withdrawn"}, Description: "pending, approved, denied and withdrawn describe a check-out that was requested and not revealed; revealed_at is then empty"},
			"ended_at": timestamp(), "ended_by": str(), "rotation_command_id": str(),
			"emergency": {Type: "boolean", Description: "a break-glass release under emergency access (A272): no review; its emergency grant's ID is this request's"},
		}, "request_id", "target_type", "target_id", "provider_id", "account_secret", "secret_version", "requested_by", "reason",
			"approval_request_id", "revealed_at", "expires_at", "status"),
		"PAMCheckoutList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMCheckout")}}, "items"),
		"PAMFolder": object(map[string]*Schema{
			"name": str(), "template_id": uuid(), "description": str(),
			"targets":  {Type: "integer", Description: "registered targets in the folder"},
			"revision": {Type: "integer"}, "saved_by": str(), "saved_at": timestamp(),
		}, "name", "template_id", "targets", "revision", "saved_at"),

		"PAMAutoApprovalWindow": object(map[string]*Schema{
			"days":      {Type: "array", Items: &Schema{Type: "string", Enum: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}}},
			"start":     {Type: "string", Description: "inclusive HH:MM local time"},
			"end":       {Type: "string", Description: "exclusive HH:MM local time; use two rules across midnight"},
			"time_zone": {Type: "string", Description: "explicit IANA time zone"},
		}, "start", "end", "time_zone"),
		"PAMAutoApprovalRuleRequest": object(map[string]*Schema{
			"name": str(), "applies_to": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"session", "checkout"}}},
			"target_types": {Type: "array", Items: str()}, "target_ids": {Type: "array", Items: str()},
			"folders": {Type: "array", Items: str()}, "requester_roles": {Type: "array", Items: str()},
			"window":          ref("PAMAutoApprovalWindow"),
			"ticket_pattern":  {Type: "string", Description: "RE2 expression matched against the complete requester reason; verifies syntax, not ticket existence"},
			"max_ttl_seconds": {Type: "integer", Description: "requests longer than this do not match"},
			"enabled":         {Type: "boolean"}, "revision": {Type: "integer"},
			"single_operator": {Type: "boolean", Description: "the rule may approve its own author's requests, but only while single-operator mode holds for the author (checked at each use; refused under regulated governance)"},
		}, "name", "applies_to", "max_ttl_seconds", "enabled"),
		"PAMAutoApprovalRule": object(map[string]*Schema{
			"name": str(), "applies_to": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"session", "checkout"}}},
			"target_types": {Type: "array", Items: str()}, "target_ids": {Type: "array", Items: str()},
			"folders": {Type: "array", Items: str()}, "requester_roles": {Type: "array", Items: str()},
			"window":          ref("PAMAutoApprovalWindow"),
			"ticket_pattern":  {Type: "string", Description: "RE2 expression matched against the complete requester reason; verifies syntax, not ticket existence"},
			"max_ttl_seconds": {Type: "integer", Description: "requests longer than this do not match"},
			"enabled":         {Type: "boolean"}, "revision": {Type: "integer"},
			"single_operator": {Type: "boolean", Description: "the rule may approve its own author's requests, but only while single-operator mode holds for the author (checked at each use; refused under regulated governance)"},

			"id": uuid(), "saved_by": str(), "saved_at": timestamp(),
		}, "id", "name", "applies_to", "max_ttl_seconds", "enabled", "revision", "saved_at"),
		"PAMAutoApprovalRuleList":    object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMAutoApprovalRule")}}, "items"),
		"PAMAutoApprovalRuleDeleted": object(map[string]*Schema{"id": uuid(), "deleted": {Type: "boolean"}}, "id", "deleted"),
		"PAMFolderList":              object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMFolder")}}, "items"),
		"PAMFolderRequest": object(map[string]*Schema{
			"template_id": {Type: "string", Format: "uuid", Description: "the access template every account in the folder takes"},
			"description": str(),
			"revision":    {Type: "integer", Description: "the revision being replaced; omit to create"},
		}, "template_id"),
		"PAMFolderDeleted": object(map[string]*Schema{"name": str(), "deleted": {Type: "boolean"}}, "name", "deleted"),
		// A278: gateway pools.
		"PAMGatewayMember": object(map[string]*Schema{
			"agent_id": uuid(), "address": {Type: "string", Description: "host:port requesters reach this gateway at"},
			"draining":        {Type: "boolean", Description: "takes no new sessions; its live sessions run to their end"},
			"upgrade_pending": {Type: "boolean", Description: "read-only: an upgrade is queued, so the gateway drains and is handed the upgrade once its live sessions have ended (A278)"},
			"health":          {Type: "string", Enum: []string{"healthy", "draining", "lost", "offboarded"}, Description: "read-only: lost when it has not reported within pam.gateway_lost_after"},
			"last_seen_at":    {Type: "string", Format: "date-time", Description: "read-only: its last report"},
			"live_sessions":   {Type: "integer", Description: "read-only: active sessions it owns"},
		}, "agent_id", "address", "live_sessions"),
		"PAMGatewayPool": object(map[string]*Schema{
			"name": str(), "members": {Type: "array", Items: ref("PAMGatewayMember")},
			"revision": {Type: "integer"}, "saved_by": str(), "saved_at": timestamp(),
		}, "name", "members", "revision", "saved_at"),
		"PAMGatewayPoolList": object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMGatewayPool")}}, "items"),
		"PAMGatewayPoolRequest": object(map[string]*Schema{
			"members": {Type: "array", Items: object(map[string]*Schema{
				"agent_id": uuid(), "address": {Type: "string", Description: "host:port requesters reach this gateway at"},
				"draining": {Type: "boolean", Description: "take no new sessions"},
			}, "agent_id", "address"), Description: "1-16 gateway-role agents of the tenant, each in no other pool"},
			"revision": {Type: "integer", Description: "the revision being replaced; omit to create"},
		}, "members"),
		"PAMGatewayPoolDeleted":  object(map[string]*Schema{"name": str(), "deleted": {Type: "boolean"}}, "name", "deleted"),
		"PAMTargetFolderRequest": object(map[string]*Schema{"folder": {Type: "string", Description: "the folder to move the target into; empty moves it out"}}, "folder"),
		"PAMCheckoutReveal": object(map[string]*Schema{
			"checkout":   ref("PAMCheckout"),
			"credential": {Type: "string", Description: "the vaulted account's credential, shown once; checking in or the deadline rotates it"},
		}, "checkout", "credential"),
		"PAMEmergencyCheckout": object(map[string]*Schema{
			"checkout":             ref("PAMCheckout"),
			"credential":           {Type: "string", Description: "the break-glass account's username and password, and its current TOTP code and when it stops being valid when it has a seed; shown once, never the seed"},
			"hardware_key_holders": {Type: "array", Items: str(), Description: "who holds the account's hardware security keys"},
			"emergency":            ref("PAMEmergencyGrant"),
		}, "checkout", "credential", "emergency"),
		"PAMEmergencyReviewRequest": object(map[string]*Schema{"outcome": {Type: "string", Enum: []string{"justified", "unjustified"}}, "notes": str(),
			"single_operator": {Type: "boolean", Description: "the grant's responder reviews their own emergency access as the tenant's only operator (single-operator mode; refused under regulated governance)"}}, "outcome", "notes"),
		"PAMQueryRequest": object(map[string]*Schema{
			"sql":     {Type: "string", Description: "PostgreSQL or MySQL sessions: one SQL text (up to 64 KiB); the last statement's result is returned. A MySQL console runs one statement at a time."},
			"command": {Type: "string", Description: "Redis sessions: one command as redis-cli takes it (words, double- or single-quoted); MongoDB sessions: one extended JSON command document, run on the provider's database unless it names $db. Up to 64 KiB. Give sql or command, not both."},
		}),
		"PAMQueryResult": object(map[string]*Schema{
			"columns":     {Type: "array", Items: str()},
			"rows":        {Type: "array", Items: &Schema{Type: "array", Items: &Schema{Type: "string", Description: "a cell; null is SQL NULL"}}, Description: "at most 1000 rows; a cell beyond 4 KiB is cut and marked"},
			"command_tag": str(), "truncated": {Type: "boolean"},
			"error": object(map[string]*Schema{"code": {Type: "string", Description: "the database's own code: PostgreSQL's SQLSTATE, MySQL's error number with its SQLSTATE, MongoDB's code name, Redis's error prefix"}, "message": str()}, "code", "message"),
		}, "columns", "rows"),
		"PAMTerminalRequest": object(map[string]*Schema{"ssh_command": {Type: "string", Description: "SSH only: a complete exec command, 1-65536 bytes. Required in a command-rule session; no interactive shell is opened. Arguments never enter policy evidence."}, "cols": {Type: "integer"}, "rows": {Type: "integer"},
			"namespace": {Type: "string", Description: "Kubernetes sessions: the pod's namespace"}, "pod": {Type: "string", Description: "Kubernetes sessions: the pod to exec into"},
			"container": {Type: "string", Description: "Kubernetes sessions: the container (default: the pod's only one)"},
			"command":   {Type: "array", Items: str(), Description: "Kubernetes sessions: the command to run (default sh), at most 16 arguments"},
		}, "cols", "rows"),
		"PAMSessionPods": object(map[string]*Schema{
			"namespace": str(),
			"pods": {Type: "array", Items: object(map[string]*Schema{
				"name": str(), "phase": {Type: "string", Description: "the pod's phase: Pending, Running, Succeeded, Failed or Unknown"},
				"containers": {Type: "array", Items: str(), Description: "the containers a terminal may name, in the pod spec's order"},
			}, "name", "containers"), Description: "the pods the session's own account can see, by name; at most 500"},
			"truncated": {Type: "boolean", Description: "the namespace has more pods than the first page"},
		}, "namespace", "pods"),
		"PAMTerminalList":  object(map[string]*Schema{"items": {Type: "array", Items: ref("PAMTerminal")}}, "items"),
		"PAMTerminal":      object(map[string]*Schema{"id": uuid(), "session_id": uuid(), "cols": {Type: "integer"}, "rows": {Type: "integer"}}, "id", "session_id"),
		"PAMTerminalInput": object(map[string]*Schema{"data": {Type: "string", Format: "byte", Description: "the keystrokes, standard base64"}}, "data"),
		"PAMTerminalOutput": object(map[string]*Schema{
			"data": {Type: "string", Format: "byte", Description: "output from the requested offset, standard base64"},
			"next": {Type: "integer", Description: "the offset to read from next"}, "truncated": {Type: "boolean"},
			"closed": {Type: "boolean", Description: "the shell ended; no more output will come"}, "exit_status": {Type: "integer"},
		}, "data", "next"),
		"PAMSessionRevocationRequest": object(map[string]*Schema{"reason": str()}, "reason"),
		"PAMRecording": object(map[string]*Schema{
			"scope":      {Type: "string", Description: "native_console_handoff means the signed recording covers only the gateway handoff; native console actions and cookies are outside capture."},
			"session_id": uuid(), "status": {Type: "string", Enum: []string{"recording", "sealed", "deleted"}},
			"chunks": {Type: "integer"}, "bytes": {Type: "integer"}, "started_at": timestamp(), "last_chunk_at": timestamp(),
			"sealed_at": timestamp(), "final_received": {Type: "boolean"}, "chain_head": str(), "manifest_sha256": str(),
			"legal_hold": {Type: "boolean"}, "legal_hold_reason": str(), "deleted_at": timestamp(),
			"pending_chunks": {Type: "integer", Description: "accepted chunks still waiting for the object store (A278); the recording seals once none wait"},
		}, "session_id", "status", "chunks", "bytes", "started_at", "last_chunk_at", "final_received", "chain_head", "legal_hold", "pending_chunks"),
		"PAMRecordingFrames": object(map[string]*Schema{
			"session_id": uuid(), "status": {Type: "string", Enum: []string{"recording", "sealed", "deleted"}},
			"next": {Type: "integer"}, "frames": {Type: "array", Items: &Schema{Type: "object"}},
		}, "session_id", "status", "next", "frames"),
		"PAMRecordingIndex": object(map[string]*Schema{
			"session_id": uuid(), "status": {Type: "string", Enum: []string{"recording", "sealed", "deleted"}},
			"items": {Type: "array", Items: object(map[string]*Schema{
				"t": {Type: "integer", Description: "milliseconds since the recording began"}, "conn": {Type: "integer"},
				"kind": {Type: "string", Description: "desktop_started, clipboard_refused, window_title, desktop_ended"},
				"text": str(),
			}, "t", "conn", "kind")},
		}, "session_id", "status", "items"),
		"PAMRecordingExport": object(map[string]*Schema{
			"session_id": uuid(), "manifest": {Type: "object"}, "manifest_signature": str(),
			"frames": {Type: "array", Items: &Schema{Type: "object"}},
		}, "session_id", "manifest", "manifest_signature", "frames"),
		"PAMRecordingLegalHoldRequest": object(map[string]*Schema{"reason": str()}, "reason"),
		"PAMRecordingVerification": object(map[string]*Schema{
			"scope":    {Type: "string", Description: "Expected recording scope, checked against the signed manifest. native_console_handoff does not capture native console activity."},
			"verified": {Type: "boolean"}, "chunks": {Type: "integer"}, "problems": {Type: "array", Items: str()},
		}, "verified", "chunks"),
		"PAMSessionList":                   list("PAMSession"),
		"PAMOwnRequestList":                list("PAMOwnRequest"),
		"PAMPostgresCredential":            pamPostgresCredential,
		"PAMSSHCredential":                 pamSSHCredential,
		"GraphNode":                        graphNode,
		"GraphEdge":                        graphEdge,
		"GraphEvidencePath":                graphEvidencePath,
		"GraphResponse":                    graphResponse,
		"GraphReachable":                   graphReachable,
		"GraphPath":                        graphPath,
		"GraphAccessLink":                  graphAccessLink,
		"GraphAccessGrant":                 graphAccessGrant,
		"GraphReachers":                    graphReachers,
		"GraphImpact":                      graphImpact,
		"OwnershipCSV":                     {Type: "string", Description: "UTF-8 CSV with owner header and optional email, application_id, service, business_unit, environment, and source_ref columns; at most 8 MiB"},
		"OwnershipImportResult":            ownershipImportResult,
		"OwnershipConflictList":            ownershipConflictList,
		"OwnershipResolveInput":            ownershipResolveInput,
		"SSHTrustReadiness":                sshTrustReadinessSchema(),
		"SSHTrustFleetPlan":                sshTrustFleetPlanSchema(),
		"SSHTrustFleetPreviewInput":        sshTrustFleetPreviewInputSchema(),
		"SSHTrustFleetPlanInput":           sshTrustFleetPlanInputSchema(),
		"SSHTrustFleetPreview":             sshTrustFleetPreviewSchema(),
		"SSHTrustFleetApproval":            sshTrustFleetApprovalSchema(),
		"SSHTrustFleetStartInput":          sshTrustFleetStartInputSchema(),
		"SSHTrustFleetReport":              sshTrustFleetReportSchema(),
		"SSHTrustFleetHost":                sshTrustFleetHostSchema(),
		"SSHTrustFleetRollout":             sshTrustFleetRolloutSchema(),
		"SSHTrustFleetList":                sshTrustFleetListSchema(),
		"CMDBCertificateExportBinding":     cmdbExportBindingSchema(),
		"CMDBCertificateExportBindingList": list("CMDBCertificateExportBinding"),
		"CMDBCertificateExportInput":       cmdbExportInputSchema(),
		"CMDBCertificateExport":            cmdbExportStatusSchema(),
		"CMDBReconcileSchedule":            cmdbReconcileSchedule,
		"CMDBReconcileRunNow":              cmdbReconcileRunNow,
		"ControlPlaneKeygen":               controlPlaneKeygen,
		"ControlPlaneKeygenInput":          controlPlaneKeygenInput,
		"ACMECAAPolicy":                    acmeCAAPolicy,
		"ACMECAAPolicyInput":               acmeCAAPolicyInput,
		"SingleOperator":                   singleOperator,
		"TenantDNSNames":                   tenantDNSNames,
		"DNSNameInput":                     dnsNameInput,
		"TenantSignIn":                     tenantSignIn,
		"TenantSignInInput":                tenantSignInInput,
		"Governance": object(map[string]*Schema{
			"mode":               {Type: "string", Enum: []string{"regulated", "standard"}},
			"second_person":      {Type: "boolean", Description: "Whether issuing and revoking certificates, and governance changes, need another person."},
			"approvals_required": {Type: "integer", Description: "How many people besides the requester approve a request."},
			"kinds": {Type: "array", Items: object(map[string]*Schema{
				"kind": str(), "title": str(), "deciders": {Type: "array", Items: str()},
				"enough": {Type: "boolean", Description: "Whether enough people can decide this kind when one of them asks."},
			}, "kind", "title", "deciders", "enough")},
		}, "mode", "second_person", "approvals_required", "kinds"),
		"TenantLocalSigninPolicyInput":  object(map[string]*Schema{"enabled": {Type: "boolean"}}, "enabled"),
		"TenantLocalSigninPolicy":       object(map[string]*Schema{"enabled": {Type: "boolean"}, "local_account_available": {Type: "boolean"}, "identity_provider_configured": {Type: "boolean"}, "identity_provider_session": {Type: "boolean"}}, "enabled", "local_account_available", "identity_provider_configured", "identity_provider_session"),
		"TenantSetupChecklist":          tenantSetupChecklist,
		"TenantOrganizationName":        object(map[string]*Schema{"name": {Type: "string", MinLength: 1, MaxLength: 128}}, "name"),
		"SetupGuideCompletion":          object(map[string]*Schema{"completed": {Type: "boolean"}}, "completed"),
		"SetupIssuerSelection":          object(map[string]*Schema{"source": {Type: "string", Enum: []string{"deferred", endpointIssuerPrivate, endpointIssuerExternal}}, "id": str()}, "source", "id"),
		"SetupBackupConfirmation":       object(map[string]*Schema{"confirmed": {Type: "boolean", Description: "Confirm only after storing the host-created backup."}}, "confirmed"),
		"SingleOperatorInput":           singleOperatorInput,
		"LocalPassphraseChange":         localPassphraseChange,
		"LocalPassphraseChanged":        localPassphraseChanged,
		"ProviderPermissions":           providerPermissions,
		"UncertainDelivery":             uncertainDelivery,
		"UncertainDeliveryList":         uncertainDeliveryList,
		"UncertainDeliveryReleaseInput": uncertainDeliveryReleaseInput,
		"UncertainDeliveryRelease":      uncertainDeliveryRelease,
		"ProviderPermissionsInput":      providerPermissionsInput,
		"ProviderWorkSession":           providerWorkSession,
		"ProviderWorkChangeList":        providerWorkChangeList,
		"ProviderAccessPolicy":          providerAccessPolicy,
		"ProviderAccessPolicyInput":     providerAccessPolicyInput,
		"ProviderAccessRequestList":     providerAccessRequestList,
		"ProviderAccessConsent":         providerAccessConsent,
		"ProviderAccessConsentList":     providerAccessConsentList,
		"ProviderAccessConsentInput":    providerAccessConsentInput,
		"CMDBReconcileScheduleInput":    cmdbReconcileScheduleInput,
		"IssuanceRequest":               issuanceRequestSchema,
		"Brand":                         brandSchema,
		"AgentUpgradeCampaign":          agentUpgradeCampaignSchema,
		"AgentUpgradeCampaignInput":     agentUpgradeCampaignInput,
		"UpgradeArtifact":               upgradeArtifactSchema,
		"UpgradeWindow":                 upgradeWindowSchema,
		"AgentRingInput":                agentRingInput,
		"AgentRingAutoAssignInput":      agentRingAutoAssignInput,
		"IdentityRenewalPause":          identityRenewalPause,
		"IdentityRenewalResumeRequest":  identityRenewalResumeRequest,
		"AgentRingAutoAssignedAgent":    agentRingAutoAssignedAgent,
		"AgentRingAutoAssignment":       agentRingAutoAssignment,
		"MDMDevice":                     mdmDeviceSchema,
		"MDMDeviceList":                 mdmDeviceListSchema,
		"MDMPollSchedule":               mdmPollScheduleSchema,
		"MDMPollScheduleInput":          mdmPollScheduleInput,
		"MDMEntraAppRegistration":       mdmEntraAppRegistration,
		"MDMJamfAPIClient":              mdmJamfAPIClient,
		"MDMPollScheduleList":           mdmPollScheduleList,
		"ADCSDatabaseSummary":           adcsDatabaseSummarySchema,
		"ADCSDatabaseIngest":            adcsDatabaseIngestSchema,
		"ADCSDatabaseList":              adcsDatabaseListSchema,
		"ADCSDatabaseCollectRequest":    adcsDatabaseCollectRequestSchema,
		"ADCSDatabaseCollection":        adcsDatabaseCollectionSchema,
		"TicketIntakeSchedule":          ticketIntakeSchema,
		"TicketIntakeScheduleList":      object(map[string]*Schema{"items": {Type: "array", Items: ref("TicketIntakeSchedule")}}, "items"),
		"TicketIntakeInput":             ticketIntakeInput,
		"EdgeSegmentPolicy":             edgeSegmentPolicySchema,
		"EdgeSegmentPolicyInput":        edgeSegmentPolicyInput,
		"EdgeSegmentPolicyList":         edgeSegmentPolicyList,
		"EdgeDelegation":                edgeDelegationSchema,
		"EdgeDelegationMintInput":       edgeDelegationMintInput,
		"EdgeDelegationList":            edgeDelegationList,
		"EdgeIssuance":                  edgeIssuanceSchema,
		"EdgeDelegationDetail":          edgeDelegationDetailSchema,
		"EdgeDelegationRevokeInput":     edgeDelegationRevokeInput,
		"EdgeReconcileInput":            edgeReconcileInput,
		"EdgeReconcileResult":           edgeReconcileResultSchema,
		"MDMTraceStep":                  mdmTraceStepSchema,
		"MDMDeviceTrace":                mdmDeviceTraceSchema,
		"IssuanceRequestInput":          issuanceRequestInput,
		"IssuanceRequestIssuer":         issuanceRequestIssuer,
		"IssuanceRequestCSRIdentifiers": issuanceRequestCSRIdentifiers,
		"IssuanceRequestPreview":        issuanceRequestPreview,
		"IssuanceRequestIssuerList":     issuanceRequestIssuerList,
		"IssuanceDecisionInput":         issuanceDecisionInput,
		"IssuanceRequestList":           issuanceRequestListSchema,
		"IssuanceRequestPreparation":    issuanceRequestPreparation,
		"OwnershipConflict":             ownershipConflictSchema,
		"CryptoReadiness":               cryptoReadiness,
		"CryptoReadinessRow":            cryptoReadinessRow,
		"CryptoReadinessAction":         cryptoReadinessAction,
		"CryptoReadinessExport":         cryptoReadinessExport,
		"CryptoDependent":               cryptoDependent,
		"GraphTrustStores":              graphTrustStores,
		"UnownedIdentity":               unownedIdentity,
		"UnownedQueue":                  unownedQueue,
		"RetirementDependent":           retirementDependent,
		"RetirementChecklist":           retirementChecklist,
		"MigrationAssessRequest":        migrationAssessRequest,
		"MigrationUnknown":              migrationUnknown,
		"MigrationAssessedWave":         migrationAssessedWave,
		"MigrationAssessment":           migrationAssessment,
		"MigrationPredecessorPreview":   migrationPredecessorPreview,
		"MigrationCohortPlan":           migrationCohortPlan,
		"MigrationPlannedCohort":        migrationPlannedCohort,
		"MigrationPlannedMember":        migrationPlannedMember,
		"MigrationRunStartMember":       migrationRunStartMember,
		"MigrationRunStartWave":         migrationRunStartWave,
		"MigrationRunStartRequest":      migrationRunStartRequest,
		"MigrationMemberBinding":        migrationMemberBinding,
		"MigrationRunMember":            migrationRunMember,
		"MigrationRunWave":              migrationRunWave,
		"MigrationRun":                  migrationRun,
		"MigrationApprovalUse":          migrationApprovalUse,
		"MigrationRunStartPending":      migrationRunStartPending,
		"MigrationRunList": object(map[string]*Schema{
			"items":       {Type: "array", Items: ref("MigrationRun")},
			"next_cursor": str(),
			"summary": object(map[string]*Schema{
				"total":     {Type: "integer", Description: "Every migration run of the tenant."},
				"active":    {Type: "integer", Description: "Runs running, paused, halted or rolling back."},
				"attention": {Type: "integer", Description: "Runs paused, halted or rolling back."},
			}, "total", "active", "attention"),
		}, "items", "summary"),
		"MigrationRunActionRequest":          migrationRunActionRequest,
		"GraphQueryRequest":                  graphQueryRequest,
		"GraphQueryResult":                   graphQueryResult,
		"Owner":                              owner,
		"OwnerExpiryReadiness":               ownerExpiryReadiness,
		"OwnerExpiryResponseAccess":          ownerExpiryResponseAccess,
		"OwnerRequest":                       ownerReq,
		"OwnerList":                          list("Owner"),
		"ExpiryCoverage":                     expiryCoverage,
		"ExpiryCoverageChange":               expiryCoverageChange,
		"OwnershipAssignmentRequest":         ownershipAssignmentReq,
		"OwnerRolePerson":                    ownerRolePerson,
		"OwnerResponsibility":                ownerResponsibilityObj,
		"OwnerRoleAnswerRequest":             ownerRoleAnswerReq,
		"OwnerRoleAnswerResult":              ownerRoleAnswerResult,
		"OwnerRoleAskRequest":                ownerRoleAskReq,
		"OwnerRoleAskResult":                 ownerRoleAskResult,
		"OwnerRoleRequestList":               ownerRoleRequestList,
		"OwnershipAssignmentResult":          ownershipAssignmentResult,
		"OwnershipException":                 ownershipException,
		"OwnershipExceptionRequest":          ownershipExceptionReq,
		"OwnershipExceptionRevokeRequest":    ownershipExceptionRevokeReq,
		"OwnershipExceptionList":             list("OwnershipException"),
		"Profile":                            profile,
		"ProfileRequest":                     profileReq,
		"ProfileList":                        list("Profile"),
		"ProfileApprovalResponse":            profileApproval,
		"ProfileEditApprovalDecision":        profileEditApprovalDecision,
		"ProfileEditApprovalRecord":          profileEditApprovalRecord,
		"ProfileEditApprovalList":            list("ProfileEditApprovalRecord"),
		"ProfileEditApprovalDenialRequest":   object(map[string]*Schema{"reason": {Type: "string", Description: "why; the person who asked reads it"}}, "reason"),
		"ProfileEditApprovalDecisionRequest": profileEditApprovalDecisionReq,
		"ProfileRestoreRequest":              profileRestoreReq,
		"ProfileRestorePreview":              profileRestorePreview,
		"CertificateProfileSpec":             certificateProfileSpec,
		"ACMEDeviceAttestationPolicy":        acmeDeviceAttestationPolicy,
		"HostKeyAttestationPolicy":           hostKeyAttestationPolicy,
		"Issuer":                             issuer,
		"IssuerRequest":                      issuerReq,
		"IssuerList":                         list("Issuer"),
		"ProtocolProfileStatus":              protocolProfileStatus,
		"AttestationChallengeRequest": object(map[string]*Schema{
			"method": {Type: "string", Enum: []string{"tpm"}, Description: "The attestation method the challenge is for. Only tpm has a challenge step."},
		}, "method"),
		"AttestationChallenge": object(map[string]*Schema{
			"method":     {Type: "string", Enum: []string{"tpm"}},
			"challenge":  {Type: "string", Format: "byte", Description: "Base64 challenge. Pass SHA-256(\"trstctl-tpm-quote-v1\" || 0x00 || big-endian uint32 length of the challenge || challenge || binding) to TPM2_Quote as qualifyingData, and send the challenge back in the quote envelope's challenge field. The binding is the DER SubjectPublicKeyInfo of the public key the credential is requested for; for an SSH user certificate it is the public key line as sent; for a privileged session, which has no key, it is \"trstctl-pam-requester-v1\" || 0x00 || the requesting subject."},
			"expires_at": timestamp(),
		}, "method", "challenge", "expires_at"),
		"CMPQualificationCheck": cmpQualificationCheck,
		"CMPQualification":      cmpQualification,
		"SCEPIssuer": object(map[string]*Schema{
			"served":   {Type: "boolean"},
			"ca":       {Type: "string", Enum: []string{"managed", "built_in"}, Description: "managed: the CA that signs the devices answers; built_in: the built-in issuing CA answers"},
			"fallback": {Type: "string", Description: "why the built-in CA answers when a managed CA was wanted: constraints, signing or unavailable"},
			"detail":   str(),
		}, "served", "ca", "detail"),
		"TSAQualificationCheck":    tsaQualificationCheck,
		"TSAQualification":         tsaQualification,
		"TSACertificate":           tsaCertificate,
		"TSACertificateList":       tsaCertificateList,
		"TSARotation":              tsaRotation,
		"TSARotateRequest":         tsaRotateRequest,
		"TSARevokeRequest":         tsaRevokeRequest,
		"AuditTSAStatus":           auditTSAStatus,
		"AuditValidation":          auditValidation,
		"SPIFFEQualificationCheck": spiffeQualificationCheck,
		"SPIFFEQualification":      spiffeQualification,
		"SPIFFEHosts": object(map[string]*Schema{
			"host_agents_serving": {Type: "integer", Description: "Host agents that serve registration entries and answer workloads now."},
			"host_entries":        {Type: "array", Items: spiffeHostEntry, Description: "Entries that host agents deliver, each with the newest certificate fetched for it since the control plane started."},
		}, "host_agents_serving", "host_entries"),
		"CASpec":                                  caSpec,
		"CACeremonyStartRequest":                  caCeremonyStartReq,
		"CAUpstreamStandingApproval":              caStandingApproval,
		"CASignedIntermediate":                    caSignedIntermediate,
		"CASignedIntermediatesBefore":             caSignedIntermediateBefore,
		"CASignedIntermediateList":                caSignedIntermediateList,
		"CAUpstreamStandingApprovalGrantRequest":  caStandingApprovalGrantReq,
		"CAUpstreamStandingApprovalRevokeRequest": caStandingApprovalRevokeReq,
		"CAKeyCeremony":                           caCeremony,
		"CACeremonyApprovalInput":                 object(map[string]*Schema{"single_operator": {Type: "boolean", Description: "The requester approving their own request under the tenant's single-operator mode; refused otherwise and under regulated governance."}}),
		"CAReleaseCeremonyReview":                 caReleaseReview,
		"CACeremonyCancelRequest":                 caCeremonyCancelReq,
		"CACeremonyPlanAuthority":                 caCeremonyPlanAuthority,
		"CACeremonyPlanPreview":                   caCeremonyPlanPreview,
		"CACreateRootRequest":                     caCreateRootReq,
		"CAImportOfflineRootRequest":              caImportOfflineRootReq,
		"DistrustedRootRemovalRequest":            distrustedRootRemovalReq,
		"OAuthProviderActionRequest":              oauthProviderActionReq,
		"CloudKeyReplaceRequest":                  cloudKeyReplaceReq,
		"CloudKeyActionResult":                    cloudKeyActionResult,
		"OAuthProviderActionResult":               oauthProviderActionResult,
		"FindingAnnotationRequest":                findingAnnotationReq,
		"FindingAnnotationResult":                 findingAnnotationResult,
		"CAImportExistingRequest":                 caImportExistingReq,
		"CAPrepareExistingImportCSRRequest":       caPrepareExistingImportCSRReq,
		"CAExistingImportCSR":                     caExistingImportCSR,
		"CACreateIntermediateRequest":             caCreateIntermediateReq,
		"CACreateOfflineIntermediateCSRRequest":   caCreateOfflineIntermediateCSRReq,
		"CAImportOfflineIntermediateRequest":      caImportOfflineIntermediateReq,
		"CAIntermediateCSR":                       caIntermediateCSR,
		"CAIssueIntermediateRequest":              caIssueIntermediateReq,
		"CAAuthorityRotationRequest":              caAuthorityRotationReq,
		"CAAuthorityRekeyRequest":                 caAuthorityRekeyReq,
		"CAAuthorityRevokeRequest":                caAuthorityRevokeReq,
		"CAKeyImportOfferRequest":                 caKeyImportOfferReq,
		"CAKeyImportOffer":                        caKeyImportOffer,
		"CAImportKeyRequest":                      caImportKeyReq,
		"CAAuthorityRevocation":                   caAuthorityRevocation,
		"CACrossSignRequest":                      caCrossSignReq,
		"CAOfflineCrossSignImportRequest":         caOfflineCrossSignImportReq,
		"CAOfflineRootRekeyRequest":               caOfflineRootRekeyReq,
		"CAAuthorityRotationIssuer":               caAuthorityRotationIssuer,
		"CAAuthorityRotation":                     caAuthorityRotation,
		"CAAuthorityRotationPlanPreview":          caAuthorityRotationPlanPreview,
		"CACrossSign":                             caCrossSign,
		"CAOfflineRootRekey":                      caOfflineRootRekey,
		"CAAuthority":                             caAuthority,
		"CARolloverDraft":                         caRolloverDraft,
		"CAAuthorityHorizon":                      caAuthorityHorizon,
		"ACMEEABCredential":                       acmeEABCredential,
		"ACMEEABPolicyUpdate":                     acmeEABPolicyUpdate,
		"ACMEAccount":                             acmeAccount,
		"ACMEAccountList":                         acmeAccountList,
		"ACMEChallenge":                           acmeChallenge,
		"ACMEAuthorization":                       acmeAuthorization,
		"ACMEOrder":                               acmeOrder,
		"ACMEOrderList":                           acmeOrderList,
		"ACMEEABRotationRequest":                  acmeEABRotationRequest,
		"ACMEEABPosture":                          acmeEABPosture,
		"ACMEOperatorAction":                      acmeOperatorAction,
		"ACMEDomainValidationActivity":            acmeDomainValidationActivity,
		"ACMEOperatorPlan":                        acmeOperatorPlan,
		"AgentJobQueue":                           agentJobQueue,
		"AgentJobPosture":                         agentJobPosture,
		"AgentJobRedemptions":                     agentJobRedemptions,
		"AgentJobReceipts":                        agentJobReceipts,
		"ADCSPosture":                             adcsPosture,
		"ADCSModernizeRequest":                    adcsModernizeRequestSchema,
		"ADCSIssuerHealth":                        adcsIssuerHealthSchema,
		"ADCSIssuerHealthList":                    adcsIssuerHealthListSchema,
		"ADCSModernizeChange":                     adcsModernizeChangeSchema,
		"ADCSModernizePlan":                       adcsModernizePlanSchema,
		"ADCSModernizeResult":                     adcsModernizeResultSchema,
		"ADCSInventorySource":                     adcsInventorySource,
		"ADCSTemplate":                            adcsTemplate,
		"ADCSEnrollmentACL":                       adcsEnrollmentACLSchema(), "ADCSMembershipNode": adcsMembershipNodeSchema(), "ADCSEnrollmentTrustee": adcsEnrollmentTrusteeSchema(), "ADCSEnrollmentMember": adcsEnrollmentMemberSchema(), "ADCSEnrollmentMembership": adcsEnrollmentMembershipSchema(),
		"ADCSEndpointProbeCoverage": adcsEndpointProbeCoverageSchema(), "ADCSEndpointProbeTarget": adcsEndpointProbeTargetSchema(), "ADCSEndpointProbePage": adcsEndpointProbePageSchema(),
		"ADCSEnrollmentEndpoint":         adcsEnrollmentEndpoint,
		"ADCSEnrollmentService":          adcsEnrollmentService,
		"ADCSObservedTemplate":           adcsObservedTemplate,
		"ADCSAgentRestrictions":          adcsAgentRestrictions,
		"ADCSObservedService":            adcsObservedService,
		"ADCSRuleFinding":                adcsRuleFinding,
		"ADCSAuditReference":             adcsAuditReference,
		"ADCSObservedInventory":          adcsObservedInventory,
		"ADCSComplianceObservation":      adcsComplianceObservation,
		"ADCSComplianceDrift":            adcsComplianceDrift,
		"ADCSComplianceEvidence":         adcsComplianceEvidence,
		"ADCSTemplateFinding":            adcsTemplateFinding,
		"ADCSFindingEvidence":            adcsFindingEvidence,
		"ADCSDriftHistory":               adcsDriftHistory,
		"ADCSTemplateDrift":              adcsTemplateDrift,
		"ADCSTemplateDriftChange":        adcsTemplateDriftChange,
		"ADCSTemplateLifecycleChange":    adcsTemplateLifecycleChange,
		"CAAuthorityList":                list("CAAuthority"),
		"CAKeyCeremonyList":              list("CAKeyCeremony"),
		"CAUpstreamStandingApprovalList": list("CAUpstreamStandingApproval"),
		"CADiscoveryItem":                caDiscoveryItem,
		"CADiscoverySummary":             caDiscoverySummary,
		"CADiscoveryInventory":           caDiscoveryInventory,
		"CAIssueLeafRequest":             caIssueLeafReq,
		"CAIssuedIntermediate":           caIssuedIntermediate,
		"CAIssuedLeaf":                   caIssuedLeaf,
		"CALeafEvaluation":               caLeafEvaluation,
		"ExternalCA":                     externalCA,
		"ExternalCAList":                 list("ExternalCA"),
		"ExternalCACheck":                externalCACheck,
		"ExternalCAIssueRequest":         externalCAIssueReq,
		"ExternalCAIssuedCertificate":    externalCAIssued,
		"ExternalCAHeldIssue":            externalCAHeldIssue,
		"ExternalCAHeldIssueList":        list("ExternalCAHeldIssue"),
		"ExternalCAHeldIssueResume":      externalCAHeldIssueResume,
		"Identity":                       identity,
		"IdentityRequest":                identityReq,
		"IdentityStatusSummary": object(map[string]*Schema{
			"total":     {Type: "integer", Format: "int64"},
			"by_status": {Type: "object", AdditionalProperties: &Schema{Type: "integer", Format: "int64"}},
		}, "total", "by_status"),
		"IdentityList": object(map[string]*Schema{
			"items":       {Type: "array", Items: ref("Identity")},
			"next_cursor": str(),
			"summary":     ref("IdentityStatusSummary"),
		}, "items"),
		"TransitionRequest":               transitionReq,
		"IdentityTransitionPreview":       identityTransitionPreview,
		"BulkRevokeRequest":               bulkRevokeReq,
		"IdentityCloseRequest":            identityCloseReq,
		"IdentityProfileRequest":          identityProfileReq,
		"IdentityProfileResult":           identityProfileResult,
		"IdentityCloseItem":               identityCloseItem,
		"IdentityCloseResult":             identityCloseResult,
		"IdentityHandOverRequest":         identityHandOverReq,
		"HandOverItem":                    handOverItem,
		"IdentityTakeBackRequest":         identityTakeBackReq,
		"IdentityTakeBackResult":          identityTakeBackResult,
		"IdentityHandOverResult":          identityHandOverResult,
		"HandedOverList":                  handedOverList,
		"BulkRevokeItem":                  bulkRevokeItem,
		"BulkRevokeResult":                bulkRevokeResult,
		"BrokerAgentIdentityRevokeResult": brokerAgentIdentityRevokeResult,
		"ApprovalRequest":                 approvalReq,
		"Approval":                        approval,
		"CertificateSigningReview":        certificateSigningReview,
		"PendingApprovalRequest":          approvalRequestRecord,
		"ApprovalRequestList":             approvalRequestList,
		"ApprovalDecisionInput":           approvalDecisionInput,
		"ApprovalDenialInput":             approvalDenialInput,
		"ApprovalDecision":                approvalDecision,
		"SecretApprovalRequest":           secretApprovalReq,
		"SecretApproval":                  secretApproval,
		"BreakglassBundle":                breakglassBundle,
		"BreakglassIssueRequest":          breakglassLegacyIssueReq,
		"BreakglassIssueIntentRequest":    breakglassIssueIntentReq,
		"BreakglassIssueExecutionRequest": breakglassIssueExecutionReq,
		"BreakglassPrerequisite":          breakglassPrerequisite,
		"BreakglassIssuePlanPreview":      breakglassIssuePlanPreview,
		"BreakglassIssueResponse":         breakglassIssueResp,
		"BreakglassIssueReceipt":          breakglassIssueReceipt,
		"BreakglassIssueReceiptList":      breakglassIssueReceiptList,
		"BreakglassCeremony":              breakglassCeremony,
		"BreakglassRotationIntent":        breakglassRotationIntent,
		"BreakglassRotationRequest":       breakglassRotationReq,
		"BreakglassRotation":              breakglassRotation,
		"BreakglassCrossSignRequest":      breakglassCrossSignReq,
		"BreakglassCrossSign":             breakglassCrossSign,
		"BreakglassAuthorityReceipt":      breakglassAuthorityReceipt,
		"BreakglassAuthorityReceiptList":  breakglassAuthorityReceiptList,
		"BreakglassReconcileRequest":      breakglassReconcileReq,
		"BreakglassReconcileResponse":     breakglassReconcileResp,
		"SecretCreateRequest":             secretCreateReq,
		"SecretStoreCreatePreview":        secretStoreCreatePreview,
		"SecretAccessPreviewRequest":      secretAccessPreviewReq,
		"SecretAccessPreview":             secretAccessPreview,
		"SecretRotateRequest":             secretRotateReq,
		"UpgradePreflight":                upgradePreflight,
		"TOTPSeedReplaceRequest":          totpSeedReplaceReq,
		"SecretImportRequest":             secretImportReq,
		"SecretImportResponse":            secretImportResp,
		"SecretRecoverRequest":            secretRecoverReq,
		"SecretMeta":                      secretMeta,
		"SecretProject":                   secretProject,
		"SecretProjectMember":             secretProjectMember,
		"SecretProjectList":               list("SecretProject"),
		"SecretProjectCreateRequest":      secretProjectCreateReq,
		"SecretProjectEnvironmentRequest": secretProjectEnvironmentReq,
		"SecretProjectRenameRequest":      secretProjectRenameReq,
		"SecretProjectMemberRequest":      secretProjectMemberReq,
		"SecretAccessExplain":             secretAccessExplain,
		"MachineAuthMethod": object(map[string]*Schema{
			"name": str(), "type": str(), "source": str(),
			"issuer": str(), "audience": str(), "server_id": str(), "tenant_claim": str(), "subject_claim": str(),
			"scopes_claim": str(), "principal_prefix": str(),
			"scopes":                   {Type: "array", Items: str()},
			"scopes_by_principal":      {Type: "object", AdditionalProperties: &Schema{Type: "array", Items: str()}},
			"allowed_namespaces":       {Type: "array", Items: str()},
			"allowed_service_accounts": {Type: "array", Items: str()},
			"bound_subjects":           {Type: "array", Items: str()},
			"bound_claims":             {Type: "object", AdditionalProperties: &Schema{Type: "array", Items: str()}},
			"allowed_projects":         {Type: "array", Items: str()},
			"allowed_azure_tenants":    {Type: "array", Items: str()},
			"allowed_accounts":         {Type: "array", Items: str()},
			"allowed_arns":             {Type: "array", Items: str()},
			"required_claims":          {Type: "object", AdditionalProperties: str()},
			"jwks_configured":          {Type: "boolean"},
			"allow_unexpiring":         {Type: "boolean"},
			"allow_token_reuse":        {Type: "boolean", Description: "kubernetes, gcp, azure: the operator let the same token log in again until it expires (A238-L8); otherwise each token logs in once."},
			"exchange_audiences":       {Type: "array", Items: &Schema{Type: "object", Properties: map[string]*Schema{"subject": {Type: "string"}, "audiences": {Type: "array", Items: &Schema{Type: "string"}}}}, Description: "which audiences a token exchange may ask for, by subject pattern; absent means any audience."},
			"exchange_uses":            {Type: "integer", Description: "how many token exchanges (POST /oauth2/token) one subject token of the method may make before it expires (M4-L4), 2 to 10; absent means one."},
			"disabled":                 {Type: "boolean"},
		}, "name", "type", "source", "jwks_configured"),
		"MachineAuthMethodList": list("MachineAuthMethod"),
		"MachineSession": object(map[string]*Schema{
			"id": str(), "session_id": str(), "principal": str(), "method": str(),
			"scopes":     {Type: "array", Items: str()},
			"status":     {Type: "string", Enum: []string{"active", "expired", "revoked"}},
			"issued_at":  timestamp(),
			"expires_at": timestamp(),
			"revoked_at": timestamp(),
			"revoked_by": str(),
		}, "id", "principal", "method", "status", "issued_at", "expires_at"),
		"MachineSessionList": list("MachineSession"),
		"MachineAuthMethodOverride": object(map[string]*Schema{
			"name":     str(),
			"disabled": {Type: "boolean"},
		}, "name", "disabled"),
		"MachineLoginPreviewRequest":        machineLoginPreviewReq,
		"MachineLoginPrerequisite":          machineLoginPrerequisite,
		"MachineLoginPreview":               machineLoginPreview,
		"SecretMetaList":                    secretMetaList,
		"SecretValue":                       secretValue,
		"SecretHistory":                     secretHistory,
		"SecretRotationRequest":             secretRotationReq,
		"SecretRotation":                    secretRotation,
		"SecretStaticRotation":              secretStaticRotation,
		"SecretStaticRotationList":          list("SecretStaticRotation"),
		"SecretRotationPreview":             secretRotationPreview,
		"SecretRotationScheduleRequest":     secretRotationScheduleReq,
		"SecretRotationSchedule":            secretRotationSchedule,
		"SecretRotationScheduleList":        list("SecretRotationSchedule"),
		"SecretRotationScheduleRun":         secretRotationScheduleRun,
		"SecretRotationScheduleDeferred":    secretRotationScheduleDeferred,
		"SecretRotationDueRun":              secretRotationDueRun,
		"SecretSyncRequest":                 secretSyncReq,
		"SecretSyncPreview":                 secretSyncPreview,
		"SecretSync":                        secretSync,
		"SecretSyncReconcileRequest":        secretSyncReconcileRequest,
		"SecretSyncReconcileResult":         secretSyncReconcileResult,
		"SecretSyncJob":                     secretSyncJob,
		"SecretSyncTarget":                  secretSyncTarget,
		"SecretSyncTargetCatalog":           secretSyncTargetCatalog,
		"CloudSecretManagerProvider":        cloudSecretManagerProvider,
		"CloudSecretManagerSummary":         cloudSecretManagerSummary,
		"CloudSecretManagerIntegration":     cloudSecretManagerIntegration,
		"KubernetesSecretOperatorCRD":       kubernetesSecretOperatorCRD,
		"KubernetesSecretOperator":          kubernetesSecretOperator,
		"SecretWorkloadInjectionCRD":        secretWorkloadInjectionCRD,
		"SecretWorkloadInjectionMode":       secretWorkloadInjectionMode,
		"SecretWorkloadInjection":           secretWorkloadInjection,
		"UnvaultedSecretSummary":            unvaultedSecretSummary,
		"UnvaultedSecretDetectionSource":    unvaultedSecretDetectionSource,
		"UnvaultedSecretVaultProvider":      unvaultedSecretVaultProvider,
		"UnvaultedSecretPosture":            unvaultedSecretPosture,
		"KubernetesPostureSummary":          kubernetesPostureSummary,
		"KubernetesPostureController":       kubernetesPostureController,
		"KubernetesPostureObject":           kubernetesPostureObject,
		"KubernetesCSRSupportRule":          kubernetesCSRSupportRule,
		"KubernetesCSRSupport":              kubernetesCSRSupport,
		"KubernetesCertManagerRequests":     kubernetesCertManagerRequests,
		"KubernetesCertificates":            kubernetesCertificates,
		"KubernetesTrustBundleDistribution": kubernetesTrustBundleDistribution,
		"KubernetesTrustRolloutRequest":     kubernetesTrustRolloutRequest,
		"KubernetesTrustRolloutCluster":     kubernetesTrustRolloutCluster,
		"KubernetesTrustRollout":            kubernetesTrustRollout,
		"KubernetesTrustRolloutList":        kubernetesTrustRolloutList,
		"AuditChainAnchor":                  auditAnchorItem,
		"AuditAnchorInclusion":              auditAnchorInclusion,
		"AuditAnchorConsistency":            auditAnchorConsistency,
		"AuditAnchorLogProof":               auditAnchorLogProof,
		"AuditAnchoringStatus":              auditAnchoringStatus,
		"SecretScanRequest":                 secretScanReq,
		"SecretScanPreview":                 secretScanPreview,
		"SecretScanFinding":                 secretScanFinding,
		"SecretScan":                        secretScan,
		"SecretRepositoryScanProvider":      secretRepoProvider,
		"SecretRepositoryScanGate":          secretRepoGate,
		"SecretRepositoryScanPosture":       secretRepoPosture,
		"SecretRepositoryWebhookRequest":    secretRepoWebhookReq,
		"SecretRepositoryWebhookReceipt":    secretRepoWebhookReceipt,
		"ThirdPartySecretScanProvider":      thirdPartySecretScanProvider,
		"ThirdPartySecretScanPosture":       thirdPartySecretScanPosture,
		"ThirdPartySecretScanIngestRequest": thirdPartySecretScanIngestReq,
		"ThirdPartySecretScanReceipt":       thirdPartySecretScanReceipt,
		"DynamicLeaseRequest":               dynamicLeaseReq,
		"DynamicSecretProviderRequirement":  dynamicSecretRequirement,
		"DynamicSecretSupportedProvider":    dynamicSecretSupportedProvider,
		"DynamicSecretConfiguredProvider":   dynamicSecretConfiguredProvider,
		"DynamicSecretProviderCatalog":      dynamicSecretProviderCatalog,
		"DynamicLeasePreview":               dynamicLeasePreview,
		"DynamicLeaseRenewRequest":          dynamicLeaseRenewReq,
		"DynamicLease":                      dynamicLease,
		"DynamicLeaseReceipt": object(map[string]*Schema{
			"id": str(), "provider": str(), "role": str(), "state": str(), "requested_at": timestamp(), "expires_at": timestamp(), "revocation_status": str(), "last_failure_cause": leaseFailureCause,
		}, "id", "provider", "role", "state", "requested_at", "expires_at", "revocation_status"),
		"DynamicLeaseHistory": object(map[string]*Schema{
			"items": {Type: "array", Items: ref("DynamicLeaseReceipt")}, "next_cursor": str(),
		}, "items"),
		"TransitKeyRequest":                  transitKeyReq,
		"TransitRotateRequest":               transitRotateReq,
		"TransitKey":                         transitKey,
		"TransitTrimRequest":                 transitTrimReq,
		"TransitDeleteRequest":               transitDeleteReq,
		"TransitKeyDeleted":                  transitKeyDeleted,
		"TransitKeyList":                     transitKeyList,
		"KMIPClient":                         kmipClient,
		"KMIPClientList":                     kmipClientList,
		"KMIPClientRegisterRequest":          kmipClientRegisterRequest,
		"KMIPClientEnrollment":               kmipClientEnrollment,
		"TransitKeyVersion":                  transitKeyVersion,
		"TransitKeyVersionList":              transitKeyVersionList,
		"TransitServicePosture":              transitServicePosture,
		"KMIPPosture":                        kmipPosture,
		"TransitPosture":                     transitPosture,
		"TransitEncryptRequest":              transitEncryptReq,
		"TransitDecryptRequest":              transitCiphertextReq,
		"TransitRewrapRequest":               transitCiphertextReq,
		"TransitCiphertext":                  transitCiphertext,
		"TransitPlaintext":                   transitPlaintext,
		"TransitHMACRequest":                 transitHMACReq,
		"TransitHMAC":                        transitHMAC,
		"TransitSignRequest":                 transitSignReq,
		"TransitSignature":                   transitSignature,
		"TransitVerifyRequest":               transitVerifyReq,
		"TransitVerify":                      transitVerify,
		"CodeSigningRequest":                 codeSigningReq,
		"CodeSigningKeylessRequest":          codeSigningKeylessReq,
		"CodeSigningPreview":                 codeSigningPreview,
		"CodeSigningSignature":               codeSigningSignature,
		"CodeSigningKeyCertificate":          codeSigningKeyCertificate,
		"CodeSigningKeyCertificateAttach":    codeSigningKeyCertificateAttach,
		"CodeSigningKeyCertificateDetached":  codeSigningKeyCertificateDetached,
		"CodeSigningKeyCSRRequest":           codeSigningKeyCSRRequest,
		"CodeSigningKeyIssueRequest":         codeSigningKeyIssueRequest,
		"CodeSigningKeyStatus":               codeSigningKeyStatus,
		"CodeSigningKeyList":                 codeSigningKeyList,
		"CodeSigningKeyStateRequest":         codeSigningKeyStateRequest,
		"CodeSigningKeyCreateRequest":        codeSigningKeyCreateRequest,
		"CodeSigningKeyExchangeRequest":      codeSigningKeyExchangeRequest,
		"CodeSigningKeyCSR":                  codeSigningKeyCSR,
		"ManagedKeyCustodyRequirement":       managedKeyCustodyRequirement,
		"ManagedKeyCustodyProvider":          managedKeyCustodyProvider,
		"ManagedKeyCustodyPlan":              managedKeyCustodyPlan,
		"ManagedKeyGenerationPreviewRequest": managedKeyGenerationPreviewReq,
		"ManagedKeyGenerationPreview":        managedKeyGenerationPreview,
		"ManagedKeyGenerateRequest":          managedKeyGenerateReq,
		"ManagedKeyActionRequest":            managedKeyActionReq,
		"ManagedKeyApprovalRequest":          managedKeyApprovalReq,
		"ManagedKeyApproval":                 managedKeyApproval,
		"ManagedKey":                         managedKey,
		"ManagedKeyRecord":                   managedKeyRecord,
		"ManagedKeyRecordList":               managedKeyRecordList,
		"ManagedKeyOperation":                managedKeyOperation,
		"ShareRequest":                       shareReq,
		"SharePreviewRequest":                sharePreviewReq,
		"SharePreview":                       sharePreview,
		"ShareToken":                         shareToken,
		"ShareRedeemRequest":                 shareRedeemReq,
		"ShareValue":                         shareValue,
		"PKISecretRequest":                   pkiSecretReq,
		"PKISecretPrerequisite":              pkiSecretPrerequisite,
		"PKISecretPreview":                   pkiSecretPreview,
		"PKISecret":                          pkiSecret,
		"MachineLoginRequest":                machineLoginReq,
		"MachineLoginResponse":               machineLoginResp,
		"AIQueryRequest":                     aiQueryReq,
		"RCARequest":                         rcaReq,
		"AIAnswer":                           aiAnswer,
		"AIStatus":                           aiStatus,
		"MCPToolList":                        mcpToolList,
		"MCPToolCall":                        mcpToolCall,
		"MCPToolResult":                      mcpToolResult,
		"MCPFinding":                         mcpFinding,
		"EditionFeature":                     editionFeature,
		"EditionPackaging":                   editionPackaging,
		"EditionPackagingEntry":              editionPackagingEntry,
		"DeploymentEntitlementInfo":          deploymentEntitlementInfo,
		"FIPSAlgorithmMode":                  fipsAlgorithmMode,
		"FIPSNonFIPSFence":                   fipsNonFIPSFence,
		"FIPSCustodyValidationCertificate":   fipsCustodyValidationCertificate,
		"FIPSRegulatedDeploymentProfile":     fipsRegulatedDeploymentProfile,
		"FIPSStatus":                         fipsStatus,
		"EditionsInfo":                       editionsInfo,
		"UsageMeterDefinition":               usageMeterDefinition,
	}
}

// openapiHandler serves the generated OpenAPI 3.1 document.
func (a *API) openapiHandler(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, a.spec)
}

// Spec returns the generated OpenAPI document. It is exported so the golden-contract
// test (SCHEMA-004) can diff the served spec against a checked-in baseline and the
// breaking-change assertions can inspect it without going over HTTP.
func (a *API) Spec() *Document { return a.spec }

// discoveryTriageStatusEnum is every triage status a finding reports (A106
// adds remediated and accepted_risk).
var discoveryTriageStatusEnum = []string{"unmanaged", "investigating", "managed", "dismissed", "remediated", "accepted_risk"}

// approvalCoverSchema is the certificate request decision that stood for a
// signing approval.
func approvalCoverSchema() *Schema {
	return object(map[string]*Schema{
		"issuance_request_id": str(), "decided_by": str(), "decided_at": str(), "single_operator": {Type: "boolean"},
	}, "issuance_request_id", "decided_by", "decided_at")
}
