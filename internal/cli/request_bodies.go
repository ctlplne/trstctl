// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
)

// requestBodiesJSON is the request body of every API operation, from the
// served OpenAPI document. TestRequestBodyCatalogIsCurrent regenerates it with
// -update-request-bodies; a stale copy fails that test.
//
//go:embed request_bodies.gen.json
var requestBodiesJSON []byte

// bodyField is one request body field: its JSON name and type, whether the
// server requires it, its allowed values and the first sentence of its
// description, with one nested level for a referenced object.
type bodyField struct {
	Name        string      `json:"name"`
	Type        string      `json:"type,omitempty"`
	Required    bool        `json:"required,omitempty"`
	Enum        []string    `json:"enum,omitempty"`
	Description string      `json:"description,omitempty"`
	Fields      []bodyField `json:"fields,omitempty"`
}

type requestBody struct {
	Schema string      `json:"schema,omitempty"`
	Fields []bodyField `json:"fields"`
}

var (
	requestBodiesOnce sync.Once
	requestBodies     map[string]requestBody
)

// requestBodyFor returns the documented body of the command's operation.
func requestBodyFor(cmd Command) (requestBody, bool) {
	requestBodiesOnce.Do(func() {
		if err := json.Unmarshal(requestBodiesJSON, &requestBodies); err != nil {
			requestBodies = map[string]requestBody{}
		}
	})
	body, ok := requestBodies[cmd.Method+" "+cmd.Path]
	return body, ok && len(body.Fields) > 0
}

// warnUndocumentedFields names the fields of a request file that the operation does
// not document. The server ignores most of them, so a misspelled field would
// otherwise have no effect and nobody would know.
func warnUndocumentedFields(w io.Writer, cmd Command, body []byte) {
	documented, ok := requestBodyFor(cmd)
	var sent map[string]json.RawMessage
	if !ok || !takesBodyFile(cmd) || json.Unmarshal(body, &sent) != nil {
		return
	}
	for _, field := range documented.Fields {
		delete(sent, field.Name)
	}
	name := strings.Join(cmd.Name, " ")
	for _, unknown := range slices.Sorted(maps.Keys(sent)) {
		_, _ = fmt.Fprintf(w, "warning: %s documents no field %q; check its spelling with trstctl-cli %s --help\n", name, unknown, name)
	}
}

// takesBodyFile reports whether the command reads its request body from -f.
func takesBodyFile(cmd Command) bool {
	switch cmd.Body {
	case bodyFile, bodyOptionalFile, bodyChangeSetFile, bodyApprovalFile, bodyTransition, bodyReasonOrFile:
		return true
	default:
		return false
	}
}

// writeRequestBodyHelp lists the request body fields and a minimal body.
func writeRequestBodyHelp(w io.Writer, cmd Command) {
	if !takesBodyFile(cmd) {
		return
	}
	body, ok := requestBodyFor(cmd)
	if !ok {
		return
	}
	if cmd.Action != "" {
		// This command approves one action; the others belong to its siblings.
		body.Fields = slices.Clone(body.Fields)
		for i, field := range body.Fields {
			if field.Name == "action" {
				body.Fields[i].Enum = []string{cmd.Action}
			}
		}
	}
	if cmd.Body == bodyReasonOrFile {
		_, _ = fmt.Fprintln(w, "\nJSON request body (-f file.json or -f - for standard input):")
	} else {
		_, _ = fmt.Fprintln(w, "\nRequest body (-f file.json or -f - for standard input; JSON or YAML):")
	}
	writeBodyFields(w, body.Schema, body.Fields, "  ")
	_, _ = fmt.Fprintf(w, "\nMinimal request body:\n%s\n", minimalBody(body.Schema, body.Fields))
}

// approvalIDNote says where an approver finds the two values an approval names.
const approvalIDNote = "The refusal that asked for approval names request_id and intent_digest; approval-requests list shows them for every waiting request"

// fieldNotes add guidance a schema cannot carry, keyed by schema and field.
var fieldNotes = map[string]string{
	"DeploymentTargetRequest.config": `Connector settings, described per connector in the deployment connectors guide. A host-agent target uses {"executor":"agent","required_agent_role":"host","required_agent_id":"<agent UUID>","cert_path":"/path/site.crt","key_path":"/path/site.key","verify_address":"127.0.0.1:443","verify_server_name":"site.example"}`,

	"ApprovalRequest.request_id":           approvalIDNote,
	"EphemeralApprovalRequest.request_id":  approvalIDNote,
	"ManagedKeyApprovalRequest.request_id": approvalIDNote,
	"SecretApprovalRequest.request_id":     approvalIDNote,
}

func writeBodyFields(w io.Writer, schema string, fields []bodyField, indent string) {
	for _, field := range fields {
		var traits []string
		if field.Type != "" {
			traits = append(traits, field.Type)
		}
		if field.Required {
			traits = append(traits, "required")
		}
		line := indent + field.Name
		if len(traits) > 0 {
			line += " (" + strings.Join(traits, ", ") + ")"
		}
		if len(field.Enum) > 0 {
			line += ": one of " + strings.Join(field.Enum, ", ")
		}
		if field.Description != "" {
			line += ". " + field.Description
		}
		if note := fieldNotes[schema+"."+field.Name]; note != "" {
			line += ". " + note
		}
		_, _ = fmt.Fprintln(w, line)
		if len(field.Fields) > 0 {
			writeBodyFields(w, field.Type, field.Fields, indent+"  ")
		}
	}
}

// exampleValues are the fields that an example must carry although the schema does not require
// them, because the server needs them when nothing else supplies them.
var exampleValues = map[string]map[string]any{
	"CMDBSyncEnableRequest":                   {"reason": "CHG0040012 - keep approved certificate fields current"},
	"CAIssueLeafRequest":                      {"ttl_seconds": 86400},
	"OwnershipAssignmentRequest":              {"inventory_ids": []any{"<inventory_id>"}},
	"NHIStaleHandoffRequest":                  {"inventory_ids": []any{"<inventory_id>"}},
	"CACeremonyStartRequest":                  {"threshold": 2, "spec": map[string]any{"common_name": "Example Root CA", "ttl_seconds": 315360000, "max_path_len": 1}},
	"BulkRevokeRequest":                       {"identity_ids": []any{"<identity_id UUID>"}},
	"NHIDecommissionRequest":                  {"signals": []any{map[string]any{"type": "owner_left", "owner_id": "<owner_id UUID>"}}},
	"CTLogSubmissionRequest":                  {"logs": []any{"https://ct.example.test/log"}},
	"WorkloadAttesterTrustSourceRequest":      {"root_certs_pem": []any{"<root_certs_pem>"}},
	"BrokerAgentRegistrationRequest":          {"method": "k8s_sat", "scopes": []any{"certs:read"}},
	"BrokerAgentWithdrawRequest":              {"reason": "cessationOfOperation"},
	"BrokerAgentIdentityRequest":              {"scopes": []any{"certs:read"}},
	"DiscoveryFindingResolutionRequest":       {"assignee": "<assignee>"},
	"VerificationAddressConfirmation":         {"address": "site.example.test:443"},
	"NotificationChannelRequest":              {"id": "webhook", "channel_type": "webhook", "endpoint_url": "https://hooks.example.test/trstctl"},
	"EndpointBindingPlanRequest":              {"target_id": "11111111-1111-4111-8111-111111111111"},
	"EndpointBindingRequest":                  {"target_id": "11111111-1111-4111-8111-111111111111"},
	"IssuerMoveRequest":                       {"preview_digest": "<preview_digest>"},
	"IssuerMoveActionRequest":                 {"reason": "<reason>"},
	"ResponseIntegrationDispatchRequest":      {"destinations": []any{map[string]any{"provider": "servicenow", "instance_url": "https://example.service-now.com", "table": "incident", "token_ref": "env:SERVICENOW_TOKEN"}}}, // #nosec G101 -- the name of a variable in a printed example, no credential (CWE-798)
	"FleetReissuanceRequest":                  {"cohorts": []any{map[string]any{"id": "wave-1", "ordinal": 1, "members": []any{map[string]any{"identity_id": "<identity_id UUID>", "agent_id": "<agent_id UUID>", "trust_anchor_path": "/etc/trstctl/anchor.pem"}}}}},
	"SwitchingWaveRequest":                    {"assignments": []any{map[string]any{"row_number": 1, "target_id": "<target_id UUID>"}}, "preview_digest": "<preview_digest>"},
	"NHIReviewCampaignStartRequest":           {"items": []any{map[string]any{"nhi_id": "<nhi_id>", "nhi_kind": "api_token", "resource": "<resource>", "entitlement": "<entitlement>"}}},
	"ProfileRestoreRequest":                   {"expected_active_version": 1},
	"ProviderPermissionsInput":                {"operations": map[string]any{"export": "refuse"}},
	"EdgeReconcileInput":                      {"certificates_pem": []any{"<certificate_pem>"}},
	"FactoryReconcileRequest":                 {"certificates_pem": []any{"<certificate_pem>"}},
	"MigrationAssessRequest":                  {"waves": []any{map[string]any{"id": "wave-1", "ordinal": 1, "members": []any{"<identity_id UUID>"}}}},
	"MigrationRunStartRequest":                {"new_authority_id": "11111111-1111-4111-8111-111111111111", "waves": []any{map[string]any{"id": "wave-1", "ordinal": 1, "members": []any{map[string]any{"identity_id": "<identity_id UUID>", "agent_id": "<agent_id UUID>", "trust_anchor_path": "/etc/trstctl/anchor.pem"}}}}},
	"AgentCertRevocationRequest":              {"all": true, "reason": "<reason>"},
	"AgentRoleGrantRequest":                   {"roles": []any{"network"}},
	"SecretMigrationRequest":                  {"plan_digest": "<plan_digest>", "sources": []any{map[string]any{}}},
	"SecretPromotionRequest":                  {"plan_digest": "<plan_digest>"},
	"DatabaseDecoyCreateRequest":              {"ttl_seconds": 86400},
	"PKISecretRequest":                        {"common_name": "service.example.test"},
	"PAMServiceReconciliationApprovalRequest": {"intent": map[string]any{"expected_version": 1, "plan": map[string]any{}, "probes": []any{}, "provider_binding": "<provider_binding>"}},
	"PAMServiceDependentRotationRequest":      {"intent": map[string]any{"expected_version": 1, "plan": map[string]any{}, "probes": []any{}, "provider_binding": "<provider_binding>"}},
}

// minimalBody is the smallest body the server accepts in shape: every
// required field with a placeholder, required nested fields included.
func minimalBody(schema string, fields []bodyField) string {
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(withExampleValues(schema, minimalObject(fields))); err != nil {
		return "{}"
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func withExampleValues(schema string, body map[string]any) map[string]any {
	maps.Copy(body, exampleValues[schema])
	return body
}

func minimalObject(fields []bodyField) map[string]any {
	out := map[string]any{}
	for _, field := range fields {
		if field.Required {
			out[field.Name] = placeholder(field)
		}
	}
	return out
}

func placeholder(field bodyField) any {
	switch {
	case len(field.Enum) > 0:
		return field.Enum[0]
	case len(field.Fields) > 0:
		return minimalObject(field.Fields)
	case field.Type == "boolean":
		return false
	case strings.HasPrefix(field.Type, "integer") || strings.HasPrefix(field.Type, "number"):
		return 0
	case strings.HasPrefix(field.Type, "array"):
		return []any{}
	case field.Type == "object":
		return map[string]any{}
	case strings.Contains(field.Type, "(uuid)"):
		return "<" + field.Name + " UUID>"
	default:
		return "<" + field.Name + ">"
	}
}

// ExampleBody is the minimal request body that the command's help prints, if it prints one.
func ExampleBody(cmd Command) (string, bool) {
	body, ok := requestBodyFor(cmd)
	if !ok || !takesBodyFile(cmd) {
		return "", false
	}
	fields := body.Fields
	if cmd.Action != "" {
		fields = slices.Clone(fields)
		for i, field := range fields {
			if field.Name == "action" {
				fields[i].Enum = []string{cmd.Action}
			}
		}
	}
	return minimalBody(body.Schema, fields), true
}
