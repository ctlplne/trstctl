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
	case bodyFile, bodyOptionalFile, bodyChangeSetFile, bodyApprovalFile, bodyTransition:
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
	_, _ = fmt.Fprintln(w, "\nRequest body (-f file.json or -f - for standard input; JSON or YAML):")
	writeBodyFields(w, body.Schema, body.Fields, "  ")
	_, _ = fmt.Fprintf(w, "\nMinimal request body:\n%s\n", minimalBody(body.Fields))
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

// minimalBody is the smallest body the server accepts in shape: every
// required field with a placeholder, required nested fields included.
func minimalBody(fields []bodyField) string {
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(minimalObject(fields)); err != nil {
		return "{}"
	}
	return strings.TrimSuffix(out.String(), "\n")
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
	case field.Type == "integer" || field.Type == "number":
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
