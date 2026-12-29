// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var updateRequestBodies = flag.Bool("update-request-bodies", false, "rewrite request_bodies.gen.json from the OpenAPI document")

// generateRequestBodies builds the catalog from the served OpenAPI document:
// every JSON request body, its fields, one nested level of referenced objects
// and the first sentence of each description.
func generateRequestBodies(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../clients/sdk/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	sentence := regexp.MustCompile(`^(.+?[.!?])(\s|$)`)
	firstSentence := func(text string) string {
		text = strings.Join(strings.Fields(text), " ")
		if m := sentence.FindStringSubmatch(text); m != nil {
			text = m[1]
		}
		if r := []rune(text); len(r) > 160 {
			text = strings.TrimRight(string(r[:159]), " ") + "…"
		}
		return strings.TrimSuffix(text, ".")
	}
	refName := func(ref string) string { return ref[strings.LastIndex(ref, "/")+1:] }
	var fields func(schema map[string]any, depth int) []bodyField
	fields = func(schema map[string]any, depth int) []bodyField {
		required := map[string]bool{}
		if list, ok := schema["required"].([]any); ok {
			for _, name := range list {
				required[name.(string)] = true
			}
		}
		props, _ := schema["properties"].(map[string]any)
		names := make([]string, 0, len(props))
		for name := range props {
			names = append(names, name)
		}
		sort.Strings(names)
		out := make([]bodyField, 0, len(names))
		for _, name := range names {
			prop, _ := props[name].(map[string]any)
			field := bodyField{Name: name, Required: required[name]}
			if ref, ok := prop["$ref"].(string); ok {
				field.Type = refName(ref)
				if nested, ok := doc.Components.Schemas[field.Type]; ok && depth == 0 {
					field.Fields = fields(nested, 1)
				}
			} else {
				switch kind := prop["type"].(type) {
				case string:
					field.Type = kind
				case []any:
					var kinds []string
					for _, k := range kind {
						if k != "null" {
							kinds = append(kinds, k.(string))
						}
					}
					field.Type = strings.Join(kinds, "/")
				}
				if field.Type == "array" {
					items, _ := prop["items"].(map[string]any)
					item, _ := items["type"].(string)
					if ref, ok := items["$ref"].(string); ok {
						item = refName(ref)
					}
					if item == "" {
						item = "item"
					}
					field.Type = "array of " + item
				}
				if format, ok := prop["format"].(string); ok && field.Type != "" {
					field.Type += " (" + format + ")"
				}
			}
			if values, ok := prop["enum"].([]any); ok {
				for _, v := range values {
					field.Enum = append(field.Enum, strings.TrimSpace(strings.Trim(string(mustJSON(t, v)), `"`)))
				}
			}
			if text, ok := prop["description"].(string); ok && text != "" {
				field.Description = firstSentence(text)
			}
			out = append(out, field)
		}
		return out
	}
	catalog := map[string]requestBody{}
	for path, ops := range doc.Paths {
		for method, rawOp := range ops {
			var op struct {
				RequestBody struct {
					Content map[string]struct {
						Schema map[string]any `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			}
			if json.Unmarshal(rawOp, &op) != nil {
				continue
			}
			content, ok := op.RequestBody.Content["application/json"]
			if !ok || content.Schema == nil {
				continue
			}
			schema, name := content.Schema, ""
			if ref, ok := schema["$ref"].(string); ok {
				name = refName(ref)
				schema = doc.Components.Schemas[name]
			}
			if body := fields(schema, 0); len(body) > 0 {
				catalog[strings.ToUpper(method)+" "+path] = requestBody{Schema: name, Fields: body}
			}
		}
	}
	encoded, err := json.MarshalIndent(catalog, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return append(encoded, '\n')
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The embedded catalog matches the served OpenAPI document. Regenerate with:
// go test ./internal/cli -run TestRequestBodyCatalogIsCurrent -update-request-bodies
func TestRequestBodyCatalogIsCurrent(t *testing.T) {
	want := generateRequestBodies(t)
	if *updateRequestBodies {
		if err := os.WriteFile("request_bodies.gen.json", want, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(requestBodiesJSON, want) {
		t.Fatal("request_bodies.gen.json is stale; run go test ./internal/cli -run TestRequestBodyCatalogIsCurrent -update-request-bodies")
	}
}

// Every command that reads its body from -f and whose operation documents one
// shows the fields; the commands a first evaluation needed show the required
// fields and a minimal body that parses.
func TestCommandHelpShowsTheRequestBody(t *testing.T) {
	commands := map[string]Command{}
	for _, cmd := range Commands() {
		commands[strings.Join(cmd.Name, " ")] = cmd
	}
	for name, want := range map[string][]string{
		"connector target create":            {"name (string, required)", "connector (string, required)", "config (object). Connector settings", `"required_agent_id":"<agent UUID>"`, `"connector": "<connector>"`},
		"lifecycle endpoint-bindings create": {"owner_id (string (uuid), required)", "identity_name (string, required)", "issuer (EndpointIssuer, required)", "preview_fingerprint (string, required)", "replace_identity_id (string (uuid))"},
		"owners create":                      {"kind (string, required): one of user, team, workload, service, vendor", `"kind": "user"`},
		"secrets approvals approve":          {"action (string, required): one of rotate, recover, delete, undelete", "request_id (string (uuid), required). The refusal", `"intent_digest": "<intent_digest>"`},
		"identities approve revoke":          {"action (string, required): one of revoke\n", `"action": "revoke"`},
		"identities transition":              {"to (string, required): one of issued", "subject_csr_pem (string)"},
	} {
		cmd, ok := commands[name]
		if !ok {
			t.Fatalf("no command %q", name)
		}
		var help bytes.Buffer
		writeRequestBodyHelp(&help, cmd)
		text := help.String()
		for _, part := range want {
			if !strings.Contains(text, part) {
				t.Errorf("%s help lacks %q:\n%s", name, part, text)
			}
		}
		example := text[strings.Index(text, "Minimal request body:\n")+len("Minimal request body:\n"):]
		var body map[string]any
		if err := json.Unmarshal([]byte(example), &body); err != nil {
			t.Errorf("%s minimal body does not parse: %v\n%s", name, err, example)
		}
	}
	documented := 0
	for _, cmd := range Commands() {
		if takesBodyFile(cmd) {
			if _, ok := requestBodyFor(cmd); ok {
				documented++
			}
		}
	}
	if documented < 300 {
		t.Fatalf("only %d -f commands document their body", documented)
	}
}

// A misspelled field reaches a server that ignores it, so the command says so. The
// fields it documents, and bodies of commands without a documented one, pass quietly.
func TestUndocumentedRequestFieldsAreNamed(t *testing.T) {
	commands := map[string]Command{}
	for _, cmd := range Commands() {
		commands[strings.Join(cmd.Name, " ")] = cmd
	}
	var out bytes.Buffer
	warnUndocumentedFields(&out, commands["owners create"], []byte(`{"kind":"team","name":"payments","application_name":"shop","environment":"test"}`))
	if got := out.String(); strings.Count(got, "warning:") != 1 || !strings.Contains(got, `owners create documents no field "application_name"`) {
		t.Fatalf("warnings = %q", got)
	}
	out.Reset()
	warnUndocumentedFields(&out, commands["owners create"], []byte(`{"kind":"team","name":"payments","application_id":"shop"}`))
	warnUndocumentedFields(&out, commands["owners list"], []byte(`{"anything":1}`))
	warnUndocumentedFields(&out, commands["owners create"], nil)
	if out.Len() != 0 {
		t.Fatalf("documented fields were named: %q", out.String())
	}
}

// A command whose operation takes a request body must either send one or say
// how: every such command reads it from a file, a flag or an argument.
func TestEveryCommandWithABodyOperationSendsOne(t *testing.T) {
	var catalog map[string]requestBody
	if err := json.Unmarshal(requestBodiesJSON, &catalog); err != nil {
		t.Fatal(err)
	}
	// These commands build their body themselves: --single-operator marks an
	// approval, and the others have their own argument handling and help.
	ownBody := map[string]bool{"switching import preview": true, "switching import apply": true, "secrets scans move": true}
	for _, cmd := range Commands() {
		if cmd.SingleOperator || ownBody[strings.Join(cmd.Name, " ")] {
			continue
		}
		if _, ok := catalog[cmd.Method+" "+cmd.Path]; ok && cmd.Body == bodyNone {
			t.Errorf("%s: %s %s takes a request body, but the command sends none", strings.Join(cmd.Name, " "), cmd.Method, cmd.Path)
		}
	}
}

// Closing a warning from the command line sends the reviewed replacement.
func TestNotificationsResolveSendsItsFile(t *testing.T) {
	var cmd Command
	for _, c := range Commands() {
		if strings.Join(c.Name, " ") == "notifications resolve" {
			cmd = c
		}
	}
	want := `{"identity_id":"i","successor_id":"s","review_id":"r","expected_fingerprint":"f"}`
	path, _, body, _, err := buildRequest(cmd, []string{"7", "-f", "-"}, strings.NewReader(want))
	if err != nil || string(body) != want || path != "/api/v1/notifications/7/resolve" {
		t.Fatalf("path %q body %q err %v", path, body, err)
	}
	var help bytes.Buffer
	writeRequestBodyHelp(&help, cmd)
	if !strings.Contains(help.String(), "expected_fingerprint (string, required)") {
		t.Fatalf("help lists no fields:\n%s", help.String())
	}
}
