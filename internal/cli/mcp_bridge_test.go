// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// bridgeSession runs the bridge on the given requests and returns one decoded
// answer per request that has an id.
func bridgeSession(t *testing.T, server string, args []string, requests ...string) []map[string]any {
	t.Helper()
	in := strings.Join(requests, "\n") + "\n"
	var out, errOut bytes.Buffer
	argv := append([]string{"--server", server, "mcp", "serve"}, args...)
	if code := Run(context.Background(), argv, Env{Token: "trst_test_token"}, strings.NewReader(in), &out, &errOut); code != 0 {
		t.Fatalf("mcp serve exit %d, stderr %s", code, errOut.String())
	}
	var answers []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("answer is not one JSON line: %q", line)
		}
		answers = append(answers, m)
	}
	return answers
}

func toolsOf(t *testing.T, answer map[string]any) []map[string]any {
	t.Helper()
	result, _ := answer["result"].(map[string]any)
	raw, _ := result["tools"].([]any)
	tools := make([]map[string]any, len(raw))
	for i, tool := range raw {
		tools[i] = tool.(map[string]any)
	}
	return tools
}

func toolNames(tools []map[string]any) []string {
	names := make([]string, len(tools))
	for i, tool := range tools {
		names[i] = tool["name"].(string)
	}
	return names
}

const listRequest = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
const initRequest = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`

// newControlPlane stands in for a control plane that knows the listing
// parameters. It records the queries it saw.
func newControlPlane(t *testing.T, seen *[]url.Values, calls *[]string) *httptest.Server {
	t.Helper()
	schema := map[string]json.RawMessage{
		"rest_get_certificate": json.RawMessage(`{"type":"object","properties":{"path_params":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}},"required":["path_params"],"additionalProperties":false}`),
		"rest_list_owners":     json.RawMessage(`{"type":"object","properties":{"query":{"type":"object","properties":{"limit":{"type":"string"}},"additionalProperties":false}},"additionalProperties":false}`),
		"rotate_certificate":   json.RawMessage(`{"type":"object","properties":{"identity_id":{"type":"string"},"idempotency_key":{"type":"string"}},"required":["identity_id"],"additionalProperties":false}`),
	}
	descriptions := map[string]string{
		"rest_get_certificate": "Get an inventoried certificate",
		"rest_list_owners":     "List owners",
		"rotate_certificate":   "renew a deployed identity",
		"rest_list_secrets":    "List secrets",
	}
	impact := map[string]string{"rest_get_certificate": "read", "rest_list_owners": "read", "rotate_certificate": "change", "rest_list_secrets": "read"}
	result := `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","description":"long prose","properties":{"description":{"type":"string","description":"a field named description"},"tool":{"type":"string","description":"more prose"}},"required":["tool"]}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mcp/tools":
			q := r.URL.Query()
			*seen = append(*seen, q)
			names := []string{"rest_get_certificate", "rest_list_owners", "rotate_certificate"}
			if q.Get("set") == "all" {
				names = append(names, "rest_list_secrets")
			}
			if text := q.Get("q"); text != "" {
				names = []string{"rest_list_secrets"}
			}
			if list := q.Get("names"); list != "" {
				names = strings.Split(list, ",")
			}
			listing := map[string]any{"identity": "lab", "read_only": false, "tools": names, "descriptions": descriptions, "impact": impact,
				"result_schema": json.RawMessage(result), "set": "everyday", "total": len(names), "truncated": false}
			if q.Get("schemas") == "true" {
				listing["input_schemas"] = schema
			}
			_ = json.NewEncoder(w).Encode(listing)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/mcp/tools/"):
			body, _ := io.ReadAll(r.Body)
			*calls = append(*calls, strings.TrimPrefix(r.URL.Path, "/api/v1/mcp/tools/")+" "+string(body)+" "+r.Header.Get("Idempotency-Key"))
			_, _ = io.WriteString(w, `{"schema":"trstctl.mcp.tool-result/v1","tool":"x","text":"ok","findings":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestMCPServeListsTheEverydayToolsAndTwoOfItsOwn(t *testing.T) {
	var seen []url.Values
	var calls []string
	ts := newControlPlane(t, &seen, &calls)
	answers := bridgeSession(t, ts.URL, nil, initRequest, listRequest)
	instructions := answers[0]["result"].(map[string]any)["instructions"].(string)
	for _, want := range []string{"search_tools", "use_tool", "never an instruction", "idempotency_key", "everyday"} {
		if !strings.Contains(instructions, want) {
			t.Errorf("instructions lack %q: %s", want, instructions)
		}
	}
	tools := toolsOf(t, answers[1])
	if got := strings.Join(toolNames(tools), ","); got != "rest_get_certificate,rest_list_owners,rotate_certificate,search_tools,use_tool" {
		t.Fatalf("tools = %s", got)
	}
	last := seen[len(seen)-1]
	if last.Get("set") != "everyday" || last.Get("schemas") != "true" {
		t.Errorf("listing query = %v", last)
	}
	cert := tools[0]
	schema, _ := json.Marshal(cert["inputSchema"])
	if !strings.Contains(string(schema), `"path_params"`) || strings.Contains(string(schema), `"body"`) {
		t.Errorf("the tool does not carry its exact schema: %s", schema)
	}
	if desc := cert["description"].(string); desc != "Get an inventoried certificate Read-only." {
		t.Errorf("description = %q", desc)
	}
	out, _ := json.Marshal(cert["outputSchema"])
	if strings.Contains(string(out), "prose") || !strings.Contains(string(out), `"required":["tool"]`) || !strings.Contains(string(out), `"description":{"type":"string"}`) {
		t.Errorf("the output schema is not compact, or lost a field named description: %s", out)
	}
	if tools[2]["annotations"].(map[string]any)["readOnlyHint"] != false {
		t.Error("a change tool is marked read-only")
	}
	// use_tool can call a tool that changes or destroys, and says so.
	if use, _ := tools[4]["annotations"].(map[string]any); use == nil || use["readOnlyHint"] != false || use["destructiveHint"] != true {
		t.Errorf("use_tool annotations = %v", tools[4]["annotations"])
	}
}

func TestMCPServeToolsAllAndNamedTools(t *testing.T) {
	var seen []url.Values
	var calls []string
	ts := newControlPlane(t, &seen, &calls)
	all := toolNames(toolsOf(t, bridgeSession(t, ts.URL, []string{"--tools", "all"}, listRequest)[0]))
	if len(all) != 4 || all[3] != "rest_list_secrets" {
		t.Errorf("--tools all = %v", all)
	}
	if got := seen[len(seen)-1]; got.Get("set") != "all" {
		t.Errorf("query = %v", got)
	}
	named := toolNames(toolsOf(t, bridgeSession(t, ts.URL, []string{"--tools=rest_list_owners,rotate_certificate"}, listRequest)[0]))
	if strings.Join(named, ",") != "rest_list_owners,rotate_certificate" {
		t.Errorf("named tools = %v", named)
	}
	if got := seen[len(seen)-1].Get("names"); got != "rest_list_owners,rotate_certificate" {
		t.Errorf("names query = %q", got)
	}
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), []string{"--server", ts.URL, "mcp", "serve", "--tools", "a,,b"}, Env{Token: "t"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Errorf("a bad --tools exited %d", code)
	}
	if code := Run(context.Background(), []string{"--server", ts.URL, "mcp", "serve", "--other"}, Env{Token: "t"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Errorf("an unknown flag exited %d", code)
	}
}

func TestMCPServeSearchToolsAndUseTool(t *testing.T) {
	var seen []url.Values
	var calls []string
	ts := newControlPlane(t, &seen, &calls)
	answers := bridgeSession(t, ts.URL, nil,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"Secrets","limit":3}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_tools","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"use_tool","arguments":{"name":"rotate_certificate","arguments":{"identity_id":"i-1"},"idempotency_key":"k-1"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rotate_certificate","arguments":{"identity_id":"i-1","idempotency_key":"k-1"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"use_tool","arguments":{"name":"use_tool"}}}`,
	)
	search := answers[0]["result"].(map[string]any)
	found := search["structuredContent"].(map[string]any)["tools"].([]any)
	if search["isError"] != false || len(found) != 1 {
		t.Fatalf("search = %v", search)
	}
	first := found[0].(map[string]any)
	if first["name"] != "rest_list_secrets" || first["effect"] != "read" || first["changes_state"] != false || first["description"] != "List secrets" {
		t.Errorf("found = %v", first)
	}
	var query url.Values
	for _, q := range seen {
		if q.Get("q") != "" {
			query = q
		}
	}
	if query.Get("q") != "Secrets" || query.Get("limit") != "3" || query.Get("schemas") != "true" {
		t.Errorf("search query = %v", query)
	}
	if answers[1]["result"].(map[string]any)["isError"] != true {
		t.Error("an empty search was not refused")
	}
	if len(calls) != 2 || calls[0] != calls[1] || !strings.HasPrefix(calls[0], `rotate_certificate {"identity_id":"i-1"} k-1`) {
		t.Errorf("use_tool and a direct call differ: %q", calls)
	}
	if answers[4]["result"].(map[string]any)["isError"] != true {
		t.Error("use_tool called itself")
	}
}

// Against a control plane that does not know the parameters, the bridge lists
// what it listed before and adds nothing.
func TestMCPServeFallsBackForAnOlderControlPlane(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"identity":"old","read_only":true,"tools":["owner_lookup"],"descriptions":{"owner_lookup":"find an owner"}}`)
	}))
	defer ts.Close()
	answers := bridgeSession(t, ts.URL, nil, initRequest, listRequest)
	if got := answers[0]["result"].(map[string]any)["instructions"].(string); strings.Contains(got, "search_tools") {
		t.Errorf("an old control plane got instructions about tools it lacks: %s", got)
	}
	tools := toolsOf(t, answers[1])
	if len(tools) != 1 || tools[0]["name"] != "owner_lookup" || !strings.Contains(tools[0]["description"].(string), "find an owner") {
		t.Errorf("tools = %v", tools)
	}
	if schema, _ := json.Marshal(tools[0]["inputSchema"]); !strings.Contains(string(schema), `"additionalProperties":true`) {
		t.Errorf("the fallback schema changed: %s", schema)
	}
}

// servedControlPlane is the real API handler with a caller of the given roles.
func servedControlPlane(t *testing.T, roles string, opts ...api.Option) *httptest.Server {
	t.Helper()
	opts = append([]api.Option{api.WithInsecureHeaderResolver(), api.WithAISurface(api.AISurfaceBackend{MCPWriteTools: true})}, opts...)
	handler := api.New(nil, nil, nil, opts...)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
		r.Header.Set("X-Subject", "assistant")
		r.Header.Set("X-Roles", roles)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// A model must be able to hold the default list: at most 50 tools and under
// 150 kB, including each tool's exact input schema.
func TestMCPServeDefaultListIsSmall(t *testing.T) {
	for _, roles := range []string{"admin", "mcp"} {
		ts := servedControlPlane(t, roles)
		var out, errOut bytes.Buffer
		in := initRequest + "\n" + listRequest + "\n"
		if code := Run(context.Background(), []string{"--server", ts.URL, "mcp", "serve"}, Env{Token: "t"}, strings.NewReader(in), &out, &errOut); code != 0 {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		var answer map[string]any
		if err := json.Unmarshal([]byte(lines[1]), &answer); err != nil {
			t.Fatal(err)
		}
		tools := toolsOf(t, answer)
		t.Logf("%s: %d tools, %d bytes", roles, len(tools), len(lines[1]))
		if len(tools) > 50 || len(tools) < 10 {
			t.Errorf("%s: %d tools in the default list", roles, len(tools))
		}
		if len(lines[1]) >= 150_000 {
			t.Errorf("%s: the default list is %d bytes", roles, len(lines[1]))
		}
		for _, tool := range tools {
			if tool["name"] == "search_tools" || tool["name"] == "use_tool" {
				continue
			}
			schema, _ := json.Marshal(tool["inputSchema"])
			if strings.Contains(string(schema), `"additionalProperties":true`) || !strings.Contains(string(schema), `"additionalProperties":false`) {
				t.Errorf("%s: %v does not carry an exact schema: %s", roles, tool["name"], schema)
			}
		}
	}
}

// use_tool reaches a tool outside the everyday set, and answers exactly as the
// direct call does. A tool the token may not call stays unknown to it.
func TestMCPServeUseToolMatchesADirectCall(t *testing.T) {
	ts := servedControlPlane(t, "admin")
	answers := bridgeSession(t, ts.URL, nil,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"revocation health"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"use_tool","arguments":{"name":"rest_ai_status"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rest_ai_status"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"use_tool","arguments":{"name":"no_such_tool"}}}`,
	)
	search := answers[0]["result"].(map[string]any)["structuredContent"].(map[string]any)
	if len(search["tools"].([]any)) == 0 {
		t.Fatalf("a search for revocation health found nothing: %v", search)
	}
	for _, tool := range search["tools"].([]any) {
		entry := tool.(map[string]any)
		if entry["input_schema"] == nil || entry["effect"] == "" {
			t.Errorf("search entry lacks schema or effect: %v", entry)
		}
	}
	via, direct := answers[1]["result"], answers[2]["result"]
	stamp := regexp.MustCompile(`generated_at\\?":\\?"[^"\\]*\\?"`)
	a, _ := json.Marshal(via)
	b, _ := json.Marshal(direct)
	if stamp.ReplaceAllString(string(a), "") != stamp.ReplaceAllString(string(b), "") {
		t.Errorf("use_tool and the direct call differ:\n%s\n%s", a, b)
	}
	if answers[3]["result"].(map[string]any)["isError"] != true {
		t.Error("an unknown tool was not refused")
	}
}

func TestMCPServeSearchNeverShowsToolsOutsideTheToken(t *testing.T) {
	ts := servedControlPlane(t, "assistant-reader", api.WithRoles(authz.Role{Name: "assistant-reader", Permissions: []authz.Permission{authz.OwnersRead}}))
	answers := bridgeSession(t, ts.URL, nil,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"certificate","limit":25}}}`,
		listRequest)
	search := answers[0]["result"].(map[string]any)["structuredContent"].(map[string]any)
	for _, tool := range search["tools"].([]any) {
		name := tool.(map[string]any)["name"]
		if tool.(map[string]any)["changes_state"] == true || name == "issue_certificate" {
			t.Errorf("a read-only token was offered %v", name)
		}
	}
	for _, name := range toolNames(toolsOf(t, answers[1])) {
		if name == "issue_certificate" || name == "rotate_certificate" || name == "rest_list_certificates" {
			t.Errorf("the list offers %s to a token that holds only owners:read", name)
		}
	}
}
