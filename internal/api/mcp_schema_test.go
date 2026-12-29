// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/mcpserver"
)

const mcpSchemaTenant = "11111111-1111-1111-1111-111111111111"

// mcpListing is the answer of GET /api/v1/mcp/tools in a test.
type mcpListing struct {
	mcpToolsResponse
	InputSchemas map[string]map[string]any `json:"input_schemas"`
}

func mcpListTools(t *testing.T, api *API, roles, query string) (mcpListing, int, []byte) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/tools"+query, nil)
	r.Header.Set("X-Tenant-ID", mcpSchemaTenant)
	r.Header.Set("X-Subject", "assistant")
	r.Header.Set("X-Roles", roles)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	var out mcpListing
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("listing is not JSON: %v", err)
		}
	}
	return out, w.Code, w.Body.Bytes()
}

func mcpTestAPI(opts ...Option) *API {
	opts = append([]Option{WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{MCPWriteTools: true})}, opts...)
	return New(nil, nil, nil, opts...)
}

func TestMCPToolsListingWithoutParametersKeepsItsShape(t *testing.T) {
	_, code, body := mcpListTools(t, mcpTestAPI(), "admin", "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"set", "total", "truncated", "input_schemas"} {
		if _, present := raw[key]; present {
			t.Errorf("the unfiltered answer carries %q", key)
		}
	}
	if !strings.Contains(string(raw["descriptions"]), "Arguments:") {
		t.Error("the unfiltered descriptions lost their argument prose")
	}
}

func TestMCPToolsListingFilters(t *testing.T) {
	api := mcpTestAPI()
	all, _, _ := mcpListTools(t, api, "admin", "")

	everyday, code, _ := mcpListTools(t, api, "admin", "?set=everyday")
	if code != http.StatusOK || everyday.Set != "everyday" || len(everyday.Tools) == 0 || len(everyday.Tools) > mcpserver.MaxEverydayTools {
		t.Fatalf("everyday: status %d, set %q, %d tools", code, everyday.Set, len(everyday.Tools))
	}
	for _, name := range everyday.Tools {
		if !mcpserver.IsEveryday(name) || !slices.Contains(all.Tools, name) {
			t.Errorf("everyday listed %q", name)
		}
	}

	named, _, _ := mcpListTools(t, api, "admin", "?names=rest_list_certificates,no_such_tool,%20issue_certificate")
	if !slices.Equal(named.Tools, []string{"issue_certificate", "rest_list_certificates"}) {
		t.Errorf("names = %v", named.Tools)
	}
	if len(named.Descriptions) != 2 || len(named.Impact) != 2 {
		t.Errorf("descriptions %d, impact %d for two tools", len(named.Descriptions), len(named.Impact))
	}

	found, _, _ := mcpListTools(t, api, "admin", "?q=CERTIFICATE%20Expiry")
	if len(found.Tools) == 0 || len(found.Tools) >= len(all.Tools) {
		t.Fatalf("q matched %d of %d", len(found.Tools), len(all.Tools))
	}
	for _, name := range found.Tools {
		text := strings.ToLower(name + " " + found.Descriptions[name])
		if !strings.Contains(text, "certificate") && !strings.Contains(text, "expiry") {
			t.Errorf("%s does not mention either word", name)
		}
	}
	byPath, _, _ := mcpListTools(t, api, "admin", "?q=/api/v1/certificates/health")
	if !slices.Contains(byPath.Tools, "rest_get_certificate_health") {
		t.Errorf("a search by path found %v", byPath.Tools)
	}

	limited, _, _ := mcpListTools(t, api, "admin", "?limit=3")
	if len(limited.Tools) != 3 || limited.Total == nil || *limited.Total != len(all.Tools) || !limited.Truncated {
		t.Errorf("limit: %d tools, total %v, truncated %v", len(limited.Tools), limited.Total, limited.Truncated)
	}
	if len(limited.Descriptions) != 3 {
		t.Errorf("limit left %d descriptions", len(limited.Descriptions))
	}

	for _, bad := range []string{"?limit=0", "?limit=101", "?limit=x", "?set=some", "?schemas=yes", "?q=" + strings.Repeat("a", 201)} {
		if _, code, _ := mcpListTools(t, api, "admin", bad); code != http.StatusBadRequest {
			t.Errorf("%s answered %d", bad, code)
		}
	}
}

func TestMCPToolsListingNeverOffersAToolTheCallerCannotCall(t *testing.T) {
	api := mcpTestAPI()
	reader, _, _ := mcpListTools(t, api, "mcp", "")
	asked, _, _ := mcpListTools(t, api, "mcp", "?schemas=true&names=issue_certificate,rest_list_certificates,rest_create_notification_channel,rest_list_owners")
	for _, name := range asked.Tools {
		if !slices.Contains(reader.Tools, name) {
			t.Errorf("%s was offered to a caller who cannot call it", name)
		}
	}
	for name := range asked.InputSchemas {
		if !slices.Contains(asked.Tools, name) {
			t.Errorf("schema for unlisted %s", name)
		}
	}
	if slices.Contains(asked.Tools, "issue_certificate") || slices.Contains(asked.Tools, "rest_create_notification_channel") {
		t.Error("a read-only caller learned of write tools")
	}
}

// Every schema is closed, names only members of the call request, and offers
// only what the call accepts.
func TestMCPInputSchemasOfTheWholeCatalog(t *testing.T) {
	api := mcpTestAPI()
	listing, code, body := mcpListTools(t, api, "admin", "?schemas=true")
	if code != http.StatusOK || len(listing.Tools) < 100 {
		t.Fatalf("status %d with %d tools", code, len(listing.Tools))
	}
	members := []string{"path_params", "query", "body", "subject", "identity_id", "csr_pem", "reason", "idempotency_key"}
	srv := api.mcpServerFor(authz.Principal{TenantID: mcpSchemaTenant, Subject: "x"}, api.routes())
	for _, name := range listing.Tools {
		schema := listing.InputSchemas[name]
		if schema == nil {
			t.Errorf("%s has no schema", name)
			continue
		}
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s: schema is not a closed object", name)
		}
		props, _ := schema["properties"].(map[string]any)
		for member := range props {
			if !slices.Contains(members, member) {
				t.Errorf("%s offers %q", name, member)
			}
		}
		if req, _ := schema["required"].([]any); len(req) > 0 {
			for _, r := range req {
				if _, ok := props[r.(string)]; !ok {
					t.Errorf("%s requires %v, which it does not define", name, r)
				}
			}
		}
		impact, _ := srv.Impact(name)
		if _, has := props["idempotency_key"]; has != (impact != mcpserver.Read) {
			t.Errorf("%s: idempotency_key = %v for impact %q", name, has, impact)
		}
		view, restricted := mcpInventoryViews[name]
		if !restricted {
			continue
		}
		if q, ok := props["query"].(map[string]any); ok {
			for key := range q["properties"].(map[string]any) {
				if !slices.Contains(view.keys, key) {
					t.Errorf("%s offers query.%s, which its view refuses", name, key)
				}
			}
		}
		if _, ok := props["body"]; ok && view.validateBody == nil && !view.draft {
			t.Errorf("%s offers a body, which its view refuses", name)
		}
	}
	if len(body) < 1000 {
		t.Error("answer is suspiciously small")
	}
}

func TestMCPInputSchemaShapes(t *testing.T) {
	api := mcpTestAPI()
	listing, _, _ := mcpListTools(t, api, "admin", "?schemas=true&names=issue_certificate,rotate_certificate,get_blast_radius,query_credentials,rest_get_certificate,rest_list_certificates,crypto_inventory,rest_create_notification_channel,rest_search_audit")
	crypto := api.mcpInputSchema(api.mcpServerFor(authz.Principal{TenantID: mcpSchemaTenant, Subject: "x"}, api.routes()), "crypto_inventory", mcpRoutesByOperation(api))
	pick := func(tool string, path ...string) any {
		t.Helper()
		var v any = listing.InputSchemas[tool]
		for _, p := range path {
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("%s: no %v", tool, path)
			}
			v = m[p]
		}
		return v
	}
	keys := func(v any) []string {
		m, _ := v.(map[string]any)
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	if got := keys(pick("issue_certificate", "properties")); !slices.Equal(got, []string{"csr_pem", "idempotency_key", "identity_id", "reason"}) {
		t.Errorf("issue_certificate takes %v", got)
	}
	if got := keys(pick("rotate_certificate", "properties")); !slices.Equal(got, []string{"idempotency_key", "identity_id", "reason"}) {
		t.Errorf("rotate_certificate takes %v", got)
	}
	if got := keys(pick("get_blast_radius", "properties")); !slices.Equal(got, []string{"subject"}) {
		t.Errorf("get_blast_radius takes %v", got)
	}
	if got := keys(pick("query_credentials", "properties", "query", "properties")); !slices.Equal(got, []string{"cursor", "filter", "kind", "limit", "q"}) {
		t.Errorf("query_credentials takes %v", got)
	}
	if got := keys(pick("rest_get_certificate", "properties")); !slices.Equal(got, []string{"path_params", "query"}) {
		t.Errorf("rest_get_certificate takes %v", got)
	}
	if got := keys(crypto["properties"]); !slices.Equal(got, []string{"query", "subject"}) {
		t.Errorf("crypto_inventory takes %v", got)
	}
	if got := fmt.Sprint(pick("rest_get_certificate", "required")); got != "[path_params]" {
		t.Errorf("rest_get_certificate requires %s", got)
	}
	body, _ := pick("rest_create_notification_channel", "properties", "body").(map[string]any)
	if body == nil || body["properties"] == nil {
		t.Errorf("a write tool lost its typed body: %v", body)
	}
	if pick("rest_search_audit", "properties", "query", "properties", "limit") == nil {
		t.Error("rest_search_audit lost query.limit")
	}
}

func TestMCPSchemaBuilderBoundsDepthSizeAndCycles(t *testing.T) {
	leaf := &Schema{Type: "object", Properties: map[string]*Schema{"x": {Type: "string"}}}
	components := map[string]*Schema{
		"Loop": {Type: "object", Properties: map[string]*Schema{"next": {Ref: "#/components/schemas/Loop"}, "name": {Type: "string"}}},
		"Deep": {Type: "object", Properties: map[string]*Schema{"a": {Type: "object", Properties: map[string]*Schema{"b": {Type: "object", Properties: map[string]*Schema{
			"c": {Type: "object", Properties: map[string]*Schema{"d": {Type: "object", Properties: map[string]*Schema{"e": leaf}}}}}}}}}},
	}
	b := &mcpSchemaBuilder{components: components, budget: mcpSchemaMaxNodes}
	loop := b.convert(&Schema{Ref: "#/components/schemas/Loop"}, 0, nil)
	next := loop["properties"].(map[string]any)["next"].(map[string]any)
	if next["type"] != "object" || !strings.Contains(next["description"].(string), "Loop") || strings.Contains(string(mustRawJSON(next)), "properties") {
		t.Errorf("cycle = %v", next)
	}
	b = &mcpSchemaBuilder{components: components, budget: mcpSchemaMaxNodes}
	if raw := string(mustRawJSON(b.convert(&Schema{Ref: "#/components/schemas/Deep"}, 0, nil))); !strings.Contains(raw, "GET /api/v1/openapi.json") {
		t.Errorf("deep schema was not cut: %s", raw)
	}
	wide := &Schema{Type: "object", Properties: map[string]*Schema{}}
	for i := range 300 {
		wide.Properties[fmt.Sprintf("f%03d", i)] = leaf
	}
	b = &mcpSchemaBuilder{components: components, budget: mcpSchemaMaxNodes}
	if raw := b.convert(wide, 0, nil); len(mustRawJSON(raw)) > 40_000 {
		t.Errorf("a wide schema produced %d bytes", len(mustRawJSON(raw)))
	}
	if b.budget > 0 {
		t.Error("the node budget was not used")
	}
}

// The everyday set names real tools and fits the limit of common clients.
func TestMCPEverydaySetNamesRealTools(t *testing.T) {
	api := mcpTestAPI()
	srv := mcpserver.New("", nil, nil, nil, nil, "", api.mcpToolOptions(api.routes())...)
	known := srv.Tools()
	names := mcpserver.EverydayTools()
	if len(names) > mcpserver.MaxEverydayTools {
		t.Errorf("%d everyday tools, at most %d", len(names), mcpserver.MaxEverydayTools)
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !slices.Contains(known, name) {
			t.Errorf("everyday tool %q is no longer a tool", name)
		}
		if seen[name] {
			t.Errorf("everyday tool %q is listed twice", name)
		}
		seen[name] = true
	}
}

// A model reads the default listing, so its size is part of the contract.
func TestMCPEverydayListingWithSchemasStaysSmall(t *testing.T) {
	_, code, body := mcpListTools(t, mcpTestAPI(), "admin", "?set=everyday&schemas=true")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if len(body) > 120_000 {
		t.Errorf("the everyday listing with schemas is %d bytes", len(body))
	}
	t.Logf("everyday listing with schemas: %d bytes", len(body))
}

// readOnlyAssistantScopes derives the permissions a token needs to list every
// everyday read tool: the route's permission, the permissions the route also
// checks for the whole tenant, and those of the native tools.
func readOnlyAssistantScopes(t *testing.T, api *API) (scopes, approverOnly []string) {
	t.Helper()
	srv := mcpserver.New("", nil, nil, nil, nil, "", api.mcpToolOptions(api.routes())...)
	byOperation := map[string]route{}
	for _, rt := range api.routes() {
		byOperation[rt.opID] = rt
	}
	set := map[string]bool{}
	for _, name := range mcpserver.EverydayTools() {
		if impact, _ := srv.Impact(name); impact != mcpserver.Read {
			continue
		}
		perms := mcpNativePermissions(name)
		if tool, ok := srv.RESTTool(name); ok {
			rt := byOperation[tool.OperationID]
			perms = []authz.Permission{rt.perm}
			for _, extra := range rt.alsoRequires {
				if extra.tenantRequired {
					perms = append(perms, extra.Permission)
				}
			}
		}
		if name == "query_credentials" {
			perms = mcpNativePermissions(name)
		}
		if slices.ContainsFunc(perms, func(p authz.Permission) bool { return authz.IsComputed(p) || p == authz.CertsIssue }) {
			approverOnly = append(approverOnly, name)
			continue
		}
		for _, p := range perms {
			set[string(p)] = true
		}
	}
	for s := range set {
		scopes = append(scopes, s)
	}
	slices.Sort(scopes)
	slices.Sort(approverOnly)
	return scopes, approverOnly
}

func TestMCPReadOnlyAssistantScopesListTheEverydayReadTools(t *testing.T) {
	scopes, approverOnly := readOnlyAssistantScopes(t, mcpTestAPI())
	if len(scopes) == 0 {
		t.Fatal("no scopes derived")
	}
	if want := []string{"rest_list_approval_requests", "rest_list_identity_application_approvals"}; !slices.Equal(approverOnly, want) {
		t.Errorf("tools that need the right to approve: %v, want %v", approverOnly, want)
	}
	perms := make([]authz.Permission, len(scopes))
	for i, s := range scopes {
		perms[i] = authz.Permission(s)
		if strings.HasSuffix(s, ":write") || strings.HasSuffix(s, ":issue") || s == string(authz.Wildcard) {
			t.Errorf("scope %q is not read-only", s)
		}
	}
	api := mcpTestAPI(WithRoles(authz.Role{Name: "assistant-reader", Permissions: perms}))
	admin, _, _ := mcpListTools(t, api, "admin", "?set=everyday")
	reader, _, _ := mcpListTools(t, api, "assistant-reader", "?set=everyday")
	srv := mcpserver.New("", nil, nil, nil, nil, "", api.mcpToolOptions(api.routes())...)
	for _, name := range admin.Tools {
		if impact, _ := srv.Impact(name); impact == mcpserver.Read && !slices.Contains(approverOnly, name) && !slices.Contains(reader.Tools, name) {
			t.Errorf("the documented scopes do not list %s", name)
		}
	}
	for _, name := range reader.Tools {
		if impact, _ := srv.Impact(name); impact != mcpserver.Read {
			t.Errorf("the read-only scopes list the change tool %s", name)
		}
	}
	if len(reader.Tools) < 20 {
		t.Errorf("only %d tools for the read-only assistant", len(reader.Tools))
	}

	doc, err := os.ReadFile("../../docs/guides/connect-an-assistant.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range scopes {
		if !strings.Contains(string(doc), "`"+scope+"`") {
			t.Errorf("docs/guides/connect-an-assistant.md does not list the scope %s", scope)
		}
	}
	t.Logf("scopes: %s", strings.Join(scopes, ","))
}

func mcpRoutesByOperation(api *API) map[string]route {
	out := map[string]route{}
	for _, rt := range api.routes() {
		out[rt.opID] = rt
	}
	return out
}
