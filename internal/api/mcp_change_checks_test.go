// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

// principalHolding is a caller of the test tenant that holds exactly the
// permissions given.
func principalHolding(perms ...authz.Permission) authz.Principal {
	return authz.Principal{
		TenantID: mcpSchemaTenant, Subject: "assistant",
		Grants: []authz.Grant{{Role: authz.Role{Name: "test", Permissions: perms}, Scope: authz.Scope{TenantID: mcpSchemaTenant}}},
	}
}

func routeOf(t *testing.T, a *API, operation string) route {
	t.Helper()
	for _, rt := range a.routes() {
		if rt.opID == operation {
			return rt
		}
	}
	t.Fatalf("no route %s", operation)
	return route{}
}

// preflight runs the check that precedes a proposal, as a call of principal.
func preflight(t *testing.T, a *API, p authz.Principal, operation string, pathID string, body any) *httptest.ResponseRecorder {
	t.Helper()
	rt := routeOf(t, a, operation)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	path := strings.ReplaceAll(rt.path, "{id}", pathID)
	req := httptest.NewRequest(rt.method, path, strings.NewReader(string(raw)))
	if strings.Contains(rt.path, "{id}") {
		req.SetPathValue("id", pathID)
	}
	req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, p))
	rec := httptest.NewRecorder()
	if ok := a.preflightMCPChange(rec, req, rt, raw); ok {
		rec.Code = http.StatusNoContent
	}
	return rec
}

// A change that its route would refuse is refused before anyone is asked to
// approve it, and the refusal names the part that is wrong.
func TestMCPChangeIsCheckedBeforeItIsProposed(t *testing.T) {
	a := mcpTestAPI()
	const goodID = "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10"
	notifier := principalHolding(authz.NotificationsWrite, authz.ChangesWrite)
	for name, tc := range map[string]struct {
		p         authz.Principal
		operation string
		body      any
		status    int
		says      string
	}{
		"a channel id that is no family":              {notifier, "createNotificationChannel", map[string]any{"id": "suite-hook-x", "channel_type": "webhook"}, 400, "body.id must be one of"},
		"a channel id of another family":              {notifier, "createNotificationChannel", map[string]any{"id": "slack", "channel_type": "webhook", "enabled": false}, 400, "must match channel_type"},
		"a routing policy id that is no UUID":         {notifier, "createNotificationRoutingPolicy", map[string]any{"id": "not-a-uuid", "name": "x"}, 400, "body.id must be a UUID"},
		"a routing policy without a name":             {notifier, "createNotificationRoutingPolicy", map[string]any{"id": goodID}, 400, "body.name is required"},
		"a change set application without its digest": {notifier, "applyChangeSet", map[string]any{"change_set": map[string]any{"name": "x"}}, 400, "body.plan_digest is required"},
		"an erasure without the review it names":      {principalHolding(authz.PrivacyWrite, authz.AccessWrite), "erasePrivacySubject", map[string]any{"subject": "someone@example.test"}, 400, "review the erasure first"},
		"an erasure without access:write":             {principalHolding(authz.PrivacyWrite), "erasePrivacySubject", map[string]any{"subject": "someone@example.test", "reviewed_fingerprint": "ab"}, 403, "access:write"},
		"a rogue revocation without certs:issue":      {principalHolding(authz.CertsRevoke), "revokeRogueCertificateAtIssuer", map[string]any{"serial": "01"}, 403, "certs:issue"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := preflight(t, a, tc.p, tc.operation, goodID, tc.body)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.says) {
				t.Fatalf("%s = %d %s, want %d saying %q", tc.operation, rec.Code, rec.Body.String(), tc.status, tc.says)
			}
		})
	}
}

// A valid change passes, so the check never stands between a person and a
// change that can run.
func TestMCPChangeThatCanRunIsNotRefusedBeforeItIsProposed(t *testing.T) {
	a := mcpTestAPI()
	notifier := principalHolding(authz.NotificationsWrite)
	for name, tc := range map[string]struct {
		operation string
		body      any
	}{
		"a disabled webhook channel": {"createNotificationChannel", map[string]any{"id": "webhook", "channel_type": "webhook", "enabled": false}},
	} {
		if rec := preflight(t, a, notifier, tc.operation, "", tc.body); rec.Code != http.StatusNoContent {
			t.Errorf("%s: refused with %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

// A feature that is switched off is refused before a request is recorded.
func TestMCPChangeToAFeatureThatIsOffIsRefusedBeforeItIsProposed(t *testing.T) {
	a := mcpTestAPI()
	rec := preflight(t, a, principalHolding(authz.PolicyWrite), "createPolicyVersion", "", map[string]any{"name": "x"})
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "ca.policy.enabled") {
		t.Fatalf("policy authoring while it is off = %d %s", rec.Code, rec.Body.String())
	}
}

// Every permission that a handler checks beyond its route's is one the check
// before a proposal sees, or the proposal can still be made for a caller who
// would be refused.
func TestMCPHandlerPermissionsNameRealOperationsAndPermissions(t *testing.T) {
	a := mcpTestAPI()
	known := authz.KnownPermissions()
	byOperation := map[string]route{}
	for _, rt := range a.routes() {
		byOperation[rt.opID] = rt
	}
	for operation, extras := range mcpHandlerPermissions {
		rt, ok := byOperation[operation]
		if !ok || (!rt.mutation && rt.method != http.MethodDelete) {
			t.Errorf("%s is not a change route", operation)
		}
		for _, extra := range extras {
			if !slices.Contains(known, string(extra.perm)) {
				t.Errorf("%s names %q, which is no permission", operation, extra.perm)
			}
		}
	}
	for operation := range a.mcpOperationChecks() {
		if rt, ok := byOperation[operation]; !ok || !rt.mutation {
			t.Errorf("%s has its own check but is not a change route", operation)
		}
	}
}

// The permissions a route lists as always required are checked before the
// proposal: a caller without one is refused with its name.
func TestMCPChangeNeedsEveryPermissionTheRouteListsAsRequired(t *testing.T) {
	a := mcpTestAPI()
	checked := 0
	for _, rt := range a.routes() {
		if !rt.mutation && rt.method != http.MethodDelete {
			continue
		}
		for _, also := range rt.alsoRequires {
			if !also.tenantRequired || also.Permission == rt.perm {
				continue
			}
			checked++
			holding := principalHolding(rt.perm)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(rt.method, "/", nil)
			req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, holding))
			if a.holdsHandlerPermissions(rec, req, holding, rt, mcpChangeInput{path: req.PathValue}) {
				t.Errorf("%s: a caller without %s passed the check", rt.opID, also.Permission)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("only %d required permissions were tried", checked)
	}
}

func TestMCPRequestCheckerReadsWhatTheContractFixes(t *testing.T) {
	schemas := map[string]*Schema{
		"Request": {Type: "object", Required: []string{"id"}, Properties: map[string]*Schema{
			"id":    {Type: "string", Format: "uuid"},
			"mode":  {Type: "string", Enum: []string{"full", "delta"}},
			"count": {Type: "integer", Maximum: 10},
			"when":  {Type: "string", Format: "date-time"},
			"code":  {Type: "string", Pattern: "^[a-z]{3}$"},
			"items": {Type: "array", MaxItems: 1, Items: &Schema{Type: "object", Required: []string{"name"}, Properties: map[string]*Schema{"name": {Type: "string"}}}},
		}},
	}
	const id = `"0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10"`
	c := newMCPRequestChecker(schemas)
	for name, tc := range map[string]struct {
		body string
		says string
	}{
		"complete":             {`{"id":` + id + `,"mode":"full","count":3,"when":"2027-01-31T09:30:00Z","code":"abc","items":[{"name":"n"}]}`, ""},
		"unknown members pass": {`{"id":` + id + `,"extra":true}`, ""},
		"missing":              {`{}`, "body.id is required"},
		"empty body":           {``, "the request body is required"},
		"not a UUID":           {`{"id":"7"}`, "body.id must be a UUID"},
		"outside the list":     {`{"id":` + id + `,"mode":"other"}`, "body.mode must be one of full, delta"},
		"too large":            {`{"id":` + id + `,"count":11}`, "body.count must be at most 10"},
		"not whole":            {`{"id":` + id + `,"count":1.5}`, "body.count must be a whole number"},
		"wrong type":           {`{"id":` + id + `,"count":"3"}`, "body.count must be a whole number"},
		"bad time":             {`{"id":` + id + `,"when":"tomorrow"}`, "RFC 3339"},
		"bad pattern":          {`{"id":` + id + `,"code":"ABCD"}`, "must match the pattern"},
		"too many items":       {`{"id":` + id + `,"items":[{"name":"a"},{"name":"b"}]}`, "body.items takes at most 1"},
		"nested required":      {`{"id":` + id + `,"items":[{}]}`, "body.items[0].name is required"},
	} {
		err := c.checkBody("Request", false, []byte(tc.body))
		switch {
		case tc.says == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)):
			t.Errorf("%s: got %v, want %q", name, err, tc.says)
		}
	}
	if err := c.checkBody("Request", true, nil); err != nil {
		t.Errorf("an optional body may be absent: %v", err)
	}
}

// A model sends numbers and true or false in query; they are taken as the text
// they stand for. Any other type is answered with the argument's name and what
// it takes, never with the name of a Go type.
func TestMCPCallArgumentsAcceptNumbersAndNameWrongTypes(t *testing.T) {
	decode := func(raw string) (mcpCallRequest, error) {
		var req mcpCallRequest
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(raw))
		return req, decodeMCPCall(r, &req)
	}
	req, err := decode(`{"query":{"limit":5,"after":"x","all":true,"cursor":null,"ratio":1.5},"path_params":{"id":"7","n":8}}`)
	if err != nil {
		t.Fatal(err)
	}
	if req.Query["limit"] != "5" || req.Query["all"] != "true" || req.Query["after"] != "x" || req.Query["ratio"] != "1.5" || len(req.Query) != 4 {
		t.Errorf("query = %v", req.Query)
	}
	if req.PathParams["n"] != "8" || req.PathParams["id"] != "7" {
		t.Errorf("path_params = %v", req.PathParams)
	}
	for raw, want := range map[string]string{
		`{"query":{"limit":{"a":1}}}`: "query.limit must be text, a number or true or false",
		`{"query":{"limit":[1]}}`:     "query.limit must be text, a number or true or false",
		`{"query":"limit=1"}`:         "query must be an object of named values",
		`{"path_params":{"id":true}}`: "path_params.id must be text or a number",
		`{"subject":5}`:               "subject must be text, not a number",
		`{"ttl_seconds":"soon"}`:      "ttl_seconds must be a whole number, not text",
		`{"identity_id":{"a":1}}`:     "identity_id must be text, not an object",
	} {
		_, err := decode(raw)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "Go struct") || strings.Contains(err.Error(), "mcpCallRequest") {
			t.Errorf("%s: got %v, want %q", raw, err, want)
		}
	}
}

// A token that holds only read permissions is offered no tool that changes
// something, whichever permissions are read ones.
func TestMCPReadOnlyTokenIsOfferedNoChange(t *testing.T) {
	a := mcpTestAPI()
	var reads []authz.Permission
	for _, name := range authz.KnownPermissions() {
		if strings.HasSuffix(name, ":read") {
			reads = append(reads, authz.Permission(name))
		}
	}
	p := principalHolding(reads...)
	routes := a.routes()
	srv := a.mcpServerFor(p, routes)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/tools", nil)
	visible, readOnly, err := a.mcpVisibleTools(req, p, srv, routes)
	if err != nil {
		t.Fatal(err)
	}
	if !readOnly || len(visible) < 100 {
		t.Fatalf("a token of every read permission sees %d tools, read only: %t", len(visible), readOnly)
	}
	for _, tool := range visible {
		if impact, _ := srv.Impact(tool); impact != mcpserver.Read {
			t.Errorf("%s is offered to a token that can only read, and it is a %s", tool, impact)
		}
	}
	for _, tool := range []string{"rest_report_secret_delivery", "rest_update_own_profile"} {
		if slices.Contains(srv.Tools(), tool) {
			t.Errorf("%s is still a tool", tool)
		}
	}
}

// No operation that changes something is a tool when a read permission is all
// that its route asks for.
func TestMCPChangeToolsNeedMoreThanARead(t *testing.T) {
	a := mcpTestAPI()
	for _, rt := range a.RegisteredMCPRESTTools() {
		if (rt.Mutation || rt.Method == http.MethodDelete) && strings.HasSuffix(rt.Permission, ":read") {
			t.Errorf("%s changes something with only %s", rt.Name, rt.Permission)
		}
	}
}

// What stops a token from completing a tool is in the tool's description.
func TestMCPToolDescriptionsSayWhatATokenCannotDo(t *testing.T) {
	a := mcpTestAPI()
	listing, code, _ := mcpListTools(t, a, "admin", "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	checked := 0
	for operation := range mcpTokenLimits {
		tool := mcpserver.RESTToolName(operation)
		desc, listed := listing.Descriptions[tool]
		if !listed {
			// Offered only where its service is on, as for openPAMSession here.
			continue
		}
		checked++
		if !strings.Contains(desc, mcpTokenLimits[operation]) {
			t.Errorf("%s does not say what stops a token: %s", tool, desc)
		}
	}
	if checked < 4 {
		t.Fatalf("only %d of the tools with a limit are offered", checked)
	}
}

// A tool's description names what a value must look like where the contract
// fixes it: a list, a format, a pattern.
func TestMCPToolDescriptionsNameWhatAValueMustLookLike(t *testing.T) {
	a := mcpTestAPI()
	listing, code, _ := mcpListTools(t, a, "admin", "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	for tool, wants := range map[string][]string{
		"rest_create_notification_channel":        {"body.id: The channel's family", "(One of slack, msteams, webhook, pagerduty, opsgenie, siem, servicenow, jira)"},
		"rest_create_notification_routing_policy": {"body.id: A UUID", "body.scope_kind: One of manual, global, workspace, owner, asset"},
		"rest_apply_change_set":                   {"body.plan_digest (required)"},
		"rest_delete_owner":                       {"path_params.id (required): A UUID"},
	} {
		for _, want := range wants {
			if !strings.Contains(listing.Descriptions[tool], want) {
				t.Errorf("%s does not say %q: %s", tool, want, listing.Descriptions[tool])
			}
		}
	}
}

// The request that asks for an erasure does not name the subject in full: the
// erasure rewrites every record that does, and would rewrite the request it is
// spent from.
func TestMCPErasureRequestNamesItsSubjectMasked(t *testing.T) {
	body := []byte(`{"subject":"erase-me@example.test","reason":"ticket for erase-me@example.test"}`)
	lines := []string{"asks:subject: erase-me@example.test", "asks:reason: ticket for erase-me@example.test", "asks:mode: full"}
	got := withoutErasedSubject(lines, body)
	for _, line := range got {
		if strings.Contains(line, "erase-me") {
			t.Errorf("%q names the subject", line)
		}
	}
	if got[0] != "asks:subject: e***@example.test" || got[2] != lines[2] {
		t.Errorf("lines = %q", got)
	}
	if maskedSubject("alice") != "a***" || maskedSubject("Élodie@x.test") != "É***@x.test" {
		t.Error("masking keeps more or less than the first character and the domain")
	}
}

// A review leaves out the approval request of the erasure it is for and the
// decisions on it, and nothing else, so approving the erasure does not change
// what was reviewed.
func TestErasureReviewLeavesOutItsOwnApproval(t *testing.T) {
	erasure := `{"resource_kind":"mcp_tool","evidence_refs":["operation:erasePrivacySubject","asks:subject: x"]}`
	other := `{"resource_kind":"mcp_tool","evidence_refs":["operation:deleteOwner"]}`
	export := store.PrivacySubjectExport{
		ReadModels: []store.PrivacyReadModelRecord{
			{Table: "operation_approval_requests", ID: "r1", Data: erasure},
			{Table: "operation_approval_requests", ID: "r2", Data: other},
			{Table: "operation_approval_decisions", ID: "d1", ParentID: "r1", Data: "{}"},
			{Table: "operation_approval_decisions", ID: "d2", ParentID: "r2", Data: "{}"},
			{Table: "pam_sessions", ID: "s1", Data: "{}"},
		},
		Counts: map[string]int{"read_models": 5, "operation_approval_requests": 2, "operation_approval_decisions": 2, "pam_sessions": 1, "owners": 1},
	}
	got := withoutErasureApprovals(export)
	want := map[string]int{"read_models": 3, "operation_approval_requests": 1, "operation_approval_decisions": 1, "pam_sessions": 1, "owners": 1}
	if !maps.Equal(got.Counts, want) || len(got.ReadModels) != 3 {
		t.Fatalf("counts %v with %d records, want %v with 3", got.Counts, len(got.ReadModels), want)
	}
	if export.Counts["read_models"] != 5 || len(export.ReadModels) != 5 {
		t.Fatal("the review changed the export it was given")
	}
	if untouched := withoutErasureApprovals(store.PrivacySubjectExport{Counts: map[string]int{"owners": 1}}); untouched.Counts["owners"] != 1 {
		t.Fatal("an export without an erasure request changed")
	}
}
