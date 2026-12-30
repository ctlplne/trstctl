// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// These controls call the fixture without the connector. Compare the Table
// GET, POST, PUT and PATCH sections and the CMDB Instance API GET and PUT.
// https://www.servicenow.com/docs/r/australia/api-reference/rest-apis/c_TableAPI.html
// https://www.servicenow.com/docs/r/zurich/api-reference/rest-apis/cmdb-instance-api.html
const (
	tableRoute    = "/api/now/table/cmdb_ci_certificate"
	instanceRoute = "/api/now/cmdb/instance/cmdb_ci_certificate"
)

func fixtureCall(t *testing.T, s *standIn, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.SetBasicAuth(s.username, s.password)
	req.Header.Set("Accept", "application/json")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Errorf("%s %s: got %d, want %d", method, path, rec.Code, want)
	}
	return rec
}

func TestStandInTablePagination(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	for _, name := range []string{"first", "second", "third"} {
		s.seed(map[string]string{"name": name})
	}
	get := func(query string) *httptest.ResponseRecorder {
		return fixtureCall(t, s, http.MethodGet, tableRoute+"?sysparm_fields=name&"+query, "", 200)
	}
	page := get("sysparm_limit=2")
	if page.Header().Get("X-Total-Count") != "3" || !strings.Contains(page.Header().Get("Link"), `rel="next"`) {
		t.Errorf("incomplete first page lacks navigation: %v", page.Header())
	}
	last := get("sysparm_limit=2&sysparm_offset=2")
	if !strings.Contains(last.Header().Get("Link"), `rel="prev"`) || strings.Contains(last.Header().Get("Link"), `rel="next"`) || strings.TrimSpace(last.Body.String()) != `{"result":[{"name":"third"}]}` {
		t.Errorf("last page: %v %s", last.Header(), last.Body)
	}
	quiet := get("sysparm_limit=1&sysparm_suppress_pagination_header=true&sysparm_no_count=true")
	if quiet.Header().Get("Link") != "" || quiet.Header().Get("X-Total-Count") != "" {
		t.Error("request suppressed pagination and count headers")
	}
	if simple := get("name=second"); strings.TrimSpace(simple.Body.String()) != `{"result":[{"name":"second"}]}` {
		t.Errorf("direct Table filter returned %s", simple.Body)
	}
}

func TestStandInSeparatesClassAndTable(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	id := s.seed(map[string]string{"name": "alpha", "fingerprint": "unique"})
	fixtureCall(t, s, "GET", "/api/now/table/unknown_table", "", 404)
	fixtureCall(t, s, "POST", "/api/now/cmdb/instance/incident", `{"source":"trstctl","attributes":{"name":"wrong"}}`, 404)
	fixtureCall(t, s, "POST", tableRoute, `{"name":"duplicate","fingerprint":"unique"}`, 400)
	if len(s.all()) != 1 || s.written() != 0 {
		t.Fatal("an unconfigured class or duplicate changed the fixture")
	}
	fixtureCall(t, s, "PUT", tableRoute+"/"+id, `{"name":"flat","u_typo":"not a column"}`, 200)
	if row := s.all()[0]; row["name"] != "flat" || row["u_typo"] != "" {
		t.Errorf("flat update persisted wrong fields: %v", row)
	}
	fixtureCall(t, s, "PUT", instanceRoute+"/"+id, `{"source":"trstctl","attributes":{"name":"nested"}}`, 200)
	if row := s.all()[0]; row["name"] != "nested" || row["fingerprint"] != "unique" {
		t.Errorf("CMDB update: %v", row)
	}
	fixtureCall(t, s, "POST", tableRoute, `{"name":"first"}{"name":"second"}`, 400)
	if len(s.all()) != 1 {
		t.Fatal("malformed request created a record")
	}
	fixtureCall(t, s, "PATCH", tableRoute+"/"+id, `{"name":"last"}`, 200)
	if row := s.all()[0]; row["name"] != "last" {
		t.Errorf("patch after failed request: %v", row)
	}
}

// ACLs apply separately to the API, rows, and fields. The field length
// and truncation behavior below are deliberately chosen site settings.
func TestStandInPolicyAndDictionary(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	hidden := s.seed(map[string]string{"name": "hidden"})
	visible := s.seed(map[string]string{"name": "shown", "correlation_id": "another-system"})
	s.hiddenRows = map[string]bool{hidden: true}
	s.hiddenFields = map[string]bool{"correlation_id": true}
	first := fixtureCall(t, s, "GET", tableRoute+"?sysparm_limit=1", "", 200)
	if first.Header().Get("X-Total-Count") != "2" || !strings.Contains(first.Header().Get("Link"), `rel="next"`) || strings.TrimSpace(first.Body.String()) != `{"result":[]}` {
		t.Fatalf("first page lost the ACL boundary: %v %s", first.Header(), first.Body)
	}
	fixtureCall(t, s, "GET", tableRoute+"/"+hidden, "", 404)
	fixtureCall(t, s, "GET", instanceRoute+"/"+hidden, "", 404)
	for _, path := range []string{tableRoute + "?sysparm_limit=1&sysparm_offset=1", tableRoute + "/" + visible, instanceRoute + "/" + visible} {
		got := fixtureCall(t, s, "GET", path, "", 200)
		if strings.Contains(got.Body.String(), "correlation_id") || !strings.Contains(got.Body.String(), "shown") {
			t.Errorf("field filtering on %s: %s", path, got.Body)
		}
	}
	got := fixtureCall(t, s, "GET", tableRoute+"/"+visible+"?sysparm_fields=state,correlation_id,sys_class_name,sys_mod_count", "", 200)
	if strings.TrimSpace(got.Body.String()) != `{"result":{"state":"","sys_class_name":"cmdb_ci_certificate","sys_mod_count":"0"}}` {
		t.Errorf("absent vs explicitly empty: %s", got.Body)
	}
	s.denyInstance = true
	fixtureCall(t, s, "GET", instanceRoute+"/"+visible, "", 403)
	fixtureCall(t, s, "GET", tableRoute+"/"+visible, "", 200)
	s.authProfile = "bearer"
	fixtureCall(t, s, "GET", tableRoute, "", 401)
	r := httptest.NewRequest("GET", tableRoute, nil)
	r.Header.Set("Authorization", "Bearer "+s.password)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("bearer profile denied its configured credential: %d", w.Code)
	}
	s.authProfile = "basic"
	s.maxLength = map[string]int{"u_label": 3}
	s.dictionary = map[string][]string{"cmdb_ci_certificate": {"u_label"}}
	fixtureCall(t, s, "PATCH", tableRoute+"/"+visible, `{"u_label":"aébc","u_typo":"not configured"}`, 200)
	row := s.all()[1]
	if row["u_label"] != "aéb" || row["u_typo"] != "" || row["correlation_id"] != "another-system" {
		t.Errorf("stored record: %v", row)
	}
}

// A user-defined table can hold unrelated fields. A CMDB metadata table
// does not automatically represent a class of configuration items.
func TestStandInCustomTable(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	s.dictionary = map[string][]string{
		"u_inventory":   {"u_label"},
		"cmdb_rel_type": {"name"},
	}
	fixtureCall(t, s, "GET", "/api/now/table/cmdb_rel_type", "", 200)
	fixtureCall(t, s, "GET", "/api/now/cmdb/instance/cmdb_rel_type", "", 404)
	path := "/api/now/table/u_inventory"
	fixtureCall(t, s, "POST", path, `{"u_label":"one","fingerprint":"not configured"}`, 201)
	get := func() string {
		return strings.TrimSpace(fixtureCall(t, s, "GET", path+"?sysparm_query=fingerprint%3Dabsent&sysparm_fields=u_label,fingerprint", "", 200).Body.String())
	}
	if got := get(); got != `{"result":[{"u_label":"one"}]}` {
		t.Errorf("invalid field should be omitted and its query term ignored: %s", got)
	}
	s.invalidQueryReturnsNoRows = true
	if got := get(); got != `{"result":[]}` {
		t.Errorf("configured invalid query should return no rows: %s", got)
	}
}

// The reference object carries the sys_id independently of its display text.
// Compare CMDB Instance API GET, outbound_relations.target and .type.
func TestStandInRelationReferences(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	from := s.seed(map[string]string{"name": "after"})
	to := s.seed(map[string]string{"name": "before"})
	kind := s.relationTypes[0]
	body := `{"source":"trstctl","outbound_relations":[{"target":"` + to + `","type":"` + kind + `"}]}`
	fixtureCall(t, s, "POST", instanceRoute+"/"+from+"/relation", body, 200)
	get := func() string { return fixtureCall(t, s, "GET", instanceRoute+"/"+from, "", 200).Body.String() }
	got := get()
	for _, part := range []string{`"value":"` + to + `"`, `"value":"` + kind + `"`, `"display_value":"before"`, s.URL + "/api/now/cmdb/instance/cmdb_ci/" + to, s.URL + "/api/now/table/cmdb_rel_type/" + kind} {
		if !strings.Contains(got, part) {
			t.Errorf("relation detail omits %s", part)
		}
	}
	s.hiddenRows = map[string]bool{to: true}
	if got := get(); strings.Contains(got, to) || strings.Contains(got, "before") || !strings.Contains(got, `"target":{}`) {
		t.Errorf("unreadable target should leave an incomplete edge: %s", got)
	}
}
