// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These controls call the fixture without the connector. Compare the Table
// GET, POST, PUT and PATCH sections and the CMDB Instance API GET and PUT.
// ServiceNow Brazil, updated 2026-09-10.
// https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html
// https://www.servicenow.com/docs/r/api-reference/rest-apis/cmdb-instance-api.html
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
	// Follow the advertised offset and field selection through the fixture.
	// Merely setting rel="next" could hide a loop back to the first page.
	var next string
	for _, link := range strings.Split(page.Header().Get("Link"), ",") {
		if raw, ok := strings.CutSuffix(strings.TrimSpace(link), `>;rel="next"`); ok {
			next = strings.TrimPrefix(raw, "<")
		}
	}
	if !strings.HasPrefix(next, tableRoute+"?") {
		t.Fatalf("unexpected Table continuation %q", next)
	}
	if got := fixtureCall(t, s, "GET", next, "", 200); got.Body.String() != last.Body.String() {
		t.Errorf("next link did not preserve the selected fields and offset: %s", got.Body)
	}
	countOnly := get("sysparm_limit=1&sysparm_suppress_pagination_header=true")
	if countOnly.Header().Get("Link") != "" || countOnly.Header().Get("X-Total-Count") != "3" {
		t.Errorf("suppressing links changed the total count: %v", countOnly.Header())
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
	r.Header.Set("Accept", "application/json")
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
	for _, invalid := range []string{
		strings.Replace(body, `"source":"trstctl",`, "", 1),
		strings.Replace(body, "trstctl", "unregistered", 1),
	} {
		fixtureCall(t, s, "POST", instanceRoute+"/"+from+"/relation", invalid, 400)
	}
	if s.written() != 0 || len(s.relations) != 0 {
		t.Fatal("a missing or unregistered source created a relationship")
	}
	fixtureCall(t, s, "POST", instanceRoute+"/"+from+"/relation", body, 200)
	get := func() string { return fixtureCall(t, s, "GET", instanceRoute+"/"+from, "", 200).Body.String() }
	got := get()
	for _, part := range []string{`"value":"` + to + `"`, `"value":"` + kind + `"`, `"display_value":"before"`, s.URL + "/api/now/cmdb/instance/cmdb_ci/" + to, s.URL + "/api/now/table/cmdb_rel_type/" + kind} {
		if !strings.Contains(got, part) {
			t.Errorf("relation detail omits %s", part)
		}
	}
	// Follow both references directly, independent of the connector. The CI
	// link targets the base class, and the type lives in a metadata table.
	target := s.URL + "/api/now/cmdb/instance/cmdb_ci/" + to
	relType := s.URL + "/api/now/table/cmdb_rel_type/" + kind
	for uri, want := range map[string]string{target: to, relType: kind} {
		read := fixtureCall(t, s, "GET", uri, "", 200)
		if !strings.Contains(read.Body.String(), `"sys_id":"`+want+`"`) {
			t.Errorf("unresolved reference %s: %s", uri, read.Body)
		}
	}
	s.hiddenRows = map[string]bool{kind: true}
	fixtureCall(t, s, "GET", relType, "", 404)
	if got := get(); strings.Contains(got, kind) || !strings.Contains(got, `"type":{}`) {
		t.Errorf("unreadable type leaked through the edge: %s", got)
	}
	s.hiddenRows = map[string]bool{to: true}
	fixtureCall(t, s, "GET", target, "", 404)
	if got := get(); strings.Contains(got, to) || strings.Contains(got, "before") || !strings.Contains(got, `"target":{}`) {
		t.Errorf("unreadable target should leave an incomplete edge: %s", got)
	}
}

// ServiceNow Brazil, REST APIs, Data format headers, and REST API HTTP response codes.
// https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_RESTAPI.html
// https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/r_RESTAPIHTTPResponseCodes.html
func TestStandInFormatHeaders(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	id := s.seed(map[string]string{"name": "kept"})
	const format = "application/json"
	for _, tc := range []struct {
		method, path, accept, content, body string
		status                              int
	}{
		{"GET", tableRoute, "", "", "", 400},
		{"GET", instanceRoute + "/" + id, "image/png", "", "", 406},
		{"GET", tableRoute, "application/json;q=0", "", "", 406},
		{"GET", tableRoute, "image/png, application/json;q=0.8", "", "", 200},
		{"GET", tableRoute, "*/*", "", "", 200},
		{"POST", tableRoute, "", format, `{"name":"invalid"}`, 400},
		{"POST", instanceRoute, format, "", `{"source":"trstctl","attributes":{"name":"invalid"}}`, 400},
		{"PATCH", tableRoute + "/" + id, format, "image/png", `{"name":"invalid"}`, 415},
		{"PUT", instanceRoute + "/" + id, format, "", `{"source":"trstctl","attributes":{"name":"invalid"}}`, 400},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.SetBasicAuth(s.username, s.password)
		if tc.accept != "" {
			r.Header.Set("Accept", tc.accept)
		}
		if tc.content != "" {
			r.Header.Set("Content-Type", tc.content)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.status)
		}
	}
	if len(s.all()) != 1 || s.all()[0]["name"] != "kept" || s.written() != 0 {
		t.Fatal("invalid format headers changed records")
	}
}

// Table API POST documents 201, Location and optional X-no-response-body.
// PATCH likewise supports body suppression. Fetch the actual resource each time.
func TestStandInTableCreatedResource(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	const path = "/api/now/v2/table/cmdb_ci_certificate"
	added := fixtureCall(t, s, "POST", path, `{"name":"first"}`, 201)
	var reply struct{ Result map[string]string }
	if err := json.Unmarshal(added.Body.Bytes(), &reply); err != nil || reply.Result["sys_id"] == "" {
		t.Fatalf("created record: %v %s", err, added.Body)
	}
	location := added.Header().Get("Location")
	if location != s.URL+path+"/"+reply.Result["sys_id"] {
		t.Fatalf("unexpected resource location %q", location)
	}
	if got := fixtureCall(t, s, "GET", location, "", 200); !strings.Contains(got.Body.String(), `"name":"first"`) {
		t.Fatalf("location did not resolve to the new record: %s", got.Body)
	}
	for _, tc := range []struct {
		method, url, name string
		status            int
	}{
		{"PATCH", location, "updated", 200},
		{"POST", path, "second", 201},
	} {
		r := httptest.NewRequest(tc.method, tc.url, strings.NewReader(`{"name":"`+tc.name+`"}`))
		r.SetBasicAuth(s.username, s.password)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
		r.Header.Set("X-no-response-body", "true")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.status || w.Body.Len() != 0 {
			t.Errorf("%s with body suppression returned %d %s", tc.method, w.Code, w.Body)
		}
		if tc.method == "POST" {
			location = w.Header().Get("Location")
			if !strings.HasPrefix(location, s.URL+path+"/") {
				t.Fatalf("suppressed response lost location: %q", location)
			}
		}
		got := fixtureCall(t, s, "GET", location+"?sysparm_fields=name", "", 200)
		if strings.TrimSpace(got.Body.String()) != `{"result":{"name":"`+tc.name+`"}}` {
			t.Fatalf("%s readback: %s", tc.method, got.Body)
		}
	}
}

// https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/inbound-REST-API-rate-limiting.html
func TestStandInRateLimitHeaders(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	s.limited, s.retryAfter = 1, 90
	start := time.Now().Unix()
	refused := fixtureCall(t, s, "POST", tableRoute, `{"name":"once"}`, 429)
	end := time.Now().Unix()
	h := refused.Header()
	reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
	if err != nil || reset < start+90 || reset > end+90 || h.Get("Retry-After") != "90" ||
		h.Get("X-RateLimit-Limit") != "100" || len(h.Get("X-RateLimit-Rule")) != 32 {
		t.Errorf("rate limit rule, delay or reset is missing: %v", h)
	}
	var reply struct {
		Status string
		Error  struct{ Message, Detail string }
	}
	if err := json.Unmarshal(refused.Body.Bytes(), &reply); err != nil || reply.Status != "failure" ||
		reply.Error.Message == "" || reply.Error.Detail == "" || s.written() != 0 || len(s.all()) != 0 {
		t.Fatalf("rate-limited write: %v %s", err, refused.Body)
	}
	// The fixture injects one refusal. It does not make tests sleep through a window.
	retry := fixtureCall(t, s, "POST", tableRoute, `{"name":"once"}`, 201)
	if retry.Header().Get("Retry-After") != "" || retry.Header().Get("X-RateLimit-Rule") != h.Get("X-RateLimit-Rule") ||
		len(s.all()) != 1 || s.written() != 1 {
		t.Errorf("successful retry headers: %v, writes=%d", retry.Header(), s.written())
	}
}

// ServiceNow Brazil, CMDB Instance API, POST a CI with a dependent identification rule.
// https://www.servicenow.com/docs/r/api-reference/rest-apis/cmdb-instance-api.html
func TestStandInDependentCI(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	s.dependentClass = "cmdb_ci_db_mssql_instance"
	s.dictionary = map[string][]string{s.dependentClass: {"instance_name"}}
	route := "/api/now/cmdb/instance/" + s.dependentClass
	target := s.seed(map[string]string{"name": "existing", "sys_class_name": "cmdb_ci_server"})
	kind := s.relationTypes[0]
	const start = `{"source":"trstctl","attributes":{"instance_name":"db"}`
	const dep = `,"depends_on":{"outbound_relations":{"target":"`
	// A missing dependency, metadata in place of a CI, or a missing type
	// must leave both the CI inventory and the relationship list unchanged.
	for _, body := range []string{
		start + "}",
		start + dep + kind + `","type":"` + kind + `"}}}`,
		start + dep + target + `"}}}`,
	} {
		refused := fixtureCall(t, s, "POST", route, body, 400)
		if !strings.Contains(refused.Body.String(), `"status":"failure"`) {
			t.Errorf("missing failure envelope: %s", refused.Body)
		}
	}
	if s.written() != 0 || len(s.all()) != 1 || len(s.relations) != 0 {
		t.Fatal("invalid dependency left a partial create")
	}
	fixtureCall(t, s, "POST", route, start+dep+target+`","type":"`+kind+`"}}}`, 200)
	rows := s.all()
	if len(rows) != 2 || rows[1]["instance_name"] != "db" || len(s.relations) != 1 ||
		s.relations[0] != (relation{kind: kind, from: rows[1]["sys_id"], to: target}) {
		t.Fatalf("dependent CI was not linked to its target: %v %v", rows, s.relations)
	}
	// PATCH changes attributes only. It must not replace the link.
	fixtureCall(t, s, "PATCH", route+"/"+rows[1]["sys_id"], `{"source":"trstctl","attributes":{"instance_name":"renamed"},"outbound_relations":[]}`, 200)
	if s.all()[1]["instance_name"] != "renamed" || len(s.relations) != 1 || s.relations[0].to != target {
		t.Fatal("updating the CI failed or removed its dependency")
	}
}
