// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

// A stand-in for a ServiceNow instance, written from ServiceNow's public
// documentation of the Table API, the CMDB Instance API and inbound REST API
// rate limiting. It is not ServiceNow: a real instance also runs identification
// and reconciliation rules, business rules and access rules of its own.

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

type relation struct{ kind, from, to string }

type standIn struct {
	mu                        sync.Mutex
	URL, CA                   string
	username, password        string
	relationTypes             []string
	invalidQueryReturnsNoRows bool
	stripTableCount           bool                         // fault injection for a proxy dropping the list count
	records                   map[string]map[string]string // by sys_id
	order                     []string
	next                      int
	// Instance policy. Empty authProfile accepts any configured test
	// credential. Extra tables and their columns can be supplied here or
	// seeded. Truncation at a given length is a selectable site behavior,
	// not a universal limit on a particular ServiceNow field.
	authProfile              string
	dictionary               map[string][]string
	hiddenRows, hiddenFields map[string]bool
	maxLength                map[string]int
	denyInstance             bool
	dependentClass           string // optional fixture identification rule for CI creates
	// What an administrator of the instance can set.
	mayWrite, down bool
	readOnly       map[string]bool
	sources        []string
	limited        int // the next requests answered 429
	retryAfter     int
	loseAnswers    int // the next writes are applied and their answer is lost
	afterGet       func()
	beforeDetail   func()
	relations      []relation
	writes         []string // method, path and fields of every applied write
	requests       int
}

func startStandIn(t testing.TB, address string) *standIn {
	t.Helper()
	s := &standIn{username: "trstctl.sync", relationTypes: []string{strings.Repeat("d", 32)}, password: "stand-in-pass", records: map[string]map[string]string{}, mayWrite: true,
		readOnly: map[string]bool{}, sources: []string{"trstctl"}}
	// A type is a readable metadata record, independent of any CI or link.
	kind := s.relationTypes[0]
	s.records[kind] = map[string]string{"sys_id": kind, "sys_class_name": "cmdb_rel_type", "name": "Replaces::Replaced by", "sys_mod_count": "0"}
	s.order = append(s.order, kind)
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(ln.Addr().String())
	certificate, err := mtls.SelfSignedServerCert([]string{host}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.URL, s.CA = "https://"+ln.Addr().String(), string(certificate.TrustPEM)
	server := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = certificate.ServeHTTPS(server, ln)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	return s
}

func fail(w http.ResponseWriter, status int, message, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message, "detail": detail}, "status": "failure"})
}

func answer(w http.ResponseWriter, status int, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
}

// ServiceNow Brazil, REST APIs, Data format headers and HTTP response codes.
// This fixture exercises the connector's JSON path. ServiceNow also supports
// XML, which has no parser or serializer here.
// https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_RESTAPI.html
// https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/r_RESTAPIHTTPResponseCodes.html
func fixtureJSON(w http.ResponseWriter, r *http.Request) bool {
	accept := strings.TrimSpace(r.Header.Get("Accept"))
	content := strings.TrimSpace(r.Header.Get("Content-Type"))
	write := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch
	if accept == "" || write && content == "" {
		fail(w, http.StatusBadRequest, "Missing format header", "Supply Accept, and Content-Type for writes")
		return false
	}
	jsonOK := false
	for _, entry := range strings.Split(accept, ",") {
		kind, params, err := mime.ParseMediaType(entry)
		if err != nil {
			continue
		}
		if weight, supplied := params["q"]; supplied {
			if q, err := strconv.ParseFloat(weight, 64); err != nil || q <= 0 {
				continue
			}
		}
		if kind == "application/json" || kind == "application/*" || kind == "*/*" {
			jsonOK = true
			break
		}
	}
	if !jsonOK {
		fail(w, http.StatusNotAcceptable, "Not acceptable", "This fixture only serves JSON")
		return false
	}
	if write {
		if kind, _, err := mime.ParseMediaType(content); err != nil || kind != "application/json" {
			fail(w, http.StatusUnsupportedMediaType, "Unsupported media type", "This fixture only reads JSON")
			return false
		}
	}
	return true
}

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if s.down {
		drop(w)
		return
	}
	// A configured rate rule advertises its limit, ID and next reset on
	// allowed requests too. The injected denial lasts a fixed request count.
	// https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/inbound-REST-API-rate-limiting.html
	if s.retryAfter > 0 || s.limited > 0 {
		w.Header().Set("X-RateLimit-Limit", "100")
		w.Header().Set("X-RateLimit-Rule", strings.Repeat("e", 32))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Unix()+int64(s.retryAfter), 10))
	}
	if s.limited > 0 {
		s.limited--
		w.Header().Set("Retry-After", strconv.Itoa(s.retryAfter))
		fail(w, http.StatusTooManyRequests, "Rate limit exceeded", "Rate limit of 100 requests per hour for Table API exceeded")
		return
	}
	user, pass, basic := r.BasicAuth()
	bearer, token := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	key := r.Header.Get("x-sn-apikey")
	allowed := func(profile string) bool { return s.authProfile == "" || s.authProfile == profile }
	authenticated := allowed("basic") && basic && user == s.username && pass == s.password ||
		allowed("bearer") && token && bearer == s.password || allowed("api_key") && key != "" && key == s.password
	if s.password == "" || !authenticated {
		fail(w, http.StatusUnauthorized, "User Not Authenticated", "Required to provide Auth information")
		return
	}
	if !fixtureJSON(w, r) {
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/now/")
	if !ok {
		fail(w, http.StatusNotFound, "Unknown API", r.URL.Path)
		return
	}
	parts := strings.Split(path, "/")
	version := ""
	if parts[0] == "v1" || parts[0] == "v2" {
		version, parts = parts[0], parts[1:]
	}
	if slices.Contains(parts, "") {
		fail(w, http.StatusBadRequest, "Invalid path", r.URL.Path)
		return
	}
	switch {
	case len(parts) >= 2 && parts[0] == "table":
		if !s.hasTable(parts[1]) {
			fail(w, http.StatusNotFound, "Invalid table", parts[1])
			return
		}
		s.table(w, r, parts[1], parts[2:], version)
	case len(parts) >= 3 && parts[0] == "cmdb" && parts[1] == "instance":
		if s.denyInstance {
			fail(w, http.StatusForbidden, "Access denied", "The integration user lacks the required role for the CMDB Instance API")
			return
		}
		if !fixtureCI(parts[2]) || !s.hasTable(parts[2]) {
			fail(w, http.StatusNotFound, "Invalid CMDB class", parts[2])
			return
		}
		s.instanceAPI(w, r, parts[2], parts[3:])
	default:
		fail(w, http.StatusBadRequest, "Requested URI does not represent any resource", r.URL.Path)
	}
}

func drop(w http.ResponseWriter) {
	if h, ok := w.(http.Hijacker); ok {
		if conn, _, err := h.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}

// The fixture models the standard CI class names only. A relationship
// type, for example, is stored in the CMDB but is not itself a CI.
func fixtureCI(class string) bool {
	return class == "cmdb_ci" || strings.HasPrefix(class, "cmdb_ci_")
}

// The base CI endpoint can retrieve a member of a derived class. Its
// sys_class_name still identifies the concrete class.
func fixtureMember(row map[string]string, class string) bool {
	actual := row["sys_class_name"]
	return actual == class || class == "cmdb_ci" && fixtureCI(actual)
}

func (s *standIn) hasTable(class string) bool {
	if _, ok := s.dictionary[class]; ok || class == "cmdb_ci_certificate" || class == "cmdb_ci" {
		return true
	}
	for _, row := range s.records {
		if row["sys_class_name"] == class {
			return true
		}
	}
	return false
}

// The fixture has the certificate class dictionary and any custom columns
// seeded by the test. Brazil ignores invalid query terms by default. The
// instance option glide.invalid_query.returns_no_rows overrides this.
func (s *standIn) column(class, field string) bool {
	switch field {
	case "sys_id", "sys_mod_count", "sys_updated_on":
		return true
	case "sys_class_name", "correlation_id", "name", "discovery_source", "comments":
		if fixtureCI(class) {
			return true
		}
	case "fingerprint", "fingerprint_algorithm", "serial_number", "subject_common_name",
		"subject_distinguished_name", "issuer_distinguished_name", "valid_from", "valid_to",
		"signature_algorithm", "key_size", "state":
		if class == "cmdb_ci_certificate" {
			return true
		}
	}
	if slices.Contains(s.dictionary[class], field) {
		return true
	}
	for _, record := range s.records {
		if _, ok := record[field]; ok && record["sys_class_name"] == class && field != "sys_class_name" {
			return true
		}
	}
	return false
}

// Only the equality, IN and AND operations used by reconciliation are modeled.
func (s *standIn) matches(record map[string]string, query string) bool {
	if query == "" {
		return true
	}
	for _, term := range strings.Split(query, "^") {
		field, value, eq := strings.Cut(term, "=")
		if !eq {
			var in bool
			field, value, in = strings.Cut(term, "IN")
			if !in {
				return false
			}
		}
		if !s.column(record["sys_class_name"], field) {
			if s.invalidQueryReturnsNoRows {
				return false
			}
			continue
		}
		if eq && record[field] != value || !eq && !slices.Contains(strings.Split(value, ","), record[field]) {
			return false
		}
	}
	return true
}

func (s *standIn) view(record map[string]string, fields string) map[string]string {
	out := map[string]string{}
	if fields == "" {
		for f, v := range record {
			if !s.hiddenFields[f] && (f != "sys_class_name" || s.column(record["sys_class_name"], f)) {
				out[f] = v
			}
		}
		return out
	}
	for _, f := range strings.Split(fields, ",") {
		if !s.hiddenFields[f] && s.column(record["sys_class_name"], f) {
			// An unset, readable column is distinct from an omitted one.
			out[f] = record[f]
		}
	}
	return out
}

// Table GET applies its limit before row ACLs. This profile advertises the
// raw match count. An empty or short page can still have a next link.
// https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html
func (s *standIn) list(w http.ResponseWriter, r *http.Request, class, fields, version string, table bool) {
	q := r.URL.Query()
	limit, offset := 10000, 0
	var err error
	if q.Has("sysparm_limit") {
		limit, err = strconv.Atoi(q.Get("sysparm_limit"))
	}
	if err == nil && q.Has("sysparm_offset") {
		offset, err = strconv.Atoi(q.Get("sysparm_offset"))
	}
	if err != nil || limit < 1 || offset < 0 {
		fail(w, http.StatusBadRequest, "Invalid page", "Expected a positive limit and a nonnegative offset")
		return
	}
	direct := map[string]string{}
	if table {
		for name := range q {
			if !strings.HasPrefix(name, "sysparm_") && s.column(class, name) {
				if q.Has("sysparm_query") {
					fail(w, http.StatusBadRequest, "Conflicting filters", "Choose name-value pairs or sysparm_query")
					return
				}
				direct[name] = q.Get(name)
			}
		}
	}
	matched := 0
	out := []map[string]string{}
	for _, id := range s.order {
		record := s.records[id]
		if !fixtureMember(record, class) || !s.matches(record, q.Get("sysparm_query")) {
			continue
		}
		keep := true
		for name, value := range direct {
			if record[name] != value {
				keep = false
				break
			}
		}
		if !keep {
			continue
		}
		position := matched
		matched++
		if position < offset || position-offset >= limit || s.hiddenRows[id] {
			continue
		}
		out = append(out, s.view(record, fields))
	}
	if table {
		if !s.stripTableCount && q.Get("sysparm_no_count") != "true" {
			w.Header().Set("X-Total-Count", strconv.Itoa(matched))
		}
		if matched > limit && q.Get("sysparm_suppress_pagination_header") != "true" {
			var links []string
			link := func(n int, rel string) {
				q.Set("sysparm_offset", strconv.Itoa(n))
				links = append(links, fmt.Sprintf(`<%s?%s>;rel="%s"`, r.URL.EscapedPath(), q.Encode(), rel))
			}
			link(0, "first")
			if offset > 0 {
				link(max(0, offset-limit), "prev")
			}
			if matched-offset > limit {
				link(offset+limit, "next")
			}
			link((matched-1)/limit*limit, "last")
			w.Header().Set("Link", strings.Join(links, ", "))
		}
	}
	if len(out) == 0 && version == "v1" {
		fail(w, http.StatusNotFound, "No Record found", "")
		return
	}
	answer(w, http.StatusOK, out)
}

// Decode one JSON request. Never apply an initial object when another
// object or malformed data follows it.
func readFixtureBody(w http.ResponseWriter, r *http.Request, out any) bool {
	decoder := json.NewDecoder(r.Body)
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "Bad request", "Expected one JSON body")
		return false
	}
	return true
}

func (s *standIn) table(w http.ResponseWriter, r *http.Request, class string, rest []string, version string) {
	fields := r.URL.Query().Get("sysparm_fields")
	switch {
	case r.Method == http.MethodGet && len(rest) == 0:
		s.list(w, r, class, fields, version, true)
	case r.Method == http.MethodGet && len(rest) == 1:
		record := s.records[rest[0]]
		if !fixtureMember(record, class) || s.hiddenRows[rest[0]] {
			fail(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
			return
		}
		reply := s.view(record, fields)
		if hook := s.afterGet; hook != nil {
			s.afterGet = nil
			hook()
		}
		answer(w, http.StatusOK, reply)
	case r.Method == http.MethodPost && len(rest) == 0, (r.Method == http.MethodPatch || r.Method == http.MethodPut) && len(rest) == 1:
		var values map[string]string
		if !readFixtureBody(w, r, &values) {
			return
		}
		if values == nil {
			fail(w, http.StatusBadRequest, "Bad request", "Expected a field map")
			return
		}
		id := ""
		if len(rest) == 1 {
			id = rest[0]
		}
		record, status := s.apply(w, r, class, id, values)
		if record != nil && !s.lostReply(w) {
			if status == http.StatusCreated {
				w.Header().Set("Location", s.URL+r.URL.EscapedPath()+"/"+record["sys_id"])
			}
			if strings.EqualFold(r.Header.Get("X-no-response-body"), "true") {
				w.WriteHeader(status)
				return
			}
			answer(w, status, s.view(record, fields))
		}
	default:
		fail(w, http.StatusMethodNotAllowed, "Method not Supported", r.Method)
	}
}

// This profile silently ignores read-only and unknown fields on write.
// Other instances may reject the request through ACLs or business rules.
func (s *standIn) apply(w http.ResponseWriter, r *http.Request, class, id string, values map[string]string) (map[string]string, int) {
	if !s.mayWrite {
		fail(w, http.StatusForbidden, "Operation Failed", "ACL Exception Update Failed due to security constraints")
		return nil, 0
	}
	patch := map[string]string{}
	for column, value := range values {
		if s.readOnly[column] || strings.HasPrefix(column, "sys_") || !s.column(class, column) {
			continue
		}
		if n := s.maxLength[column]; n > 0 {
			if chars := []rune(value); len(chars) > n {
				value = string(chars[:n])
			}
		}
		patch[column] = value
	}
	// The Unique Certificate class has a unique fingerprint. Explicit
	// seeds may still model old duplicates. The rejection status here is
	// fixture policy, not a promise about each instance's business rules.
	// https://www.servicenow.com/docs/r/it-operations-management/discovery/cert-invt-mgmt-tables.html
	if fp := patch["fingerprint"]; class == "cmdb_ci_certificate" && fp != "" {
		for other, ci := range s.records {
			if other != id && ci["sys_class_name"] == class && ci["fingerprint"] == fp {
				fail(w, http.StatusBadRequest, "Duplicate fingerprint", "A certificate already has this fingerprint")
				return nil, 0
			}
		}
	}
	status := http.StatusOK
	record := s.records[id]
	if id == "" {
		s.next++
		id = fmt.Sprintf("%032x", s.next+int(time.Now().UnixNano()%1000)*1000000)
		record = map[string]string{"sys_id": id, "sys_class_name": class, "sys_mod_count": "-1"}
		s.records[id] = record
		s.order = append(s.order, id)
		status = http.StatusCreated
	}
	if record == nil || record["sys_class_name"] != class {
		fail(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
		return nil, 0
	}
	var names []string
	for column, value := range patch {
		record[column] = value
		names = append(names, column)
	}
	sort.Strings(names)
	s.bump(record)
	s.writes = append(s.writes, r.Method+" "+id+" "+strings.Join(names, ","))

	return maps.Clone(record), status
}

func (s *standIn) bump(record map[string]string) {
	n, _ := strconv.Atoi(record["sys_mod_count"])
	record["sys_mod_count"] = strconv.Itoa(n + 1)
	record["sys_updated_on"] = time.Now().UTC().Format("2006-01-02 15:04:05")
}

func (s *standIn) lostReply(w http.ResponseWriter) bool {
	if s.loseAnswers == 0 {
		return false
	}
	s.loseAnswers--
	drop(w)
	return true
}

// This site's policy retains a relation when one of its references is
// unreadable. Omitting the edge could hide duplicates.
func (s *standIn) reference(id, path string) map[string]string {
	row := s.records[id]
	if row == nil || s.hiddenRows[id] {
		return map[string]string{}
	}
	ref := map[string]string{"value": id, "link": s.URL + path + id}
	if !s.hiddenFields["name"] {
		ref["display_value"] = row["name"]
	}
	return ref
}

func (s *standIn) detail(id string) map[string]any {
	in, out := []map[string]any{}, []map[string]any{}
	for i, rel := range s.relations {
		entry := func(target string) map[string]any {
			return map[string]any{
				"sys_id": fmt.Sprintf("%032x", i+1),
				"type":   s.reference(rel.kind, "/api/now/table/cmdb_rel_type/"),
				"target": s.reference(target, "/api/now/cmdb/instance/cmdb_ci/"),
			}
		}
		if rel.from == id {
			out = append(out, entry(rel.to))
		}
		if rel.to == id {
			in = append(in, entry(rel.from))
		}
	}
	return map[string]any{"attributes": s.view(s.records[id], ""), "inbound_relations": in, "outbound_relations": out}
}

func (s *standIn) instanceAPI(w http.ResponseWriter, r *http.Request, class string, rest []string) {
	id := ""
	if len(rest) > 0 {
		id = rest[0]
		if !fixtureMember(s.records[id], class) || s.hiddenRows[id] {
			fail(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
			return
		}
	}
	addRelation := r.Method == http.MethodPost && len(rest) == 2 && rest[1] == "relation"
	create := r.Method == http.MethodPost && len(rest) == 0
	switch {
	case r.Method == http.MethodGet && len(rest) == 0:
		s.list(w, r, class, "name,sys_id", "", false)
		return
	case r.Method == http.MethodGet && len(rest) == 1:
		if hook := s.beforeDetail; hook != nil {
			s.beforeDetail = nil
			hook()
		}
		answer(w, http.StatusOK, s.detail(id))
		return
	case create, addRelation, (r.Method == http.MethodPatch || r.Method == http.MethodPut) && len(rest) == 1:
	default:
		fail(w, http.StatusMethodNotAllowed, "Method not Supported", r.Method)
		return
	}
	if !s.mayWrite {
		fail(w, http.StatusForbidden, "Operation Failed", "ACL Exception Update Failed due to security constraints")
		return
	}
	var body struct {
		Attributes map[string]string   `json:"attributes"`
		Source     string              `json:"source"`
		Outbound   []map[string]string `json:"outbound_relations"`
		Inbound    []map[string]string `json:"inbound_relations"`
		DependsOn  struct {
			Outbound map[string]string `json:"outbound_relations"`
			Inbound  map[string]string `json:"inbound_relations"`
		} `json:"depends_on"`
	}
	if !readFixtureBody(w, r, &body) {
		return
	}
	if !slices.Contains(s.sources, body.Source) {
		fail(w, http.StatusBadRequest, "Invalid source", "source must be a discovery_source choice of cmdb_ci: "+body.Source)
		return
	}
	// The dependent identification example sends a single target object per
	// direction, unlike the ordinary arrays. Only a configured class needs
	// this. The example documents a failure envelope, so 400 is fixture policy.
	// https://www.servicenow.com/docs/r/api-reference/rest-apis/cmdb-instance-api.html
	if create && class == s.dependentClass {
		dep := body.DependsOn
		if dep.Outbound == nil && dep.Inbound == nil {
			fail(w, http.StatusBadRequest, "Missing dependency", "This class requires an existing CI in depends_on")
			return
		}
		if dep.Outbound != nil {
			body.Outbound = append(body.Outbound, dep.Outbound)
		}
		if dep.Inbound != nil {
			body.Inbound = append(body.Inbound, dep.Inbound)
		}
	}
	// Validate the entire list before changing a CI. PATCH and PUT leave links alone.
	if create || addRelation {
		for _, links := range [][]map[string]string{body.Outbound, body.Inbound} {
			for _, link := range links {
				if !fixtureCI(s.records[link["target"]]["sys_class_name"]) || !fixtureMember(s.records[link["type"]], "cmdb_rel_type") {
					fail(w, http.StatusBadRequest, "Invalid relationship", "Expected the IDs of an existing target and type")
					return
				}
			}
		}
	}
	if !addRelation {
		record, _ := s.apply(w, r, class, id, body.Attributes)
		if record == nil {
			return
		}
		id = record["sys_id"]
	} else {
		s.writes = append(s.writes, r.Method+" "+id+" relation")
	}
	if create || addRelation {
		for _, link := range body.Outbound {
			s.relations = append(s.relations, relation{kind: link["type"], from: id, to: link["target"]})
		}
		for _, link := range body.Inbound {
			s.relations = append(s.relations, relation{kind: link["type"], from: link["target"], to: id})
		}
	}
	if !s.lostReply(w) {
		answer(w, http.StatusOK, s.detail(id))
	}
}

// The hands of a test, or of a person at the instance.

func (s *standIn) set(change func(*standIn)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

// all returns the fixture's application records, excluding relation metadata.
func (s *standIn) all() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]string
	for _, id := range s.order {
		if record := s.records[id]; record != nil && record["sys_class_name"] != "cmdb_rel_type" {
			out = append(out, maps.Clone(record))
		}
	}
	return out
}

func (s *standIn) edit(id, column, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[id][column] = value
	s.bump(s.records[id])
}

func (s *standIn) seed(values map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	id := fmt.Sprintf("%032x", 0xabc000+s.next)
	record := maps.Clone(values)
	record["sys_id"], record["sys_mod_count"] = id, "0"
	if record["sys_class_name"] == "" {
		record["sys_class_name"] = "cmdb_ci_certificate"
	}
	s.records[id] = record
	s.order = append(s.order, id)
	return id
}

func (s *standIn) written() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}
