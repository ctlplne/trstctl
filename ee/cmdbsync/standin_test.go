// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

// A stand-in for a ServiceNow instance, written from ServiceNow's public
// documentation of the Table API, the CMDB Instance API and inbound REST API
// rate limiting. It is not ServiceNow: a real instance also runs identification
// and reconciliation rules, business rules and access rules of its own.

import (
	"encoding/json"
	"fmt"
	"maps"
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
	mu       sync.Mutex
	URL, CA  string
	password string
	records  map[string]map[string]string // by sys_id
	order    []string
	next     int
	// What an administrator of the instance can set.
	mayWrite, down bool
	readOnly       map[string]bool
	sources        []string
	limited        int // the next requests answered 429
	retryAfter     int
	loseAnswers    int // the next writes are applied and their answer is lost
	afterGet       func()
	relations      []relation
	writes         []string // method, path and fields of every applied write
	requests       int
}

func startStandIn(t testing.TB, address string) *standIn {
	t.Helper()
	s := &standIn{password: "stand-in-pass", records: map[string]map[string]string{}, mayWrite: true,
		readOnly: map[string]bool{}, sources: []string{"trstctl"}}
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

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if s.down {
		drop(w)
		return
	}
	if s.limited > 0 {
		s.limited--
		w.Header().Set("Retry-After", strconv.Itoa(s.retryAfter))
		fail(w, http.StatusTooManyRequests, "Rate limit exceeded", "Rate limit of 100 requests per hour for Table API exceeded")
		return
	}
	user, pass, ok := r.BasicAuth()
	if key := r.Header.Get("x-sn-apikey"); key != "" {
		user, pass, ok = "key", key, true
	}
	if !ok || pass != s.password || user == "" {
		fail(w, http.StatusUnauthorized, "User Not Authenticated", "Required to provide Auth information")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) >= 4 && parts[2] == "table":
		s.table(w, r, parts[3], parts[4:])
	case len(parts) >= 5 && parts[2] == "cmdb" && parts[3] == "instance":
		s.instanceAPI(w, r, parts[4], parts[5:])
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

func matches(record map[string]string, query string) bool {
	if query == "" {
		return true
	}
	for _, term := range strings.Split(query, "^") {
		if field, list, ok := strings.Cut(term, "IN"); ok && !strings.Contains(field, "=") {
			if !slices.Contains(strings.Split(list, ","), record[field]) {
				return false
			}
			continue
		}
		field, value, ok := strings.Cut(term, "=")
		if !ok || record[field] != value {
			return false
		}
	}
	return true
}

func (s *standIn) view(record map[string]string, fields string) map[string]string {
	if fields == "" {
		return maps.Clone(record)
	}
	out := map[string]string{}
	for _, f := range strings.Split(fields, ",") {
		out[f] = record[f]
	}
	return out
}

func (s *standIn) table(w http.ResponseWriter, r *http.Request, class string, rest []string) {
	fields := r.URL.Query().Get("sysparm_fields")
	switch {
	case r.Method == http.MethodGet && len(rest) == 0:
		limit, _ := strconv.Atoi(r.URL.Query().Get("sysparm_limit"))
		out := []map[string]string{}
		for _, id := range s.order {
			record := s.records[id]
			if record != nil && record["sys_class_name"] == class && matches(record, r.URL.Query().Get("sysparm_query")) && (limit == 0 || len(out) < limit) {
				out = append(out, s.view(record, fields))
			}
		}
		answer(w, http.StatusOK, out)
	case r.Method == http.MethodGet:
		record := s.records[rest[0]]
		if record == nil || record["sys_class_name"] != class {
			fail(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
			return
		}
		answer(w, http.StatusOK, s.view(record, fields))
		if hook := s.afterGet; hook != nil {
			s.afterGet = nil
			hook()
		}
	case r.Method == http.MethodPost || r.Method == http.MethodPatch:
		var values map[string]string
		if err := json.NewDecoder(r.Body).Decode(&values); err != nil {
			fail(w, http.StatusBadRequest, "Bad request", err.Error())
			return
		}
		id := ""
		if len(rest) == 1 {
			id = rest[0]
		}
		record, status := s.apply(w, r, class, id, values)
		if record != nil {
			answer(w, status, record)
		}
	default:
		fail(w, http.StatusMethodNotAllowed, "Method not Supported", r.Method)
	}
}

// apply writes a record. Fields that the user may not write are ignored, as
// ServiceNow ignores them.
func (s *standIn) apply(w http.ResponseWriter, r *http.Request, class, id string, values map[string]string) (map[string]string, int) {
	if !s.mayWrite {
		fail(w, http.StatusForbidden, "Operation Failed", "ACL Exception Update Failed due to security constraints")
		return nil, 0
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
	for column, value := range values {
		if !s.readOnly[column] && !strings.HasPrefix(column, "sys_") {
			record[column] = value
			names = append(names, column)
		}
	}
	sort.Strings(names)
	s.bump(record)
	s.writes = append(s.writes, r.Method+" "+id+" "+strings.Join(names, ","))
	if s.loseAnswers > 0 {
		s.loseAnswers--
		drop(w)
		return nil, 0
	}
	return maps.Clone(record), status
}

func (s *standIn) bump(record map[string]string) {
	n, _ := strconv.Atoi(record["sys_mod_count"])
	record["sys_mod_count"] = strconv.Itoa(n + 1)
	record["sys_updated_on"] = time.Now().UTC().Format("2006-01-02 15:04:05")
}

func (s *standIn) instanceAPI(w http.ResponseWriter, r *http.Request, class string, rest []string) {
	var body struct {
		Attributes map[string]string   `json:"attributes"`
		Source     string              `json:"source"`
		Outbound   []map[string]string `json:"outbound_relations"`
	}
	if r.Method != http.MethodGet {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			fail(w, http.StatusBadRequest, "Bad request", err.Error())
			return
		}
		if !slices.Contains(s.sources, body.Source) {
			fail(w, http.StatusBadRequest, "Invalid source", "source must be a discovery_source choice of cmdb_ci: "+body.Source)
			return
		}
	}
	id := ""
	if len(rest) > 0 {
		id = rest[0]
	}
	full := func(record map[string]string) map[string]any {
		out := []map[string]any{}
		for i, rel := range s.relations {
			if rel.from == record["sys_id"] {
				out = append(out, map[string]any{"sys_id": strconv.Itoa(i), "type": map[string]string{"value": rel.kind}, "target": map[string]string{"value": rel.to}})
			}
		}
		return map[string]any{"attributes": record, "inbound_relations": []any{}, "outbound_relations": out}
	}
	switch {
	case r.Method == http.MethodGet && id != "":
		if record := s.records[id]; record != nil {
			answer(w, http.StatusOK, full(maps.Clone(record)))
			return
		}
		fail(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
	case r.Method == http.MethodPost && len(rest) == 2 && rest[1] == "relation":
		for _, rel := range body.Outbound {
			s.relations = append(s.relations, relation{kind: rel["type"], from: id, to: rel["target"]})
		}
		answer(w, http.StatusCreated, full(maps.Clone(s.records[id])))
	case r.Method == http.MethodPost && id == "", r.Method == http.MethodPatch && id != "":
		if record, status := s.apply(w, r, class, id, body.Attributes); record != nil {
			answer(w, status, full(record))
		}
	default:
		fail(w, http.StatusMethodNotAllowed, "Method not Supported", r.Method)
	}
}

// The hands of a test, or of a person at the instance.

func (s *standIn) set(change func(*standIn)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

// all returns the records of a class in the order they were made.
func (s *standIn) all() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]string
	for _, id := range s.order {
		if record := s.records[id]; record != nil {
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
