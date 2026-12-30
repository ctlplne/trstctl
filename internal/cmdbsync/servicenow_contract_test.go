// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type cmdbTransport func(*http.Request) (*http.Response, error)

func (f cmdbTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func scriptedClient(answer func(*http.Request) string) *client {
	return scriptedWithTableCount("", answer)
}

// Give list responses a separately specified total. Single-record reads,
// CMDB relation details and writes must work without that header.
func scriptedWithTableCount(total string, answer func(*http.Request) string) *client {
	return &client{settings: Settings{URL: "https://instance.example.test", Class: "cmdb_ci_certificate", API: APIInstance, Source: "trstctl", RelationType: strings.Repeat("d", 32)},
		http: &http.Client{Transport: cmdbTransport(func(req *http.Request) (*http.Response, error) {
			h := make(http.Header)
			if total != "" && req.Method == "GET" && req.URL.Path == "/api/now/table/cmdb_ci_certificate" {
				h.Set("X-Total-Count", total)
			}
			return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(answer(req)))}, nil
		})}}
}

func TestCMDBLookupRequiresAnExactResult(t *testing.T) {
	id := strings.Repeat("a", 32)
	tests := []struct {
		body, total string
		count       int
	}{
		{`{"result":[]}`, "0", 0},
		{`{"result":[{"sys_id":"` + id + `","name":"wanted"}]}`, "1", 1},
		{`{}`, "0", -1},
		{`{"result":null}`, "0", -1},
		{`{"status":"failure","result":[]}`, "0", -1},
		{`{"error":{"message":"denied"},"result":[]}`, "0", -1},
		{`{"result":[{"name":"wanted"}]}`, "1", -1},
		{`{"result":[{"sys_id":"` + id + `","name":"unrelated"}]}`, "1", -1},
	}
	for _, test := range tests {
		c := scriptedWithTableCount(test.total, func(*http.Request) string { return test.body })
		rows, err := c.find(t.Context(), "name=wanted", []string{"sys_id", "name"}, 3)
		if (err != nil) != (test.count < 0) || (err == nil && len(rows) != test.count) {
			t.Errorf("search %s returned %d rows, error %v", test.body, len(rows), err)
		}
	}
}

// The Table API returns a flat record. A column named attributes can
// be a string. Only the CMDB Instance API nests the record under that key.
func TestWriteSelectsTheConfiguredRecordShape(t *testing.T) {
	id := strings.Repeat("a", 32)
	record := fmt.Sprintf(`{"sys_id":%q,"attributes":""}`, id)
	nested := `{"attributes":` + record + `}`
	for _, tc := range []struct {
		api, body string
		ok        bool
	}{
		{APITable, record, true},
		{APIInstance, nested, true},
		{APITable, nested, false},
		{APIInstance, record, false},
		{APITable, `{"sys_id":"bad","attributes":` + record + `}`, false},
		{APIInstance, fmt.Sprintf(`{"sys_id":%q,"attributes":{"sys_id":"bad"}}`, id), false},
	} {
		for _, current := range []string{"", id} {
			c := scriptedClient(func(*http.Request) string { return `{"result":` + tc.body + `}` })
			c.settings.API = tc.api
			got, err := c.write(t.Context(), current, map[string]string{"name": "cert"})
			if (err == nil) != tc.ok || (tc.ok && got != id) {
				t.Errorf("api=%s create=%t shape=%s got %q err=%v", tc.api, current == "", tc.body, got, err)
			}
		}
	}
}

// Error strings can be copied into events, notices and operator screens.
// Do not trust free-form messages from the instance or a proxy.
func TestRemoteErrorsDoNotRepeatCredentials(t *testing.T) {
	const marker = "synthetic-echo-marker"
	for _, status := range []int{200, 401, 403, 429, 500} {
		c := scriptedClient(nil)
		c.settings.Auth = AuthBearer
		c.credential = []byte(marker)
		c.http.Transport = cmdbTransport(func(r *http.Request) (*http.Response, error) {
			body := fmt.Sprintf(`{"status":"failure","error":{"message":"echo %s","detail":"%s"}}`, marker, r.Header.Get("Authorization"))
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		_, err := c.write(t.Context(), "", map[string]string{"name": "cert"})
		if err == nil || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "Bearer") {
			t.Errorf("HTTP %d did not return a safe refusal", status)
		}
	}
}

func TestCMDBWriteRejectsWrongRecord(t *testing.T) {
	for _, api := range []string{APITable, APIInstance} {
		for _, raw := range []string{`{}`, `{"result":{"sys_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","attributes":{"sys_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}`} {
			c := scriptedClient(func(*http.Request) string { return raw })
			c.settings.API = api
			if _, err := c.write(t.Context(), strings.Repeat("a", 32), map[string]string{"name": "cert"}); err == nil {
				t.Errorf("%s accepted %s", api, raw)
			}
		}
	}
}

func TestCMDBRelationRequiresReadback(t *testing.T) {
	sourceID, targetID, kind := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("d", 32)
	edge := fmt.Sprintf(`{"type":{"value":%q},"target":{"value":%q}}`, kind, targetID)
	detail := func(id, edges string) string {
		return fmt.Sprintf(`{"result":{"attributes":{"sys_id":%q},"outbound_relations":[%s]}}`, id, edges)
	}
	empty, linked := detail(sourceID, ""), detail(sourceID, edge)
	for _, tt := range []struct {
		name, before, post, after string
		reads, writes             int
		ok                        bool
	}{
		{"present", linked, "", "", 1, 0, true},
		{"confirmed", empty, linked, linked, 2, 1, true},
		{"lost effect", empty, linked, empty, 2, 1, false},
		{"different target", empty, linked, strings.Replace(linked, targetID, sourceID, 1), 2, 1, false},
		{"different type", empty, linked, strings.Replace(linked, kind, sourceID, 1), 2, 1, false},
		{"wrong CI", detail(targetID, edge), "", "", 1, 0, false},
		{"duplicate", detail(sourceID, edge+","+edge), "", "", 1, 0, false},
		{"unreadable", `{"result":{}}`, "", "", 1, 0, false},
		{"failed POST", empty, `{"status":"failure"}`, "", 1, 1, false},
		{"empty POST", empty, "", "", 1, 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var reads, writes int
			c := scriptedClient(func(req *http.Request) string {
				if req.Method == "GET" {
					reads++
					if reads == 1 {
						return tt.before
					}
					return tt.after
				}
				writes++
				return tt.post
			})
			err := c.relate(t.Context(), sourceID, targetID, contractWrite)
			if (err == nil) != tt.ok || reads != tt.reads || writes != tt.writes {
				t.Fatalf("reads=%d writes=%d err=%v", reads, writes, err)
			}
		})
	}
}

// Keep the stand-in honest independently of the production HTTP client.
// ServiceNow Brazil, CMDB Instance API and Table API, updated 2026-09-10.
// https://www.servicenow.com/docs/r/api-reference/rest-apis/cmdb-instance-api.html
// https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html
func TestCMDBStandInContract(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	a := s.seed(map[string]string{"name": "a"})
	b := s.seed(map[string]string{"name": "b"})
	table, instance := "/api/now/table/cmdb_ci_certificate", "/api/now/cmdb/instance/cmdb_ci_certificate"
	path := instance + "/" + a + "/relation"
	do := func(method, path, raw string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(raw))
		req.SetBasicAuth("trstctl.sync", s.password)
		req.Header.Set("Accept", "application/json")
		if raw != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != code {
			t.Errorf("%s %s answered %d, want %d", method, path, w.Code, code)
		}
		return w.Body.String()
	}
	do("GET", instance, "", 200)
	if got := do("GET", table+"?sysparm_fields=name,invalid_field&sysparm_limit=1&sysparm_offset=1", "", 200); strings.TrimSpace(got) != `{"result":[{"name":"b"}]}` {
		t.Errorf("bad page %s", got)
	}
	do("GET", "/api/now/v1/table/cmdb_ci_certificate?sysparm_query=name%3Dabsent", "", 404)
	do("GET", "/api/now/v2/table/cmdb_ci_certificate?sysparm_query=name%3Dabsent", "", 200)
	body := fmt.Sprintf(`{"source":"trstctl","outbound_relations":[{"target":%q,"type":%q}]}`, b, strings.Repeat("d", 32))
	do("POST", path, `{"source":"trstctl","outbound_relations":[{}]}`, 400)
	do("POST", path, strings.Replace(body, b, strings.Repeat("e", 32), 1), 400)
	do("POST", path, strings.Replace(body, strings.Repeat("d", 32), strings.Repeat("e", 32), 1), 400)
	s.mayWrite = false
	do("POST", path, body, 403)
	s.mayWrite = true
	do("PATCH", table, `{"name":"bad"}`, 405)
	do("POST", table+"/"+a, `{"name":"bad"}`, 405)
	if len(s.relations) != 0 || s.written() != 0 {
		t.Error("invalid calls mutated state")
	}
	do("POST", path, body, 200)
	if got := do("GET", instance+"/"+b, "", 200); !strings.Contains(got, a) || len(s.relations) != 1 || s.written() != 1 {
		t.Errorf("missing inbound result %s", got)
	}
	do("POST", instance, `{"source":"trstctl","attributes":{"name":"id"}}`, 200)
}

// A write may take effect before the connection closes. The next attempt
// must read the surviving edge rather than posting a duplicate.
func TestCMDBRelationLostReply(t *testing.T) {
	s := startStandIn(t, "127.0.0.1:0")
	a := s.seed(map[string]string{"name": "new"})
	b := s.seed(map[string]string{"name": "old"})
	s.loseAnswers = 1
	c := &client{settings: Settings{URL: "https://instance.example.test", Username: "trstctl.sync", API: APIInstance, Class: "cmdb_ci_certificate", Source: "trstctl", RelationType: strings.Repeat("d", 32)},
		credential: []byte(s.password), http: &http.Client{Transport: cmdbTransport(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Body.Len() == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return w.Result(), nil
		})}}
	if err := c.relate(t.Context(), a, b, contractWrite); err == nil || len(s.relations) != 1 {
		t.Fatalf("lost reply returned %v, edges=%d", err, len(s.relations))
	}
	if err := c.relate(t.Context(), a, b, contractWrite); err != nil || len(s.relations) != 1 || s.written() != 1 {
		t.Fatalf("retry returned %v, edges=%d writes=%d", err, len(s.relations), s.written())
	}
}

// A local RelatedTo records a previous read. A check reports the missing
// edge before the next write pass repairs it.
func TestCMDBLinkDrift(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	settings := w.settings(sn, "replacement links")
	settings.Mode, settings.RelationType = ModeLink, strings.Repeat("d", 32)
	i := w.configure(sn, settings)
	first := w.certificate("link.example.test", nil)
	w.run()
	next := w.certificate("link.example.test", &first)
	w.run()
	successor := func() Item {
		t.Helper()
		for _, item := range w.items(i.ID) {
			if item.CertificateID == next.ID {
				return item
			}
		}
		t.Fatal("missing successor")
		return Item{}
	}
	linked := successor()
	if linked.Status != StatusSynced || linked.RelatedTo == "" || len(sn.relations) != 1 {
		t.Fatalf("initial link = %+v", linked)
	}
	writes := sn.written()
	sn.set(func(s *standIn) { s.relations = nil })
	w.ahead += 2 * time.Hour
	w.run()
	if item := successor(); item.Status != StatusFailed || item.RelatedTo != "" || sn.written() != writes {
		t.Fatalf("read-only check did not report the lost link: %+v", item)
	}
	w.ahead += 2 * time.Hour
	w.run()
	if item := successor(); item.Status != StatusSynced || item.RelatedTo != linked.RelatedTo || len(sn.relations) != 1 || sn.written() != writes+1 {
		t.Fatalf("retry did not restore exactly one relationship: %+v, writes=%d", item, sn.written()-writes)
	}
}

// The transport contract tests exercise the HTTP exchange in isolation.
func contractWrite(send func() error) error { return send() }
