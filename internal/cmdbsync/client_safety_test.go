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

// A short page is not proof of uniqueness. ServiceNow may apply the limit
// before a row ACL and omit individual fields under a field ACL.
func TestCMDBTableVisibility(t *testing.T) {
	const id = "abababababababababababababababab"
	const class = "cmdb_ci_certificate"
	row := `{"sys_id":"` + id + `","sys_class_name":"` + class + `","fingerprint":"cert","correlation_id":"","state":"issued"}`
	fields := []string{"sys_id", "sys_class_name", "fingerprint", correlationField, "state"}
	for _, tc := range []struct {
		name, body, total, link string
		ok                      bool
	}{
		{"accessible", row, "1", `</table?sysparm_offset=0>;rel="first", </table?sysparm_offset=0>;rel="last"`, true},
		{"verified empty", "", "0", "", true},
		{"no count on empty result", "", "", "", false},
		{"no count on visible result", row, "", "", false},
		{"hidden row", "", "1", "", false},
		{"hidden second row", row, "2", "", false},
		{"contradictory count", row, "0", "", false},
		{"invalid count", "", "many", "", false},
		{"next page", row, "", `</table?sysparm_offset=3>;rel="next"`, false},
		{"next page despite count", row, "1", `</table?sysparm_offset=3>;rel="next"`, false},
		{"other origin", "", "0", `<https://other.example.test/page>; REL = next`, false},
		{"multiple links", row, "1", `</table>;rel="first", </page>;rel="alternate next"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := scriptedClient(nil)
			c.http.Transport = cmdbTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				q := req.URL.Query()
				if q.Get("sysparm_no_count") != "false" || q.Get("sysparm_suppress_pagination_header") != "false" {
					t.Errorf("lookup must request both count and page links: %s", req.URL.RawQuery)
				}
				h := make(http.Header)
				if tc.total != "" {
					h.Set("X-Total-Count", tc.total)
				}
				if tc.link != "" {
					h.Set("Link", tc.link)
				}
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(`{"result":[` + tc.body + `]}`))}, nil
			})
			_, err := c.find(t.Context(), "fingerprint=cert", fields, 3)
			if (err == nil) != tc.ok || calls != 1 {
				t.Fatalf("calls=%d error=%v", calls, err)
			}
		})
	}
	for _, tc := range []struct{ name, from, to string }{
		{"missing correlation", `"correlation_id":"",`, ""},
		{"missing managed field", `,"state":"issued"`, ""},
		{"null managed field", `"issued"`, "null"},
		{"unreadable reference", `"issued"`, `{"display_value":"issued"}`},
		{"hidden key", `"correlation_id":""`, `"correlation_id":"\u0000"`},
		{"wrong class", class, "cmdb_ci_server"},
		{"non-text correlation", `"correlation_id":""`, `"correlation_id":true`},
		{"malformed fingerprint", `"fingerprint":"cert"`, `"fingerprint":" cert "`},
		{"missing class", `"sys_class_name":"` + class + `",`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(row, tc.from, tc.to, 1)
			c := scriptedWithTableCount("1", func(req *http.Request) string {
				if strings.HasSuffix(req.URL.Path, id) {
					return fmt.Sprintf(`{"result":%s}`, raw)
				}
				return fmt.Sprintf(`{"result":[%s]}`, raw)
			})
			if _, err := c.find(t.Context(), "fingerprint=cert", fields, 3); err == nil {
				t.Error("search accepted an unreadable record")
			}
			if _, _, err := c.get(t.Context(), id, fields); err == nil {
				t.Error("direct read accepted an unreadable record")
			}
		})
	}
}

// A limit on the size of one IN expression cannot limit the certificate
// history checked for an already existing record.
func TestCMDBLookupFollowsEveryPredecessor(t *testing.T) {
	sn := startStandIn(t, "127.0.0.1:0")
	history := make([]string, 43)
	for n := range history {
		history[n] = fmt.Sprintf("%064x", n)
	}
	current := history[len(history)-1]
	first := sn.seed(map[string]string{"fingerprint": history[0]})
	c := scriptedClient(nil)
	c.settings.Fields = []Field{{Column: "fingerprint", Value: "fingerprint", Ownership: OwnerTrstctl}}
	c.settings.Username = sn.username
	c.credential = []byte(sn.password)
	c.http.Transport = cmdbTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" || len(req.URL.RequestURI()) > 2048 {
			t.Fatalf("unexpected lookup %s %s", req.Method, req.URL)
		}
		w := httptest.NewRecorder()
		sn.ServeHTTP(w, req)
		return w.Result(), nil
	})
	lookup := func(n int) {
		t.Helper()
		matches, err := c.byFingerprint(t.Context(), history, current, c.settings.recordFields())
		if err != nil || len(matches) != n || n == 1 && matches[0]["sys_id"] != first {
			t.Errorf("expected %d matching records, got %v, error %v", n, matches, err)
		}
	}
	lookup(1)
	sn.seed(map[string]string{"fingerprint": history[39]})
	lookup(2)
	// A current exact match is also ambiguous when an older one exists.
	history = []string{history[0], current}
	sn.seed(map[string]string{"fingerprint": current})
	lookup(2)
}

// A remembered sys_id is a locator. Before changing the CI, both preview and
// sync must still see one record with this tenant's original correlation key.
func TestCMDBBindingSurvivesOnlyAnExactMatch(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	i := w.configure(sn, w.settings(sn, "bindings"))
	for _, name := range []string{"duplicate", "reassigned", "cleared"} {
		cert := w.certificate(name+".example.test", nil)
		w.run()
		records := sn.all()
		record := records[len(records)-1]
		if record["fingerprint"] != cert.Fingerprint {
			t.Fatal("failed to seed known CI")
		}
		switch name {
		case "duplicate":
			sn.seed(map[string]string{correlationField: record[correlationField]})
		case "reassigned":
			sn.edit(record["sys_id"], correlationField, "other-owner")
		case "cleared":
			sn.edit(record["sys_id"], correlationField, "")
		}
		w.certificate(name+".example.test", &cert)
		preview, err := w.s.Preview(w.ctx, w.tenant, i.ID)
		w.must(err)
		if len(preview.Records) != 1 || preview.Records[0].Action != StatusDuplicate {
			t.Errorf("%s preview = %+v", name, preview)
		}
		before := sn.written()
		w.run()
		item, err := (Reader{w.st}).Item(w.ctx, w.tenant, i.ID, cert.ID)
		w.must(err)
		if item.Status != StatusDuplicate || sn.written() != before {
			t.Errorf("%s status=%s writes=%d", name, item.Status, sn.written()-before)
		}
	}
	// Only a previously unknown CI with an explicitly empty key can be adopted.
	foreign := w.certificate("foreign.example.test", nil)
	sn.seed(map[string]string{"fingerprint": foreign.Fingerprint, correlationField: "other-owner"})
	preview, err := w.s.Preview(w.ctx, w.tenant, i.ID)
	w.must(err)
	if len(preview.Records) != 1 || preview.Records[0].Action != StatusDuplicate {
		t.Errorf("foreign preview = %+v", preview)
	}
	before := sn.written()
	w.run()
	if sn.written() != before {
		t.Fatal("wrote to a foreign CI")
	}
}

func TestCMDBUnverifiedIdentity(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	i := w.configure(sn, w.settings(sn, "certificate class"))
	cert := w.certificate("visibility.example.test", nil)
	id := sn.seed(map[string]string{"fingerprint": cert.Fingerprint, correlationField: "other-owner"})
	for _, column := range []string{"row", correlationField, "state"} {
		sn.set(func(s *standIn) {
			s.hiddenRows = map[string]bool{id: column == "row"}
			s.hiddenFields = map[string]bool{column: true}
		})
		if _, err := w.s.Preview(w.ctx, w.tenant, i.ID); err == nil {
			t.Errorf("preview permitted a hidden %s", column)
		}
		w.run()
		if sn.written() != 0 || only(t, sn)[correlationField] != "other-owner" {
			t.Fatalf("wrote with a hidden %s", column)
		}
		w.ahead += 2 * time.Hour
	}
	// A short dictionary column can truncate the key even after a valid
	// request. Never trust a prefix, or create a second record on retry.
	sn.set(func(s *standIn) {
		s.hiddenRows, s.hiddenFields = nil, nil
		s.maxLength = map[string]int{correlationField: 40}
	})
	sn.edit(id, correlationField, "")
	w.run()
	item, err := (Reader{w.st}).Item(w.ctx, w.tenant, i.ID, cert.ID)
	w.must(err)
	if item.Status != StatusFailed || item.Written[correlationField] != "" || sn.written() != 1 {
		t.Fatalf("truncated key became trusted: %+v", item)
	}
	w.ahead += 2 * time.Hour
	w.run()
	if sn.written() != 1 || len(sn.all()) != 1 {
		t.Fatal("retried a write using an unverified identity")
	}
}

func TestCMDBBindingChecksReplacementTarget(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	settings := w.settings(sn, "replacement target")
	settings.Mode, settings.RelationType = ModeLink, strings.Repeat("d", 32)
	i := w.configure(sn, settings)
	first := w.certificate("replaced.example.test", nil)
	w.run()
	id := only(t, sn)["sys_id"]
	sn.edit(id, correlationField, "other-owner")
	next := w.certificate("replaced.example.test", &first)
	w.run()
	if len(sn.relations) != 0 || sn.all()[0]["state"] != "issued" {
		t.Fatalf("foreign predecessor was changed or linked: %+v", sn.relations)
	}
	item, err := (Reader{w.st}).Item(w.ctx, w.tenant, i.ID, next.ID)
	w.must(err)
	if item.Status != StatusFailed || item.RelatedTo != "" {
		t.Fatalf("unconfirmed link = %+v", item)
	}
	sn.edit(id, correlationField, correlation(w.tenant, first.ID))
	w.ahead += 2 * time.Hour
	w.run()
	if len(sn.relations) != 1 || sn.relations[0].to != id {
		t.Fatalf("after restoring ownership: %+v", sn.relations)
	}
}

// Losing the Table list count can make a hidden record look absent. Both
// write APIs search via Table first. Exercise preview and approved, scheduled
// delivery through the outbox, including recovery on the original record.
func TestCMDBMissingSearchCount(t *testing.T) {
	for _, api := range []string{APITable, APIInstance} {
		t.Run(api, func(t *testing.T) {
			w := newWorld(t)
			sn := startStandIn(t, "127.0.0.1:0")
			settings := w.settings(sn, "visibility")
			settings.API = api
			// The customer manages fingerprints. Only the correlation key
			// ties a certificate to its record in this supported mapping.
			settings.Fields = []Field{{Column: "state", Value: "state", Ownership: OwnerTrstctl}}
			i := w.configure(sn, settings)
			cert := w.certificate("visibility.example.test", nil)
			key := correlation(w.tenant, cert.ID)
			id := sn.seed(map[string]string{correlationField: key, "fingerprint": cert.Fingerprint})
			sn.set(func(s *standIn) {
				s.hiddenRows = map[string]bool{id: true}
				s.stripTableCount = true
			})
			checkBlocked := func() {
				t.Helper()
				p, err := w.s.Preview(w.ctx, w.tenant, i.ID)
				if err == nil || !strings.Contains(err.Error(), "X-Total-Count") || len(p.Records) != 0 {
					t.Errorf("unverified preview: records=%d err=%v", len(p.Records), err)
				}
				w.run()
				state := w.instance(i.ID)
				if sn.written() != 0 || len(sn.all()) != 1 || len(state.pendingCreates) != 0 {
					t.Fatalf("unverified lookup allowed a change: writes=%d rows=%d reservations=%d", sn.written(), len(sn.all()), len(state.pendingCreates))
				}
				if state.PausedUntil == nil || !strings.Contains(state.LastError, "X-Total-Count") {
					t.Fatalf("missing count did not pause delivery: %s", state.LastError)
				}
			}
			checkBlocked()
			// A single visible row without a count cannot establish uniqueness.
			w.restart()
			sn.set(func(s *standIn) { s.hiddenRows = nil })
			w.ahead += time.Minute
			checkBlocked()
			sn.set(func(s *standIn) { s.stripTableCount = false })
			preview, err := w.s.Preview(w.ctx, w.tenant, i.ID)
			w.must(err)
			if len(preview.Records) != 1 || preview.Records[0].Action != "update" || preview.Records[0].SysID != id {
				t.Fatalf("expected an update to the original record: %+v", preview)
			}
			_, err = w.s.SyncNow(w.ctx, w.tenant, i.ID)
			w.must(err)
			w.run()
			row := only(t, sn)
			if row["sys_id"] != id || row[correlationField] != key || row["state"] != "issued" || sn.written() != 1 {
				t.Fatalf("recovery changed the wrong record: %v", row)
			}
			// A genuine zero allows exactly one new create.
			w.certificate("other.example.test", nil)
			w.run()
			if len(sn.all()) != 2 || sn.written() != 2 || w.instance(i.ID).LastError != "" {
				t.Fatalf("verified empty search failed: writes=%d rows=%d", sn.written(), len(sn.all()))
			}
		})
	}
}
