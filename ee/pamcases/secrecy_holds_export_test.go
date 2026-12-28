// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The guide: a subject "sees nothing of the case, not even that it exists, whatever their
// other rights. The same is true for whoever held or asked for a session in it".
func TestACaseStaysSecretFromTheHolderOfItsSessions(t *testing.T) {
	f := newFixture(t)
	id := f.open("sam@example.com")
	s := f.session("hank@example.com", "drop-table-orders")
	f.link(lead, id, s)
	f.want(200, lead, "POST", "/"+id+"/holds", nil)
	f.want(200, lead, "POST", "/"+id+"/notes", map[string]any{"body": "The jumphost was used by the contractor", "readers": []string{"ivo"}})

	t.Run("the reason of the hold on their own recording", func(t *testing.T) {
		// GET /api/v1/access/sessions/{id}/recording asks for access:read (every viewer) and
		// answers legal_hold_reason as it stands in the store (internal/server/pam_recording.go:668).
		rec, err := f.st.GetPAMRecording(context.Background(), f.tenant, s)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(rec.LegalHoldReason, "case") {
			t.Errorf("the holder reads on their own recording: legal_hold=%v legal_hold_reason=%q", rec.LegalHold, rec.LegalHoldReason)
		}
	})
	t.Run("the audit view", func(t *testing.T) {
		found, err := audit.NewService(f.log, nil).Search(context.Background(), audit.Query{TenantID: f.tenant, Contains: "hank@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range found {
			if strings.HasPrefix(r.Type, "pam.case.") {
				t.Errorf("an audit search by the holder's own name finds %s: %s", r.Type, r.Data)
			}
		}
	})
	t.Run("the export about a person, for every viewer", func(t *testing.T) {
		a := api.New(f.st, orchestrator.NewIdempotency(f.st), orchestrator.NewOrchestrator(f.log, f.st, nil),
			api.WithInsecureHeaderResolver(), api.WithEventLog(f.log), api.WithPAMCases(f.service))
		srv := httptest.NewServer(a)
		defer srv.Close()
		for _, who := range []struct{ caller, asked string }{
			{"sam@example.com", "sam@example.com"}, {"hank@example.com", "hank@example.com"}, {"anybody@example.com", "jumphost"},
		} {
			body, _ := json.Marshal(map[string]string{"subject": who.asked})
			req, _ := http.NewRequest("POST", srv.URL+"/api/v1/privacy/subject-exports", bytes.NewReader(body))
			req.Header.Set("X-Tenant-ID", f.tenant)
			req.Header.Set("X-Subject", who.caller)
			req.Header.Set("X-Roles", "viewer")
			req.Header.Set("Content-Type", "application/json")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatalf("export: %d %s", res.StatusCode, raw)
			}
			var out struct {
				Mentions []struct {
					Table string `json:"table"`
					Rows  int    `json:"rows"`
				} `json:"mentions"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			for _, m := range out.Mentions {
				if strings.HasPrefix(m.Table, "pam_case") {
					t.Errorf("%s (viewer) asks about %q: %s has %d row(s)", who.caller, who.asked, m.Table, m.Rows)
				}
			}
		}
	})
}

// The guide: "A case never releases a hold that a person placed", and "a recording that another
// case also holds stays held".
func TestACaseEndsNoHoldButItsOwn(t *testing.T) {
	held := func(f *fixture, session string) bool {
		rec, err := f.st.GetPAMRecording(context.Background(), f.tenant, session)
		if err != nil {
			t.Fatal(err)
		}
		return rec.LegalHold
	}
	t.Run("a person holds it after the case did", func(t *testing.T) {
		f := newFixture(t)
		holds := f.rec
		id, s := f.open(), f.session("hank", "one")
		f.link(lead, id, s)
		f.want(200, lead, "POST", "/"+id+"/holds", nil, "Held by this case.")
		// The free address for one recording: answers 200 with legal_hold true.
		if err := holds.SetLegalHold(context.Background(), f.tenant, s, "olga", true, "subpoena 17"); err != nil {
			t.Fatal(err)
		}
		f.want(200, lead, "DELETE", "/"+id+"/holds", nil)
		if !held(f, s) {
			t.Error("olga placed a legal hold and was answered that it stands; the case released it")
		}
	})
	t.Run("a person's own words begin like a case's", func(t *testing.T) {
		f := newFixture(t)
		id, s := f.open(), f.session("hank", "one")
		f.link(lead, id, s)
		if err := f.rec.SetLegalHold(context.Background(), f.tenant, s, "olga", true, "Privileged access case 2026-17, court file 4 O 211/26"); err != nil {
			t.Fatal(err)
		}
		f.want(200, lead, "POST", "/"+id+"/holds", nil)
		f.want(200, lead, "DELETE", "/"+id+"/holds", nil)
		if !held(f, s) {
			t.Error("the hold that olga placed outside any case was released by a case")
		}
	})
	t.Run("another case takes the hold over at the same moment", func(t *testing.T) {
		f := newFixture(t)
		holds := f.rec
		first, second, s := f.open(), f.open(), f.session("hank", "one")
		f.link(lead, first, s)
		f.link(lead, second, s)
		f.want(200, lead, "POST", "/"+first+"/holds", nil, "Held by this case.")
		holds.before = func(hold bool) {
			holds.before = nil
			if !hold {
				// The second case asks for the hold while the first one ends it.
				f.want(200, lead, "POST", "/"+second+"/holds", nil, "Held by another case.", `"held_now":true`)
			}
		}
		f.want(200, lead, "DELETE", "/"+first+"/holds", nil)
		if !held(f, s) {
			t.Error("the second case was answered that the recording is held; the first one released it")
		}
	})
}

// The guide: "The export is signed and lists what was left out and why."
func TestACaseExportNamesEveryGap(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.open()
	s := f.session("hank", "drop-table-orders")
	f.link(lead, id, s)
	session, err := f.st.GetPAMSession(ctx, f.tenant, s)
	if err != nil {
		t.Fatal(err)
	}
	checkout := func(tx pgx.Tx, target, by, reason string, at time.Time) error {
		_, err := tx.Exec(ctx, `INSERT INTO pam_checkouts (tenant_id, request_id, target_type, target_id, provider_id, account_secret, secret_version,
			requested_by, reason, approval_request_id, status, revealed_at, expires_at)
			VALUES ($1, $2, 'ssh', $3, 'p', 'x', 1, $4, $5, $2, 'checked_in', $6, $7)`, f.tenant, uuid.NewString(), target, by, reason, at, at.Add(time.Hour))
		return err
	}
	if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
		return checkout(tx, session.TargetID, "hank", "THE-CHECKOUT-THAT-MATTERS", session.StartedAt.Add(time.Minute))
	}); err != nil {
		t.Fatal(err)
	}
	f.want(200, lead, "GET", "/"+id+"/timeline", nil, "THE-CHECKOUT-THAT-MATTERS")

	export := func() (string, string) {
		t.Helper()
		var out api.PAMCaseExport
		if err := json.Unmarshal(f.want(200, lead, "GET", "/"+id+"/export?recipient=court", nil), &out); err != nil {
			t.Fatal(err)
		}
		packed, err := decode64(out.Document)
		if err != nil {
			t.Fatal(err)
		}
		return unzip(t, packed), strings.Join(out.LeftOut, "\n")
	}
	t.Run("a check-out, after two hundred later ones of other targets", func(t *testing.T) {
		if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
			for i := range 200 {
				if err := checkout(tx, "elsewhere", "anybody", "later", session.StartedAt.Add(time.Hour+time.Duration(i)*time.Second)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		doc, left := export()
		if !strings.Contains(doc, "THE-CHECKOUT-THAT-MATTERS") && !strings.Contains(left, "check-out") {
			t.Errorf("the signed export has no word of the check-out; it says it left out:\n%s", left)
		}
	})
	t.Run("a line that somebody wrote, after two thousand earlier ones", func(t *testing.T) {
		f.want(200, second, "POST", "/"+id+"/lines", map[string]any{"happened_at": time.Now().Add(-time.Minute), "text": "THE-LINE-THAT-MATTERS"})
		if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO pam_case_lines (tenant_id, case_id, line_id, happened_at, body, author, added_at)
				SELECT $1, $2, gen_random_uuid(), '2001-01-01', 'filler', 'ivo', now() FROM generate_series(1, 2000)`, f.tenant, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		doc, left := export()
		if !strings.Contains(doc, "THE-LINE-THAT-MATTERS") && !strings.Contains(left, "limit") {
			t.Errorf("the signed export has no word of the line; it says it left out:\n%s", left)
		}
	})
}

// Every list of a case that has a limit of its own says when it is reached.
func TestACaseExportNamesTheGapsOfNotesRulesAndChanges(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.open()
	s := f.session("hank", "drop-table-orders")
	f.link(lead, id, s)
	session, err := f.st.GetPAMSession(ctx, f.tenant, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO pam_case_notes (tenant_id, case_id, note_id, body, author, whole_team, added_at)
			SELECT $1, $2, gen_random_uuid(), 'filler', 'lena', true, now() FROM generate_series(1, 1001)`, f.tenant, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO pam_command_actions (tenant_id, id, session_id, job_id, attempt, connection_id, ordinal, phase, protocol,
				rule_ids, operations, policy_digest, message_digest, status, reason, decided_at, observed_at, source_event_id)
			SELECT $1, gen_random_uuid(), $2, 1, 1, gen_random_uuid(), n, 'request', 'sql', '["r"]', '[]', 'd', 'd', 'blocked', 'no', $3, $3, gen_random_uuid()
			  FROM generate_series(1, 101) n`, f.tenant, s, session.StartedAt)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 501 {
		data, err := json.Marshal(projections.PAMTargetRegistered{TargetType: session.TargetType, ID: session.TargetID, RegisteredBy: "lena"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.log.Append(ctx, events.Event{Type: "pam.target.registered", TenantID: f.tenant, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	var out api.PAMCaseExport
	if err := json.Unmarshal(f.want(200, lead, "GET", "/"+id+"/export?recipient=court", nil), &out); err != nil {
		t.Fatal(err)
	}
	left := strings.Join(out.LeftOut, "\n")
	for _, gap := range []string{"Notes after the first 1000", "command rule decisions older than the newest 100", "Changes to the targets older than the newest 500"} {
		if !strings.Contains(left, gap) {
			t.Errorf("the export does not name %q; it says it left out:\n%s", gap, left)
		}
	}
}

// Taking a person off the team in another spelling answers 200 and takes nobody off.
func TestTakingAPersonOffTheTeamWorksInEverySpelling(t *testing.T) {
	f := newFixture(t)
	id := f.open()
	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "Ivo", "role": "investigator", "remove": true})
	if status, raw := f.call(second, "GET", "/"+id+"/notes", "", nil); status == 200 {
		t.Errorf("ivo was taken off (200) and still reads the notes: %s", raw)
	}
}

func decode64(s string) ([]byte, error) {
	var out []byte
	err := json.Unmarshal([]byte(`"`+s+`"`), &out)
	return out, err
}

var _ = fmt.Sprint
var _ = store.PAMSession{}
