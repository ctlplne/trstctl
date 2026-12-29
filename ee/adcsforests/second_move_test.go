// SPDX-License-Identifier: LicenseRef-trstctl-EE

package adcsforests

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// onePlan saves a program with one group for each forest, all in wave 1, and returns it with a
// function that approves every group as its approver.
func (w *world) onePlan(groups ...Group) (string, func()) {
	w.t.Helper()
	for i := range groups {
		groups[i].IssuerSource, groups[i].Approver, groups[i].Wave = "private", "anna", 1
	}
	id := uuid.NewString()
	pid, err := w.s.SaveProgram(as(w.ctx, "operator"), w.tenant, id, id, ProgramRequest{Name: id,
		Windows: []Window{{Wave: 1, From: w.clock.Add(-time.Hour), Until: w.clock.Add(24 * time.Hour)}}, Groups: groups}, rights(authz.CertsIssue))
	if err != nil {
		w.t.Fatal(err)
	}
	decisions := 0
	return pid, func() {
		w.t.Helper()
		program, err := w.s.Program(w.ctx, w.moves, w.tenant, pid)
		if err != nil {
			w.t.Fatal(err)
		}
		for _, g := range program.Groups {
			decisions++
			if err := w.s.Decide(as(w.ctx, "anna"), w.moves, w.tenant, pid, g.ID, "anna", pid+strconv.Itoa(decisions), DecisionRequest{Approve: true, Digest: g.Digest}); err != nil {
				w.t.Fatal(err)
			}
		}
	}
}

func (w *world) request() *http.Request {
	return httptest.NewRequest(http.MethodPost, "/", nil).WithContext(as(w.ctx, "operator"))
}

// Once the hosts serve the old certificates again, the free list names them again, and the
// group moves a second time.
func TestAGroupThatWasTakenBackMovesAgain(t *testing.T) {
	w := newWorld(t)
	a := w.forest("alpha", "a.example", configA)
	w.read(a.ID, report(configA, "1a", w.clock.Add(100*24*time.Hour)))
	w.certificate("1a", issuerA, "aaaa")
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "identity:web01", Kind: "managed", Name: "web01", Place: "host-a", Fingerprint: "aaaa"}}
	pid, approve := w.onePlan(Group{ForestID: a.ID, CAConfig: configA, IssuerID: "new-ca"})
	approve()
	if result, err := w.s.StartWave(w.moves, w.request(), w.tenant, pid, "operator", 1); err != nil || !result.Groups[0].Started {
		t.Fatalf("first move: %+v %v", result, err)
	}
	program, err := w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s.Rollback(as(w.ctx, "operator"), w.moves, w.tenant, pid, program.Groups[0].ID, "back", RollbackRequest{Reason: "a client does not trust it"}); err != nil {
		t.Fatal(err)
	}
	program, err = w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || len(program.Groups[0].Pending) != 1 || len(program.Groups[0].Cannot) != 0 || program.Groups[0].State != "rolled_back" {
		t.Fatalf("after going back the site can move: %+v %v", program.Groups[0], err)
	}
	// A real second review differs from the first; the double needs a change to see one.
	w.moves.sites[issuerA][0].Key = "identity:web01-again"
	approve()
	if result, err := w.s.StartWave(w.moves, w.request(), w.tenant, pid, "operator", 1); err != nil || !result.Groups[0].Started {
		t.Fatalf("second move: %+v %v", result, err)
	}
	program, err = w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || program.Groups[0].State != "moved" || len(program.Groups[0].Pending) != 0 {
		t.Fatalf("moved again: %+v %v", program.Groups[0], err)
	}
}

// The plan says, before anything starts, which of two servers of one DNS name moves and what
// the other one needs.
func TestThePlanSaysWhichServerOfOneNameMoves(t *testing.T) {
	w := newWorld(t)
	a := w.forest("alpha", "a.example", configA)
	b := w.forest("beta", "b.example", configB)
	expires := w.clock.Add(100 * 24 * time.Hour)
	w.read(a.ID, report(configA, "1a", expires))
	w.read(b.ID, report(configB, "2b", expires))
	w.certificate("1a", issuerA, "aaaa")
	w.certificate("2b", issuerB, "bbbb")
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "file:one:/srv/a.crt", Kind: "found", Name: "intranet.corp.example", Place: "web-a: /srv/a.crt", Fingerprint: "aaaa"}}
	w.moves.sites[issuerB] = []api.MoveSite{{Key: "file:two:/srv/b.crt", Kind: "found", Name: "intranet.corp.example", Place: "web-b: /srv/b.crt", Fingerprint: "bbbb"}}
	for _, tc := range []struct {
		issuer, want string
	}{{"new-ca", "It then gets the same new authority"}, {"other-ca", "give it a DNS name of its own"}} {
		pid, _ := w.onePlan(Group{ForestID: a.ID, CAConfig: configA, IssuerID: "new-ca"}, Group{ForestID: b.ID, CAConfig: configB, IssuerID: tc.issuer})
		preview, err := w.s.Preview(w.moves, w.request(), w.tenant, pid)
		if err != nil {
			t.Fatal(err)
		}
		first, second := preview.Groups[0], preview.Groups[1]
		if len(first.Planned) != 1 || !first.Planned[0].Movable || len(first.SharedNames) != 1 ||
			!strings.Contains(first.SharedNames[0], "web-a: /srv/a.crt in alpha moves") || !strings.Contains(first.SharedNames[0], "beta") {
			t.Fatalf("the server that moves: %+v %+v", first.Planned, first.SharedNames)
		}
		if len(second.Planned) != 1 || second.Planned[0].Movable || len(second.SharedNames) != 1 {
			t.Fatalf("the other server: %+v %+v", second.Planned, second.SharedNames)
		}
		for _, words := range []string{"web-b: /srv/b.crt", "Add another server", "web-a: /srv/a.crt", tc.want} {
			if !strings.Contains(second.SharedNames[0], words) || second.Planned[0].Reason != second.SharedNames[0] {
				t.Fatalf("the step for the other server lacks %q: %+v %+v", words, second.Planned, second.SharedNames)
			}
		}
	}
}
