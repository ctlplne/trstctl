// SPDX-License-Identifier: LicenseRef-trstctl-EE

package adcsforests

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// "The person who made the program approves it only where the installation lets one person do
// both." Whoever replaces the plan of a program that somebody else once created writes the plan,
// names themselves as its approver, approves it and starts it.
func TestWhoWritesAGroupDoesNotApproveIt(t *testing.T) {
	w := newWorld(t)
	a := w.forest("alpha", "a.example", configA)
	w.read(a.ID, report(configA, "1a", w.clock.Add(200*24*time.Hour)))
	w.certificate("1a", issuerA, "aaaa")
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "identity:a-web01", Kind: "managed", Name: "web01", Place: "host-a", Fingerprint: "aaaa"}}
	plan := func(name, program, issuer, approver string) ProgramRequest {
		return ProgramRequest{ProgramID: program, Name: name, Windows: []Window{{Wave: 1, From: w.clock.Add(-time.Hour), Until: w.clock.Add(24 * time.Hour)}},
			Groups: []Group{{ForestID: a.ID, CAConfig: configA, IssuerSource: "private", IssuerID: issuer, Approver: approver, Wave: 1}}}
	}
	save := func(by string, req ProgramRequest) string {
		t.Helper()
		id, err := w.s.SaveProgram(as(w.ctx, by), w.tenant, uuid.NewString(), uuid.NewString(), req, rights(authz.CertsIssue))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	approve := func(by, program string) error {
		t.Helper()
		view, err := w.s.Program(w.ctx, w.moves, w.tenant, program)
		if err != nil {
			t.Fatal(err)
		}
		return w.s.Decide(as(w.ctx, by), w.moves, w.tenant, program, view.Groups[0].ID, by, uuid.NewString(),
			DecisionRequest{Approve: true, Reason: "fine", Digest: view.Groups[0].Digest})
	}
	// Changing one group does not take from its approver the right to approve another.
	b := w.forest("beta", "b.example", configB)
	two := func(issuerOfB string) ProgramRequest {
		req := plan("Two forests", "", "new-ca", "anna")
		req.Groups = append(req.Groups, Group{ForestID: b.ID, CAConfig: configB, IssuerSource: "private", IssuerID: issuerOfB, Approver: "mallory", Wave: 1})
		return req
	}
	shared := save("operator", two("new-ca"))
	changed := two("another-ca")
	changed.ProgramID = shared
	save("anna", changed)
	// A later save by somebody else, which changes nothing about the first group, keeps who wrote it.
	if err := approve("anna", shared); err != nil {
		t.Errorf("anna changed only the other group and may still approve their own: %v", err)
	}

	// Control: a program of one's own.
	refusedWith(t, approve("mallory", save("mallory", plan("mine", "", "new-ca", "mallory"))), "You made this plan")

	program := save("operator", plan("Acquisition", "", "new-ca", "anna"))
	save("mallory", plan("Acquisition", program, "mallorys-ca", "mallory"))
	refusedWith(t, approve("mallory", program), "You made this plan")
	// Somebody else saving the plan again, with another wave name or time, does not wash it.
	save("operator", plan("Acquisition renamed", program, "mallorys-ca", "mallory"))
	err := approve("mallory", program)
	if err != nil {
		refusedWith(t, err, "You made this plan")
		return
	}
	request := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(as(w.ctx, "mallory"))
	result, err := w.s.StartWave(w.moves, request, w.tenant, program, "mallory", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Groups) == 1 && result.Groups[0].Started {
		t.Errorf("mallory wrote the plan (new authority %q, approver mallory), approved it and started it; anna, whom the program's maker had named, was not asked", w.moves.starts[0].ToID)
	}
}
