// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

func TestRoleStandingNamesWhyNobodyCanBeAsked(t *testing.T) {
	asked := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	answers := map[string]store.OwnerRoleAnswer{
		"owner/ref-ana":  {Role: "owner", PersonRef: "ref-ana", State: "accepted", AskedAt: asked, AnsweredAt: &asked},
		"backup/ref-ben": {Role: "backup", PersonRef: "ref-ben", State: "asked", AskedAt: asked},
		"backup/ref-cy":  {Role: "backup", PersonRef: "ref-cy", State: "declined", AskedAt: asked, AnsweredAt: &asked, Reason: "Not mine."},
	}
	cases := []struct {
		name    string
		person  notify.NamedPerson
		missing []string
		state   string
		problem string
		repair  string
	}{
		{"accepted", notify.NamedPerson{Role: "owner", PersonRef: "ref-ana"}, nil, roleAccepted, "", ""},
		{"asked and quiet", notify.NamedPerson{Role: "backup", PersonRef: "ref-ben"}, nil, roleNotAnswered, "", ""},
		{"declined", notify.NamedPerson{Role: "backup", PersonRef: "ref-cy"}, nil, roleDeclined, "", ""},
		{"never asked", notify.NamedPerson{Role: "backup", PersonRef: "ref-dee"}, nil, roleNotAsked, "", ""},
		{"no address", notify.NamedPerson{Role: "owner", Problem: notify.ProblemNoAddress}, nil, roleNobody, notify.ProblemNoAddress, "set_address"},
		{"no account", notify.NamedPerson{Role: "backup", Problem: notify.ProblemNoAccount}, nil, roleNobody, notify.ProblemNoAccount, "invite_person"},
		{"shared mailbox", notify.NamedPerson{Role: "backup", Problem: notify.ProblemSharedAddress}, nil, roleNobody, notify.ProblemSharedAddress, "use_personal_address"},
		{"address refused", notify.NamedPerson{Role: "backup", Problem: notify.ProblemAddressBarred}, nil, roleNobody, notify.ProblemAddressBarred, "use_allowed_address"},
		{"missing right", notify.NamedPerson{Role: "backup", PersonRef: "ref-ben"}, []string{"notifications:write"}, roleNobody, problemCannotAnswer, "grant_rights"},
		{"left", notify.NamedPerson{Role: "owner", PersonRef: "ref-ana", Problem: notify.ProblemOffboarded}, nil, roleOffboarded, notify.ProblemOffboarded, "choose_another_person"},
	}
	for _, tc := range cases {
		got := roleStanding(tc.person, answers, tc.missing)
		if got.State != tc.state || got.Problem != tc.problem || got.Repair != tc.repair {
			t.Errorf("%s: got %s/%s/%s, want %s/%s/%s", tc.name, got.State, got.Problem, got.Repair, tc.state, tc.problem, tc.repair)
		}
	}
	if got := roleStanding(notify.NamedPerson{Role: "backup", PersonRef: "ref-ben"}, answers, nil); got.Since == nil || !got.Since.Equal(asked) {
		t.Errorf("an unanswered request does not say since when: %+v", got)
	}
	if got := roleStanding(notify.NamedPerson{Role: "backup", PersonRef: "ref-cy"}, answers, nil); got.Reason != "Not mine." {
		t.Errorf("a decline lost its reason: %+v", got)
	}
}

func TestRecordStandingFollowsTheResponsiblePerson(t *testing.T) {
	person := func(role, state string) ownerRolePerson { return ownerRolePerson{Role: role, State: state} }
	cases := []struct {
		name   string
		people []ownerRolePerson
		want   string
	}{
		{"the owner accepted, the deputy has not answered", []ownerRolePerson{person("owner", roleAccepted), person("backup", roleNotAnswered)}, roleAccepted},
		{"the deputy accepted, the owner has not answered", []ownerRolePerson{person("owner", roleNotAnswered), person("backup", roleAccepted)}, roleNotAnswered},
		{"the owner declined", []ownerRolePerson{person("owner", roleDeclined), person("backup", roleAccepted)}, roleDeclined},
		{"a team: a deputy accepted", []ownerRolePerson{person("backup", roleNotAnswered), person("backup", roleAccepted)}, roleAccepted},
		{"a team: nobody can be asked", []ownerRolePerson{person("backup", roleNobody)}, roleNobody},
		{"nobody named", nil, roleNobody},
		{"the owner left", []ownerRolePerson{person("owner", roleOffboarded)}, roleOffboarded},
	}
	for _, tc := range cases {
		if got := recordStanding(tc.people); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}
