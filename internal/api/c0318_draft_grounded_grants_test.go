// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0318DraftGrantsMustNameTheSubjectInTheRequest proves a drafted grant to a
// subject the operator never mentioned is caught.
func TestC0318DraftGrantsMustNameTheSubjectInTheRequest(t *testing.T) {
	req := "give alice@example.com the viewer role"
	ok := ChangeSet{Members: []BaselineMember{{Subject: "Alice@example.com", Roles: []string{"viewer"}}}}
	if who := draftUngroundedGrant(ok, req); who != "" {
		t.Fatalf("named subject flagged: %s", who)
	}
	for name, cs := range map[string]ChangeSet{
		"member":  {Members: []BaselineMember{{Subject: "mallory@example.com", Roles: []string{"admin"}}}},
		"agent":   {AgentRoles: []ChangeAgentRoles{{AgentID: "agent-9", Roles: []string{"host"}}}},
		"project": {SecretProjects: []ChangeSecretProject{{Slug: "p", Members: []ChangeSecretProjectMember{{Subject: "eve", Role: "admin"}}}}},
	} {
		if draftUngroundedGrant(cs, req) == "" {
			t.Errorf("%s: ungrounded grant not caught", name)
		}
	}
}
