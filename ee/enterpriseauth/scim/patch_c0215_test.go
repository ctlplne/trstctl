// SPDX-License-Identifier: LicenseRef-trstctl-EE

package scim

import (
	"encoding/json"
	"testing"
)

// TestC0215UserPatchRefusesWhatItWouldDrop pins that a deactivation sent in a
// form the server does not apply is an error, never a silent 200.
func TestC0215UserPatchRefusesWhatItWouldDrop(t *testing.T) {
	deactivate := func(op, path, value string) []PatchOperation {
		return []PatchOperation{{Op: op, Path: path, Value: json.RawMessage(value)}}
	}
	for name, ops := range map[string][]PatchOperation{
		"unknown operation":        deactivate("deactivate", "active", `false`),
		"no-path bad boolean":      deactivate("replace", "", `{"active":"maybe"}`),
		"no-path value not JSON":   deactivate("replace", "", `"x"`),
		"unsupported op in a list": append(deactivate("replace", "displayName", `"A"`), deactivate("destroy", "active", `false`)...),
	} {
		u := &User{Active: true}
		if err := ApplyUserPatch(u, ops); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, ops := range map[string][]PatchOperation{
		"urn-qualified path":     deactivate("replace", "urn:ietf:params:scim:schemas:core:2.0:User:active", `false`),
		"no-path mixed-case key": deactivate("replace", "", `{"Active":false}`),
		"plain path":             deactivate("replace", "active", `false`),
	} {
		u := &User{Active: true}
		if err := ApplyUserPatch(u, ops); err != nil || u.Active {
			t.Errorf("%s: err=%v active=%v; want applied", name, err, u.Active)
		}
	}
}

// TestC0215GroupPatchStrictRefusesWhatItWouldDrop pins the same for groups.
func TestC0215GroupPatchStrictRefusesWhatItWouldDrop(t *testing.T) {
	for name, ops := range map[string][]PatchOperation{
		"unknown operation":      {{Op: "move", Path: "members", Value: json.RawMessage(`[{"value":"a"}]`)}},
		"remove with no members": {{Op: "remove", Path: "members"}},
		"no-path value not JSON": {{Op: "replace", Value: json.RawMessage(`"x"`)}},
	} {
		if _, err := ParseGroupPatchStrict(ops); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	gp, err := ParseGroupPatchStrict([]PatchOperation{{Op: "remove", Path: `members[value eq "a" or value eq "b"]`}})
	if err != nil || len(gp.Remove) != 2 {
		t.Fatalf("a two-clause filter removed %v (%v); want both members", gp.Remove, err)
	}
}
