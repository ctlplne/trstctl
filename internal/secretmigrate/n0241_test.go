// SPDX-License-Identifier: BUSL-1.1

package secretmigrate

import (
	"strings"
	"testing"
)

func TestN0241PermissionsForUnknownEnvironmentsOrHugeSubjectsAreHeld(t *testing.T) {
	b := seededBundle()
	b.Permissions = []Permission{
		{Subject: "user:ana", Environment: "production", Access: "read"},
		{Subject: "user:ghost", Environment: "not-yet-created", Access: "write"},
		{Subject: "user:" + strings.Repeat("x", 300), Environment: "production", Access: "read"},
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Wipe()
	a := Assess(p, b, Destination{Environments: map[string]EnvironmentState{"production": {}, "staging": {}}}, nil)
	for _, perm := range a.Permissions {
		translated := perm.Status == PermissionTranslated
		want := perm.Subject == "user:ana"
		if translated != want {
			t.Errorf("%.20s@%s status %q, translated=%v want %v", perm.Subject, perm.Environment, perm.Status, translated, want)
		}
	}
}
