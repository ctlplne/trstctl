// SPDX-License-Identifier: BUSL-1.1

package authz

import "testing"

func TestEveryKnownPermissionIsDescribed(t *testing.T) {
	known := map[Permission]bool{}
	for _, name := range KnownPermissions() {
		known[Permission(name)] = true
		if Describe(Permission(name)) == "" {
			t.Errorf("%s has no description; whoever makes a token has to guess what it allows", name)
		}
	}
	for p := range descriptions {
		if !known[p] {
			t.Errorf("%s is described and cannot be granted", p)
		}
	}
}
