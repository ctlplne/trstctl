// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0307MemberUpsertKeepsSCIMSource proves a member upsert cannot detach a
// directory-owned member unless a full administrator explicitly asks to.
func TestC0307MemberUpsertKeepsSCIMSource(t *testing.T) {
	cases := []struct {
		existing, requested string
		admin, want         bool
	}{
		{"scim", "", false, true},
		{"scim", "manual", false, true},
		{"scim", "", true, true},
		{"scim", "manual", true, false},
		{"manual", "", false, false},
		{"manual", "manual", true, false},
	}
	for _, c := range cases {
		if got := memberKeepsSCIMSource(c.existing, c.requested, c.admin); got != c.want {
			t.Errorf("existing %q requested %q admin %v: keeps scim = %v, want %v", c.existing, c.requested, c.admin, got, c.want)
		}
	}
}
