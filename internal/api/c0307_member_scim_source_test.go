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

// A member source is the operator's short label; the baseline's own label and
// anything that is not a lowercase token is refused.
func TestC0307MemberSourceLabel(t *testing.T) {
	for label, want := range map[string]bool{"": true, "manual": true, "scim": true, "ldap": true, "local": true,
		"baseline": false, "LDAP": false, "a b": false, "x\ny": false, "0123456789012345678901234567890123": false} {
		if validMemberSourceLabel(label) != want {
			t.Errorf("validMemberSourceLabel(%q) = %v, want %v", label, !want, want)
		}
	}
}
