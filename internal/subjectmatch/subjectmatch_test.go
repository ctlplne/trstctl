// SPDX-License-Identifier: BUSL-1.1

package subjectmatch

import "testing"

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, value string
		want           bool
	}{
		{"ns/payments/sa/api", "ns/payments/sa/api", true},
		{"ns/payments/sa/api", "ns/payments/sa/api2", false},
		{"ns/payments/sa/*", "ns/payments/sa/api", true},
		{"ns/payments/sa/*", "ns/shipping/sa/api", false},
		{"repo:org/name:*", "repo:org/name:ref:refs/heads/main", true},
		{"repo:org/name:*", "repo:org/name-evil:ref:refs/heads/main", false},
		{"*@corp.example", "mia@corp.example", true},
		{"*@corp.example", "mia@corp.example.attacker.test", false},
		{"a*b*a", "aba", true},
		{"a*a", "a", false},
		{"*", "", true},
	} {
		if got := Match(c.pattern, c.value); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
	if Any(nil, "x") || Bounds("**") || !Bounds("a*") {
		t.Fatal("an empty list or a pattern of stars must not bound anything")
	}
}
