// SPDX-License-Identifier: BUSL-1.1

package privacy

import "testing"

func TestValidSubjectSelector(t *testing.T) {
	for _, tc := range []struct {
		subject string
		want    bool
	}{
		{"alice@example.com", true},
		{"203.0.113.44", true},
		{"Amy", true},
		{"ábc", true},
		{"{", false},
		{"e", false},
		{"...", false},
		{" alice ", false},
	} {
		if got := ValidSubjectSelector(tc.subject); got != tc.want {
			t.Errorf("ValidSubjectSelector(%q) = %t, want %t", tc.subject, got, tc.want)
		}
	}
}
