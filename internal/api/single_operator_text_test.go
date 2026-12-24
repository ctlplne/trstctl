// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestSoleOperatorUnavailableTextSaysWhichReasonHolds(t *testing.T) {
	cases := []struct {
		name    string
		d       store.SingleOperatorDiagnosis
		subject string
		want    []string
		not     []string
	}{
		{"mode off", store.SingleOperatorDiagnosis{Operators: []string{"jane"}, SubjectOperates: true}, "jane",
			[]string{"has not turned single-operator mode on", "--enabled=true"}, []string{"another member"}},
		{"token of another subject", store.SingleOperatorDiagnosis{Enabled: true, Operators: []string{"jane"}}, "bootstrap-admin",
			[]string{`"bootstrap-admin"`, `"jane"`, "token create"}, []string{"has not turned"}},
		{"second operator", store.SingleOperatorDiagnosis{Enabled: true, Operators: []string{"jane", "omar"}, SubjectOperates: true}, "jane",
			[]string{"another member can operate this tenant (omar)"}, []string{"has not turned"}},
		{"zero trust", store.SingleOperatorDiagnosis{Enabled: true, ZeroTrust: true}, "jane",
			[]string{"zero-trust approval mode"}, []string{"another member"}},
	}
	for _, c := range cases {
		got := SoleOperatorUnavailableText(c.d, c.subject)
		if !strings.HasPrefix(got, "single-operator approval is not available: ") {
			t.Errorf("%s: %q lost the common prefix", c.name, got)
		}
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not say %q", c.name, got, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: %q says %q", c.name, got, n)
			}
		}
	}
}
