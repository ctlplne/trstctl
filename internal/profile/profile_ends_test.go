// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"strings"
	"testing"
	"time"
)

// A rule with an end date issues until it and nothing after, and says so with the date.
func TestRuleWithAnEndDateIssuesNothingAfterIt(t *testing.T) {
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	rule := CertificateProfile{Name: "legacy-2048", Version: 2, AllowedKeyAlgorithms: []string{"RSA"}, MinRSABits: 2048, EndsAt: &end}
	request := Request{KeyAlgorithm: "RSA", KeyBits: 2048, TTL: 24 * time.Hour, Now: end.Add(-time.Hour)}
	if err := rule.Validate(request); err != nil {
		t.Fatalf("before its end the rule refuses: %v", err)
	}
	request.Now = end
	err := rule.Validate(request)
	if err == nil || !strings.Contains(err.Error(), "ended on 2027-03-01") || !strings.Contains(err.Error(), "issues nothing") {
		t.Fatalf("after its end the refusal is %v", err)
	}
	standing := CertificateProfile{Name: "standing", Version: 1, AllowedKeyAlgorithms: []string{"RSA"}, MinRSABits: 2048}
	if err := standing.Validate(request); err != nil {
		t.Fatalf("a rule with no end refuses: %v", err)
	}
}

func TestRuleEndsWithinTheWarningWindow(t *testing.T) {
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	rule := CertificateProfile{EndsAt: &end}
	window := 14 * 24 * time.Hour
	for when, want := range map[time.Time]bool{
		end.Add(-15 * 24 * time.Hour): false, end.Add(-13 * 24 * time.Hour): true, end.Add(time.Hour): false,
	} {
		if got := rule.EndsWithin(when, window); got != want {
			t.Errorf("at %s EndsWithin = %v, want %v", when.Format("2006-01-02"), got, want)
		}
	}
	if (CertificateProfile{}).EndsWithin(end, window) {
		t.Error("a rule with no end ends within the window")
	}
}
