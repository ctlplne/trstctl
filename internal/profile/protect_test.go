// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"strings"
	"testing"
	"time"
)

func TestRuleThatProtectsNamesAsksWhoeverAsks(t *testing.T) {
	protect := CertificateProfile{Name: "web", RequiresApproval: true, ApprovalCovers: ApprovalCoversNames,
		AllowedDNSSuffixes: []string{"shop.example.com"},
		ApprovalExceptions: []ApprovalException{{By: "acme:shop", Names: []string{"shop.example.com"}}}}
	rules := []CertificateProfile{protect, {Name: "lax"}}
	for _, c := range []struct {
		name, rule, by string
		asked          []string
		renewal        bool
		want           bool
	}{
		{"another rule", "lax", "alice", []string{"shop.example.com"}, false, true},
		{"no rule, upper case and a dot", "", "alice", []string{"SHOP.example.com."}, false, true},
		{"a wildcard over the name", "lax", "alice", []string{"*.example.com"}, false, true},
		{"a name it does not cover", "lax", "alice", []string{"other.example.com"}, false, false},
		{"the excepted requester", "web", "acme:shop", []string{"shop.example.com"}, false, false},
		{"the excepted requester adds a name", "web", "acme:shop", []string{"shop.example.com", "pay.shop.example.com"}, false, true},
		{"a renewal", "web", "alice", []string{"shop.example.com"}, true, false},
	} {
		verdict := JudgeNames(rules, NameAsk{Names: AskedFromNames(c.asked...), Rule: c.rule, By: c.by, Renewal: c.renewal}, time.Now())
		if got := verdict.RequiresApproval(c.rule == "web"); got != c.want {
			t.Errorf("%s: second person = %v, want %v (%+v)", c.name, got, c.want, verdict)
		}
	}
}

func TestRuleFromBeforeKeepsWhatItDidAndSaysWhoElseGetsItsNames(t *testing.T) {
	old := CertificateProfile{Name: "web", RequiresApproval: true, AllowedDNSSuffixes: []string{"example.com"}}
	rules := []CertificateProfile{old, {Name: "lax", AllowedProtocols: []string{"acme"}}, {Name: "apart", AllowedDNSSuffixes: []string{"example.net"}}}
	if v := JudgeNames(rules, NameAsk{Names: AskedFromNames("a.example.com"), Rule: "lax"}, time.Now()); v.Rule != "" {
		t.Fatalf("an older rule started to protect its names: %+v", v)
	}
	ways := OpenWays(rules, "web", time.Now())
	if len(ways) != 2 || ways[0] != "The rule “lax” gives the same names to one person alone, through acme." {
		t.Fatalf("open ways = %q", ways)
	}
	old.ApprovalCovers = ApprovalCoversNames
	if ways := OpenWays([]CertificateProfile{old, {Name: "lax"}}, "web", time.Now()); ways != nil {
		t.Fatalf("a rule that protects its names has open ways: %q", ways)
	}
}

// The approval of a rule for every name must not hold up every certificate of the
// organization: only a rule that says its names protects them.
func TestARuleForEveryNameProtectsNone(t *testing.T) {
	all := CertificateProfile{Name: "careful", RequiresApproval: true, ApprovalCovers: ApprovalCoversNames, MaxValidity: Duration(time.Hour)}
	if err := all.ValidateDefinition(); err == nil || !strings.Contains(err.Error(), "needs the names") {
		t.Fatalf("a rule for every name that protects names = %v, want a refusal", err)
	}
	all.ApprovalCovers = ApprovalCoversRule
	if err := all.ValidateDefinition(); err != nil {
		t.Fatal(err)
	}
	rules := []CertificateProfile{all, {Name: "web"}}
	if v := JudgeNames(rules, NameAsk{Names: AskedFromNames("shop.example.com"), Rule: "web"}, time.Now()); v.Rule != "" {
		t.Fatalf("another rule's certificate waits for %q", v.Rule)
	}
	if ways := OpenWays(rules, "careful", time.Now()); len(ways) != 1 || !strings.Contains(ways[0], "for every name") {
		t.Fatalf("open ways = %q", ways)
	}
}
