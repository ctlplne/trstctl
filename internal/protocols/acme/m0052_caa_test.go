// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/protocols/acme"
)

// M0052: RFC 8657 accounturi/validationmethods parameters are not silently
// ignored; a record that carries them does not authorize an unaware checker.
func TestM0052CAAAccountParametersFailClosed(t *testing.T) {
	for _, v := range []string{
		"ca.test; accounturi=https://ca.test/acct/1",
		"ca.test;validationmethods=dns-01",
		"ca.test; AccountURI = https://ca.test/acct/1",
	} {
		c := acme.CAAChecker{
			Resolver:     fakeCAA{m: map[string][]acme.CAARecord{"example.com": {issue(v)}}},
			IssuerDomain: "ca.test",
		}
		if err := c.Check(context.Background(), "example.com", false); err == nil {
			t.Fatalf("record %q authorized issuance without account/method knowledge", v)
		}
	}
	c := acme.CAAChecker{
		Resolver:     fakeCAA{m: map[string][]acme.CAARecord{"example.com": {issue("ca.test; note=x")}}},
		IssuerDomain: "ca.test",
	}
	if err := c.Check(context.Background(), "example.com", false); err != nil {
		t.Fatalf("plain parameter should still authorize: %v", err)
	}
}
