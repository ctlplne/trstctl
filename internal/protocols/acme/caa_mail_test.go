// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"testing"
)

type staticCAA map[string][]CAARecord

func (s staticCAA) LookupCAA(_ context.Context, name string) ([]CAARecord, error) {
	return s[name], nil
}

// RFC 9495: a mail certificate is governed by issuemail alone. A CAA set
// without that property places no limit on mail, whatever issue says.
func TestCAAMailUsesIssuemailOnly(t *testing.T) {
	resolver := staticCAA{
		"web-only.example":  {{Tag: "issue", Value: "other.example"}},
		"mail-ours.example": {{Tag: "issue", Value: "other.example"}, {Tag: "issuemail", Value: "ca.example"}},
		"mail-none.example": {{Tag: "issuemail", Value: ";"}},
	}
	mail := CAAChecker{Resolver: resolver, IssuerDomain: "ca.example", Mail: true}
	if err := mail.Check(context.Background(), "web-only.example", false); err != nil {
		t.Fatalf("a CAA set with no issuemail restricted mail: %v", err)
	}
	if err := mail.Check(context.Background(), "mail-ours.example", false); err != nil {
		t.Fatalf("issuemail naming this CA was refused: %v", err)
	}
	if err := mail.Check(context.Background(), "mail-none.example", false); err == nil {
		t.Fatal("issuemail \";\" did not forbid a mail certificate")
	}
	web := CAAChecker{Resolver: resolver, IssuerDomain: "ca.example"}
	if err := web.Check(context.Background(), "mail-ours.example", false); err == nil {
		t.Fatal("issuemail authorized a server certificate")
	}
}
