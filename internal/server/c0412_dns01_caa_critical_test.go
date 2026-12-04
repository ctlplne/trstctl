// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

type c0412CAAResolver map[string][]acme.CAARecord

func (r c0412CAAResolver) LookupCAA(_ context.Context, name string) ([]acme.CAARecord, error) {
	return r[name], nil
}

// C0412: the dns-01 automation's live CAA gate honors the issuer-critical flag:
// an unknown critical property blocks issuance even when issue names the issuer.
func TestC0412DNS01AutomationHonorsCriticalCAAFlag(t *testing.T) {
	cfg := store.ACMEDNS01ProviderConfig{CAAIssuerDomain: "ca.example"}
	allow := acme.CAARecord{Tag: "issue", Value: "ca.example"}
	a := &servedACMEDNS01Automation{caaResolver: c0412CAAResolver{
		"a.example": {allow},
		"b.example": {allow, {Flag: 0x80, Tag: "futuretag", Value: "x"}},
		"c.example": {allow, {Flag: 0, Tag: "futuretag", Value: "x"}},
	}}
	ctx := context.Background()
	if err := a.enforceLiveCAA(ctx, "a.example", cfg); err != nil {
		t.Fatalf("plain issue record refused: %v", err)
	}
	if err := a.enforceLiveCAA(ctx, "b.example", cfg); err == nil || !strings.Contains(err.Error(), "critical") {
		t.Fatalf("critical unknown property: err = %v, want refusal", err)
	}
	if err := a.enforceLiveCAA(ctx, "c.example", cfg); err != nil {
		t.Fatalf("non-critical unknown property refused: %v", err)
	}
}
