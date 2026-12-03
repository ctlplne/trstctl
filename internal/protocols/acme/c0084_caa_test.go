// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/protocols/acme"
)

// C0084: a truncated CAA answer must not be read as "no CAA".
func TestC0084TruncatedCAAAnswerFailsClosed(t *testing.T) {
	addr := serveCAADNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Truncated = true
		_ = w.WriteMsg(msg)
	})
	resolver := acme.DNSCAAResolver{Server: addr, Timeout: 500 * time.Millisecond}
	if records, err := resolver.LookupCAA(context.Background(), "example.test"); err == nil {
		t.Fatalf("truncated reply accepted as %+v", records)
	}
}

type staticCAA []acme.CAARecord

func (s staticCAA) LookupCAA(context.Context, string) ([]acme.CAARecord, error) { return s, nil }

// C0084: an unknown property with the critical flag forbids issuance.
func TestC0084UnknownCriticalCAAPropertyBlocksIssuance(t *testing.T) {
	c := acme.CAAChecker{Resolver: staticCAA{
		{Tag: "issue", Value: "trstctl.example"},
		{Flag: 128, Tag: "futureprop", Value: "x"},
	}, IssuerDomain: "trstctl.example"}
	if err := c.Check(context.Background(), "a.example.test", false); err == nil {
		t.Fatal("critical unknown CAA property was ignored")
	}
}
