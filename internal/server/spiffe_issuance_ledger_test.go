// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"
)

// The ledger keeps the newest SVID per entry the settings name, and nothing for any other ID.
func TestSPIFFEIssuanceLedgerKeepsTheNewestCertificatePerEntry(t *testing.T) {
	l := newSPIFFEIssuanceLedger([]string{"spiffe://example.org/payments"})
	l.record("spiffe://example.org/payments", spiffeIssuance{Serial: "01", Agent: "host-a", NotAfter: time.Unix(100, 0)})
	l.record("spiffe://example.org/payments", spiffeIssuance{Serial: "02", Agent: "host-b", NotAfter: time.Unix(200, 0)})
	l.record("spiffe://example.org/stranger", spiffeIssuance{Serial: "03"})
	got, ok := l.lastFor("spiffe://example.org/payments")
	if !ok || got.Serial != "02" || got.Agent != "host-b" || got.Delivered != 2 {
		t.Fatalf("last = %+v, %v", got, ok)
	}
	if _, ok := l.lastFor("spiffe://example.org/stranger"); ok {
		t.Fatal("an ID that no entry names was kept")
	}
	if name := agentNameFromNode("spiffe://trstctl/tenant/t1/agent/host-a"); name != "host-a" {
		t.Fatalf("agent name = %q", name)
	}
}
