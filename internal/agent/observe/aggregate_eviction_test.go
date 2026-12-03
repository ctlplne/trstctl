// SPDX-License-Identifier: BUSL-1.1

package observe

import (
	"net/netip"
	"testing"
	"time"
)

func plaintextEvent(n int, at time.Time) Event {
	return Event{
		Server: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(n >> 8), byte(n)}), 80), // #nosec G115 -- test index stays below 65536 (CWE-190)
		Client: netip.MustParseAddr("192.0.2.1"), At: at,
		Obs: Observation{Plaintext: true, PlaintextKind: "http"},
	}
}

// C0199: forged single segments fill the table, but items already reported are
// evicted, oldest first, so a new endpoint is still recorded; items not yet
// reported are never evicted.
func TestAggregateEvictsReportedItemsWhenFullC0199(t *testing.T) {
	g := NewAggregate(8)
	base := time.Unix(1_900_000_000, 0)
	for i := 0; i < 8; i++ {
		g.Add(plaintextEvent(i, base.Add(time.Duration(i)*time.Second)))
	}
	if items, _ := g.Changed(); len(items) != 8 {
		t.Fatalf("first report has %d items, want 8", len(items))
	}
	g.Add(plaintextEvent(100, base.Add(time.Minute)))
	items, dropped := g.Changed()
	if len(items) != 1 || dropped != 0 {
		t.Fatalf("a new endpoint on a full, fully reported table: items=%d dropped=%d, want it recorded", len(items), dropped)
	}
	// Fill with unreported items: nothing may be evicted, so the overflow is counted.
	for i := 200; i < 220; i++ {
		g.Add(plaintextEvent(i, base.Add(2*time.Minute)))
	}
	if _, dropped := g.Changed(); dropped == 0 {
		t.Fatal("overflow of unreported items was not counted")
	}
}
