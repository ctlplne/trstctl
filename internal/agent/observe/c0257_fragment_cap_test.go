// SPDX-License-Identifier: BUSL-1.1

package observe

import (
	"net/netip"
	"testing"
	"time"
)

// C0257: a flood of tiny fragments of one datagram is dropped at a per-datagram
// bound, counted, instead of growing the range list without limit.
func TestC0257PerDatagramFragmentBound(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	var st Stats
	r := newReassembler()
	dropped := false
	for i := 0; i < maxFragmentsPerDatagram+1; i++ {
		pkt := ipPacket{proto: 6, payload: make([]byte, 8), frag: &ipFragment{id: 7, offset: i * 8, more: true}}
		r.add(pkt, now, &st)
		if len(r.pending) == 0 {
			dropped = true
			break
		}
		if buf := r.pending[fragmentKey{proto: 6, id: 7}]; buf != nil && len(buf.ranges) > maxFragmentsPerDatagram {
			t.Fatalf("ranges grew to %d", len(buf.ranges))
		}
	}
	if !dropped || st.FragmentsDropped != 1 {
		t.Fatalf("datagram not dropped at the bound: dropped=%v stats=%+v", dropped, st)
	}
}

// C0257: one source cannot fill the reassembly table; another source still gets a slot.
func TestC0257PerSourceReassemblySlots(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	var st Stats
	r := newReassembler()
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	for id := 0; id < maxReassembliesPerSource+5; id++ {
		r.add(ipPacket{src: a, proto: 6, payload: make([]byte, 8), frag: &ipFragment{id: uint32(id), more: true}}, now, &st)
	}
	if len(r.pending) != maxReassembliesPerSource || st.FragmentsDropped != 5 {
		t.Fatalf("held %d slots, dropped %d; want %d and 5", len(r.pending), st.FragmentsDropped, maxReassembliesPerSource)
	}
	r.add(ipPacket{src: b, proto: 6, payload: make([]byte, 8), frag: &ipFragment{id: 1, more: true}}, now, &st)
	if len(r.pending) != maxReassembliesPerSource+1 {
		t.Fatalf("another source was refused a slot: %d held", len(r.pending))
	}
}
