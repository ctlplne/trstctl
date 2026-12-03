// SPDX-License-Identifier: BUSL-1.1

package observe

import (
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
