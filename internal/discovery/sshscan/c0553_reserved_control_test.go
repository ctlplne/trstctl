// SPDX-License-Identifier: BUSL-1.1

package sshscan

import "testing"

// C0553: the dial control judges the address a hostname resolved to by the
// same reserved-range policy as a literal-IP target.
func TestC0553ResolvedAddressFollowsReservedRangePolicy(t *testing.T) {
	for _, tc := range []struct {
		addr                    string
		rfc1918, loopback, deny bool
	}{
		{"127.0.0.1:443", false, false, true},
		{"127.0.0.1:443", false, true, false},
		{"100.64.0.1:443", true, true, true}, // CGNAT is never liftable
		{"10.0.0.5:443", false, false, true},
		{"10.0.0.5:443", true, false, false},
		{"[fd00::1]:443", true, true, true}, // ULA is never liftable
		{"8.8.8.8:443", false, false, false},
	} {
		err := reservedRangeControl(tc.rfc1918, tc.loopback, nil)("tcp", tc.addr, nil)
		if (err != nil) != tc.deny {
			t.Errorf("%s rfc1918=%v loopback=%v: err=%v, want deny=%v", tc.addr, tc.rfc1918, tc.loopback, err, tc.deny)
		}
	}
}
