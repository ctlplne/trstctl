// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"net"
	"testing"
)

// TestC0434TranslationPrefixesAreJudgedAsEmbeddedIPv4 pins that an IPv4
// address inside NAT64, 6to4, Teredo or IPv4-compatible IPv6 is blocked when
// the IPv4 it reaches is internal, and that reserved ranges are refused.
func TestC0434TranslationPrefixesAreJudgedAsEmbeddedIPv4(t *testing.T) {
	blocked := []string{
		"64:ff9b::a00:5", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::c0a8:1",
		"2002:0a00:0005::1", "2002:7f00:1::1",
		"2001:0:4136:e378:8000:63bf:f5ff:fffa", // Teredo client 10.0.0.5
		"::a00:5", "fec0::1", "168.63.129.16", "100.100.100.200", "198.18.0.1", "240.0.0.1", "0.1.2.3",
		"192.0.0.9",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !BlockedIP(ip) {
			t.Errorf("BlockedIP(%s) = false, want true", s)
		}
		if !HardBlockedIP(ip) && (s == "64:ff9b::a9fe:a9fe" || s == "168.63.129.16" || s == "fec0::1") {
			t.Errorf("HardBlockedIP(%s) = false, want true", s)
		}
	}
	for _, s := range []string{"64:ff9b::0808:0808", "2002:0808:0808::1", "8.8.8.8", "2606:4700::1111"} {
		if BlockedIP(net.ParseIP(s)) {
			t.Errorf("BlockedIP(%s) = true, want false", s)
		}
	}
}
