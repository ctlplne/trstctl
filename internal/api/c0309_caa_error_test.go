// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net"
	"strings"
	"testing"
)

// TestC0309CAALookupFailureDoesNotLeakResolverAddresses proves the preflight
// detail names only the failure class, never the control plane's source or the
// recursive resolver's address.
func TestC0309CAALookupFailureDoesNotLeakResolverAddresses(t *testing.T) {
	lookupErr := &net.OpError{Op: "read", Net: "udp",
		Source: &net.UDPAddr{IP: net.ParseIP("10.1.2.3"), Port: 40000},
		Addr:   &net.UDPAddr{IP: net.ParseIP("10.9.8.7"), Port: 53},
		Err:    &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	check, _ := caaPolicyCheck(context.Background(), preflightCAAResolver{err: lookupErr}, "api.example.test", false, "trstctl.example")
	if check.Status != "fail" {
		t.Fatalf("status = %q", check.Status)
	}
	for _, leak := range []string{"10.1.2.3", "10.9.8.7", "40000", ":53"} {
		if strings.Contains(check.Detail, leak) {
			t.Fatalf("detail leaks %q: %s", leak, check.Detail)
		}
	}
}
