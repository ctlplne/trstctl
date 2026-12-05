// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import "testing"

// C0445: plain http is inside a net.http grant only when a constraint names the
// exact host and a port other than 443. A grant for host:443, a host-only
// constraint and an unconstrained grant all mean https.
func TestCleartextHTTPNeedsAnExplicitHostAndPortGrantC0445(t *testing.T) {
	for name, tc := range map[string]struct {
		grant     Grant
		authority string
		want      bool
	}{
		"unconstrained":          {NewGrant(CapHTTP), "lb.example:8080", false},
		"host only":              {NewGrant(CapHTTP).WithPathPrefix(CapHTTP, "lb.example"), "lb.example:80", false},
		"host and 443":           {NewGrant(CapHTTP).WithPathPrefix(CapHTTP, "lb.example:443"), "lb.example:443", false},
		"another port":           {NewGrant(CapHTTP).WithPathPrefix(CapHTTP, "lb.example:8443"), "lb.example:8080", false},
		"another host":           {NewGrant(CapHTTP).WithPathPrefix(CapHTTP, "other.example:8080"), "lb.example:8080", false},
		"exact host and port":    {NewGrant(CapHTTP).WithPathPrefix(CapHTTP, "LB.example.:8080"), "lb.example:8080", true},
		"capability not granted": {NewGrant().WithPathPrefix(CapNetDial, "lb.example:8080"), "lb.example:8080", false},
	} {
		if got := tc.grant.AllowsCleartextHTTP(tc.authority); got != tc.want {
			t.Errorf("%s: AllowsCleartextHTTP(%q) = %t, want %t", name, tc.authority, got, tc.want)
		}
	}
}
