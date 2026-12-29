// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/netip"
	"testing"

	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// lookThrough makes the propagation wait ask resolver where zones are, and
// reaches the name servers of the lab at their published ports. named says
// that the operator set this resolver; otherwise it stands for the system's.
func lookThrough(t *testing.T, h *servedHarness, resolver string, named bool, address func(netip.Addr) string) {
	t.Helper()
	h.srv.acmeDNS01.zones = &acmesrv.AuthoritativeDNS{Resolver: resolver, Address: address,
		AllowPrivate: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	h.srv.acmeDNS01.txtResolvers = []acmesrv.Resolver{acmesrv.NewValidationResolver(resolver)}
	h.srv.acmeDNS01.caaResolver = acmesrv.DNSCAAResolver{Server: resolver}
	h.srv.acmeDNS01.resolverNamed = named
}
