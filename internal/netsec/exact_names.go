// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"context"
	"net"
	"strings"
)

// ExactName is name in the form that a resolver asks exactly as it stands. For
// any other form Go's resolver also tries the search domains of the machine, in
// a Kubernetes pod even before the name itself. A check of who controls a name
// must not do that: beside a service "example" in a namespace "com", a pod finds
// app.example.com inside the cluster. A host of one label exists only in a
// search domain, so it stays as it is.
func ExactName(name string) string {
	host := name
	for strings.HasPrefix(host, "_") {
		_, host, _ = strings.Cut(host, ".")
	}
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".") || net.ParseIP(host) != nil {
		return name
	}
	return name + "."
}

// ExactAddress is ExactName for the host of a host:port address.
func ExactAddress(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	return net.JoinHostPort(ExactName(host), port)
}

// ExactResolver asks for exactly the names it is given. The zero value asks the
// system's resolver.
type ExactResolver struct{ Resolver *net.Resolver }

// LookupTXT reads the TXT records of name.
func (r ExactResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.Resolver.LookupTXT(ctx, ExactName(name))
}

// LookupCNAME follows the aliases of name.
func (r ExactResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return r.Resolver.LookupCNAME(ctx, ExactName(name))
}

// LookupMX reads the mail servers of name.
func (r ExactResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.Resolver.LookupMX(ctx, ExactName(name))
}

// LookupIPAddr reads the addresses of host.
func (r ExactResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.Resolver.LookupIPAddr(ctx, ExactName(host))
}
