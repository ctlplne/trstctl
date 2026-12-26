// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

// ProcessEgressPolicy is the install-wide outbound rule every SSRF-safe client
// and dial control consults (C0426). The air-gap guard implements it, so a
// client built without the guard is still held to the operator's allowlist.
type ProcessEgressPolicy interface {
	// CheckHost judges the destination as the caller named it: a DNS name or
	// a literal address, without the port.
	CheckHost(host string) error
	// CheckAddr judges a resolved address for a dial that has no vetted name.
	CheckAddr(addr netip.Addr) error
}

type processEgressHolder struct{ policy ProcessEgressPolicy }

var processEgress atomic.Pointer[processEgressHolder]

// SetProcessEgressPolicy installs the policy, or removes it with nil. The
// control plane installs the air-gap guard at startup when air-gap mode is on.
func SetProcessEgressPolicy(p ProcessEgressPolicy) {
	if p == nil {
		processEgress.Store(nil)
		return
	}
	processEgress.Store(&processEgressHolder{policy: p})
}

func processEgressPolicy() ProcessEgressPolicy {
	if h := processEgress.Load(); h != nil {
		return h.policy
	}
	return nil
}

func checkProcessEgressHost(address string) error {
	p := processEgressPolicy()
	if p == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	return p.CheckHost(host)
}

func checkProcessEgressAddr(address string) error {
	p := processEgressPolicy()
	if p == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return p.CheckHost(host)
	}
	return p.CheckAddr(addr.Unmap())
}

// SafeDialContext returns a dial function for a non-HTTP client (a database,
// KMIP, DNS update or raw TLS connection): the named destination is checked
// against the process egress policy, and every resolved address against the
// SSRF denylist with the given private-range allowances.
func SafeDialContext(timeout time.Duration, opts SafeClientOptions) func(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout, Resolver: opts.Resolver, Control: func(_ string, address string, _ syscall.RawConn) error {
		return safeDialControl(opts, address)
	}}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := checkProcessEgressHost(address); err != nil {
			return nil, err
		}
		if opts.ExactNames {
			address = ExactAddress(address)
		}
		return d.DialContext(ctx, network, address)
	}
}
