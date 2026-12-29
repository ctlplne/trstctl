// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/netsec"
)

// A certificate authority looks for a validation record at the name servers of
// the zone, not at whatever resolver sits next to us. AuthoritativeDNS looks in
// the same place: it asks every server of the zone directly and without
// recursion. A recursive resolver is asked only for where the zone is, because
// it remembers a "no such name" for as long as the zone says.

const (
	authoritativeQueryTimeout = 2 * time.Second
	maxNameServers            = 8
	// maxServerAddresses bounds the questions to one server: a zone says how many
	// addresses its servers have.
	maxServerAddresses = 4
	maxDelegationHops  = 8
)

// AuthoritativeDNS finds the name servers of a record and asks them.
type AuthoritativeDNS struct {
	// Resolver is asked where zones are (host:port). Empty means the system's.
	Resolver string
	// Address is where a name server's address is reached; nil means port 53.
	Address func(netip.Addr) string
	// Timeout bounds one question; zero uses two seconds.
	Timeout time.Duration
	// AllowPrivate are the private networks in which a name server may be asked.
	// The zone names the addresses, so none is asked without this right.
	AllowPrivate []netip.Prefix
}

// nameServer is one server of a zone with every address it has.
type nameServer struct {
	name      string
	addresses []string
}

// recordZone is where a record lives.
type recordZone struct {
	name    string // the record, after following CNAMEs
	apex    string // the zone that holds it, "" when none was found
	servers []nameServer
}

// describe says where the zone was looked at, for a person.
func (z recordZone) describe() string {
	names := make([]string, 0, len(z.servers))
	for _, s := range z.servers {
		names = append(names, strings.TrimSuffix(s.name, "."))
	}
	if len(names) == 1 {
		return fmt.Sprintf("the name server %s of the zone %s", names[0], strings.TrimSuffix(z.apex, "."))
	}
	return fmt.Sprintf("the name servers %s of the zone %s", strings.Join(names, ", "), strings.TrimSuffix(z.apex, "."))
}

// serverAnswer is what one name server said about a record.
type serverAnswer struct {
	heard  bool
	values []string
	cname  string      // the record is an alias for this name
	cut    *recordZone // the record lives in a delegated child zone
}

func (a *AuthoritativeDNS) timeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	return authoritativeQueryTimeout
}

// exchange asks server one question over UDP, and over TCP when the answer was
// cut off. A lost datagram is asked for once more.
func (a *AuthoritativeDNS) exchange(ctx context.Context, server, name string, qtype uint16, recurse bool) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = recurse
	msg.SetEdns0(1232, false)
	udp := &dns.Client{Net: "udp", Timeout: a.timeout()}
	resp, _, err := udp.ExchangeContext(ctx, msg, server)
	if err != nil && ctx.Err() == nil {
		resp, _, err = udp.ExchangeContext(ctx, msg, server)
	}
	if err != nil {
		return nil, err
	}
	if resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: a.timeout()}
		if resp, _, err = tcp.ExchangeContext(ctx, msg, server); err != nil {
			return nil, err
		}
		if resp.Truncated {
			return nil, fmt.Errorf("acme: the answer for %s is cut off over TCP too", name)
		}
	}
	return resp, nil
}

// resolve asks the recursive resolver, the next one when one does not answer.
func (a *AuthoritativeDNS) resolve(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	servers, err := DNSCAAResolver{Server: a.Resolver}.servers()
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, server := range servers {
		resp, err := a.exchange(ctx, server, name, qtype, true)
		if err == nil && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
			return resp, nil
		}
		if err == nil {
			err = fmt.Errorf("acme: the resolver answered %s for %s", dns.RcodeToString[resp.Rcode], name)
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// authoritative reports whether the resolver serves the zone itself, and so
// remembers no "no such name" for it.
func (a *AuthoritativeDNS) authoritative(ctx context.Context, apex string) bool {
	if apex == "" {
		return false
	}
	resp, err := a.resolve(ctx, apex, dns.TypeSOA)
	return err == nil && resp.Authoritative
}

// locate finds the zone above name. It never asks the resolver about name
// itself, which may not exist yet.
func (a *AuthoritativeDNS) locate(ctx context.Context, name string) (recordZone, error) {
	name = dns.CanonicalName(name)
	zone := recordZone{name: name}
	labels := dns.SplitDomainName(name)
	var lastErr error
	for i := 1; i < len(labels); i++ {
		candidate := dns.Fqdn(strings.Join(labels[i:], "."))
		resp, err := a.resolve(ctx, candidate, dns.TypeNS)
		if err != nil {
			if ctx.Err() != nil {
				return zone, ctx.Err()
			}
			lastErr = err
			continue
		}
		if names := nsNames(resp.Answer, candidate); len(names) > 0 {
			zone.apex, zone.servers = candidate, a.addresses(ctx, names)
			return zone, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("acme: no name server is known for %s", name)
	}
	return zone, lastErr
}

// nsNames are the name servers that rrs name for owner.
func nsNames(rrs []dns.RR, owner string) []string {
	var names []string
	for _, rr := range rrs {
		if ns, ok := rr.(*dns.NS); ok && strings.EqualFold(ns.Hdr.Name, owner) {
			names = append(names, dns.CanonicalName(ns.Ns))
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	return names[:min(len(names), maxNameServers)]
}

// addresses looks up every name server, IPv4 first.
func (a *AuthoritativeDNS) addresses(ctx context.Context, names []string) []nameServer {
	address := a.Address
	if address == nil {
		address = func(ip netip.Addr) string { return net.JoinHostPort(ip.String(), "53") }
	}
	servers := make([]nameServer, 0, len(names))
	for _, name := range names {
		server := nameServer{name: name}
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			resp, err := a.resolve(ctx, name, qtype)
			if err != nil {
				continue
			}
			for _, rr := range resp.Answer {
				var raw net.IP
				switch record := rr.(type) {
				case *dns.A:
					raw = record.A
				case *dns.AAAA:
					raw = record.AAAA
				default:
					continue
				}
				if ip, ok := netip.AddrFromSlice(raw); ok && len(server.addresses) < maxServerAddresses && a.maySend(ip.Unmap()) {
					server.addresses = append(server.addresses, address(ip.Unmap()))
				}
			}
		}
		servers = append(servers, server)
	}
	return servers
}

// maySend keeps questions away from addresses that no name server of a zone
// can have. The addresses come from whoever runs the zone, so this machine,
// link-local networks with the cloud metadata service, multicast, broadcast and
// unspecified addresses are never asked, and private ones only in a network
// that somebody allowed.
func (a *AuthoritativeDNS) maySend(ip netip.Addr) bool {
	if ip.IsLoopback() || netsec.HardBlockedIP(ip.AsSlice()) {
		return false
	}
	if !ip.IsPrivate() && !sharedAddressSpace.Contains(ip) {
		return true
	}
	return slices.ContainsFunc(a.AllowPrivate, func(network netip.Prefix) bool { return network.Contains(ip) })
}

// sharedAddressSpace is carrier-grade NAT (RFC 6598), which is as internal as a
// private network.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// ask puts the TXT question to one name server.
func (a *AuthoritativeDNS) ask(ctx context.Context, zone recordZone, server nameServer) serverAnswer {
	for _, address := range server.addresses {
		resp, err := a.exchange(ctx, address, zone.name, dns.TypeTXT, false)
		if err != nil || resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			continue
		}
		answer := serverAnswer{}
		for _, rr := range resp.Answer {
			if !strings.EqualFold(rr.Header().Name, zone.name) {
				continue
			}
			switch record := rr.(type) {
			case *dns.CNAME:
				answer.cname = dns.CanonicalName(record.Target)
			case *dns.TXT:
				answer.values = append(answer.values, strings.Join(record.Txt, ""))
			}
		}
		if !resp.Authoritative && answer.cname == "" {
			if cut := delegation(resp.Ns, zone); cut != "" {
				child := recordZone{name: zone.name, apex: cut, servers: a.addresses(ctx, nsNames(resp.Ns, cut))}
				return serverAnswer{heard: true, cut: &child}
			}
			// A server that does not hold the zone says nothing about it.
			continue
		}
		answer.heard = true
		return answer
	}
	return serverAnswer{}
}

// delegation is the child zone that a referral points to.
func delegation(authority []dns.RR, zone recordZone) string {
	for _, rr := range authority {
		owner := dns.CanonicalName(rr.Header().Name)
		if _, ok := rr.(*dns.NS); ok && owner != zone.apex && dns.IsSubDomain(zone.apex, owner) && dns.IsSubDomain(owner, zone.name) {
			return owner
		}
	}
	return ""
}

// askAll asks every server of the zone at the same time.
func (a *AuthoritativeDNS) askAll(ctx context.Context, zone recordZone) []serverAnswer {
	answers := make([]serverAnswer, len(zone.servers))
	var wg sync.WaitGroup
	for i := range zone.servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = a.ask(ctx, zone, zone.servers[i])
		}()
	}
	wg.Wait()
	return answers
}
