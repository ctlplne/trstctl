// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSCAAResolver resolves live CAA records through the system DNS configuration.
// It performs a single-name lookup; CAAChecker owns the RFC 8659 tree walk and
// authorization semantics.
type DNSCAAResolver struct {
	Server string
	// Servers are tried in order after Server; empty means the system list.
	Servers []string
	Client  *dns.Client
	Timeout time.Duration
}

var _ CAAResolver = DNSCAAResolver{}

// DefaultCAAResolver returns the production live-DNS CAA resolver.
func DefaultCAAResolver() CAAResolver {
	return DNSCAAResolver{}
}

// String names the servers that are asked.
func (r DNSCAAResolver) String() string {
	if server := strings.TrimSpace(r.Server); server != "" {
		return "the resolver " + server
	}
	if len(r.Servers) > 0 {
		return "the resolvers " + strings.Join(r.Servers, ", ")
	}
	return "the system resolver"
}

func (r DNSCAAResolver) LookupCAA(ctx context.Context, name string) ([]CAARecord, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, fmt.Errorf("acme: CAA lookup name is empty")
	}
	servers, err := r.servers()
	if err != nil {
		return nil, err
	}
	// C0084: try each configured nameserver in order; the first usable answer
	// wins, and only when all fail does the lookup fail (closed).
	var lastErr error
	for _, server := range servers {
		out, err := r.lookupAt(ctx, name, server)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (r DNSCAAResolver) lookupAt(ctx context.Context, name, server string) ([]CAARecord, error) {
	client := r.Client
	if client == nil {
		timeout := r.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		client = &dns.Client{Net: "udp", Timeout: timeout}
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeCAA)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, true)
	resp, _, err := client.ExchangeContext(ctx, msg, server)
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.Truncated {
		// C0084: a truncated answer is partial; retry over TCP and fail closed
		// if even that is truncated.
		tcp := &dns.Client{Net: "tcp", Timeout: client.Timeout}
		resp, _, err = tcp.ExchangeContext(ctx, msg, server)
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.Truncated {
			return nil, fmt.Errorf("acme: CAA response for %s is truncated over TCP", name)
		}
	}
	if resp == nil {
		return nil, fmt.Errorf("acme: empty CAA response for %s", name)
	}
	switch resp.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return nil, fmt.Errorf("acme: CAA lookup %s returned DNS rcode %s", name, dns.RcodeToString[resp.Rcode])
	}
	var out []CAARecord
	for _, rr := range resp.Answer {
		caa, ok := rr.(*dns.CAA)
		if !ok {
			continue
		}
		out = append(out, CAARecord{Flag: caa.Flag, Tag: caa.Tag, Value: caa.Value})
	}
	return out, nil
}

func (r DNSCAAResolver) servers() ([]string, error) {
	if server := strings.TrimSpace(r.Server); server != "" || len(r.Servers) > 0 {
		var out []string
		for _, s := range append([]string{server}, r.Servers...) {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, normalizeDNSServer(s, "53"))
			}
		}
		return out, nil
	}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("acme: read system DNS config for CAA lookup: %w", err)
	}
	if len(cfg.Servers) == 0 {
		return nil, fmt.Errorf("acme: system DNS config has no nameserver for CAA lookup")
	}
	port := cfg.Port
	if strings.TrimSpace(port) == "" {
		port = "53"
	}
	out := make([]string, 0, len(cfg.Servers))
	for _, server := range cfg.Servers {
		out = append(out, normalizeDNSServer(server, port))
	}
	return out, nil
}

func normalizeDNSServer(server, defaultPort string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return server
	}
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, defaultPort)
}
