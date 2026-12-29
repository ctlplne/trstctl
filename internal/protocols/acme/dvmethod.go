// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/netsec"
)

// Validators routes a challenge to the validator for its type. It is the
// production validator: each of the three DV methods is validated for real, and
// an unconfigured or unknown method fails closed — there is no
// accept-everything path.
type Validators struct {
	HTTP01    Validator
	DNS01     Validator
	TLSALPN01 Validator
	// DNSPersist01 checks dns-persist-01 records (P1). It needs the requesting
	// account, so the server calls it directly rather than through Validate.
	DNSPersist01 DNSPersistValidator
	// Network is what the validators may reach and ask.
	Network ValidationNetwork
}

// DefaultValidators wires the real validators for all three DV methods (HTTP-01,
// DNS-01, TLS-ALPN-01), each with its default network seam.
func DefaultValidators() Validators {
	return Validators{
		HTTP01:    HTTP01Validator{},
		DNS01:     DNS01Validator{},
		TLSALPN01: TLSALPN01Validator{},
	}
}

// ValidationNetwork is the operator's allowance for validation on their own
// network. The zero value is the default: public addresses only, system resolver.
type ValidationNetwork struct {
	// PrivateCIDRs are private or loopback networks that http-01 and
	// tls-alpn-01 may connect to. Nothing else that is not public is reachable.
	PrivateCIDRs []netip.Prefix
	// Resolver answers the lookups of validation when it is set, and
	// ResolverAddr is where it asks.
	Resolver     *net.Resolver
	ResolverAddr string
}

// own says that validation may reach the operator's own network or asks their
// own resolver, so that an answer need not have come from the internet.
func (n ValidationNetwork) own() bool { return len(n.PrivateCIDRs) > 0 || n.Resolver != nil }

// NewValidationResolver returns a resolver that asks the DNS server at addr
// (host:port) over UDP, falling back to TCP for large answers.
func NewValidationResolver(addr string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	}
}

// ValidatorsFor wires the real validators like DefaultValidators, with the
// operator's allowance for private networks and their own resolver applied to
// http-01, tls-alpn-01 and the DNS lookups.
func ValidatorsFor(n ValidationNetwork) Validators {
	opts := netsec.SafeClientOptions{AllowPrivateCIDRs: n.PrivateCIDRs, Resolver: n.Resolver, ExactNames: true}
	v := Validators{
		Network: n,
		HTTP01:  HTTP01Validator{Client: netsec.SafeClientWithOptions(5*time.Second, opts)},
		DNS01:   DNS01Validator{},
		TLSALPN01: TLSALPN01Validator{Prober: func(ctx context.Context, addr string) (tlsprobe.Result, error) {
			probe := []tlsprobe.Option{
				tlsprobe.WithALPN(tlsprobe.ACMETLSALPNProto),
				tlsprobe.WithDialControl(netsec.SafeDialControlWithOptions(opts)),
			}
			if n.Resolver != nil {
				probe = append(probe, tlsprobe.WithResolver(n.Resolver))
			}
			return probeExactName(ctx, addr, probe...)
		}},
	}
	if n.Resolver != nil {
		dns := netsec.ExactResolver{Resolver: n.Resolver}
		v.DNS01, v.DNSPersist01.Resolver = DNS01Validator{Resolver: dns}, dns
	}
	return v
}

// alias is the name that name is a CNAME of, asked of the resolver that dns-01
// validation uses, or "" when it is none or cannot be read.
func (m Validators) alias(ctx context.Context, name string) string {
	validator, ok := m.DNS01.(DNS01Validator)
	if !ok {
		return ""
	}
	var resolver any = validator.Resolver
	if validator.Resolver == nil {
		resolver = netsec.ExactResolver{}
	}
	lookup, ok := resolver.(interface {
		LookupCNAME(context.Context, string) (string, error)
	})
	if !ok {
		return ""
	}
	target, err := lookup.LookupCNAME(ctx, name)
	if target = strings.TrimSuffix(target, "."); err != nil || strings.EqualFold(target, strings.TrimSuffix(name, ".")) {
		return ""
	}
	return target
}

// Validate dispatches to the per-type validator. An unknown type, or a type
// whose validator is not configured, is an error (fail closed).
func (m Validators) Validate(ctx context.Context, challengeType, domain, token, keyAuth string) error {
	var v Validator
	switch challengeType {
	case ChallengeHTTP01:
		v = m.HTTP01
	case ChallengeDNS01:
		v = m.DNS01
	case ChallengeTLSALPN01:
		v = m.TLSALPN01
	case ChallengeDNSPersist01:
		return fmt.Errorf("acme: %s is checked against the requesting account, not by this dispatcher (fail closed)", challengeType)
	default:
		return fmt.Errorf("acme: unknown challenge type %q", challengeType)
	}
	if v == nil {
		return fmt.Errorf("acme: %s validation is not configured (fail closed)", challengeType)
	}
	return v.Validate(ctx, challengeType, domain, token, keyAuth)
}

// MethodContext describes what is known about an identifier, so the right DV
// method can be selected automatically (S8b.13).
type MethodContext struct {
	Domain          string // the identifier, e.g. "example.com" or "*.example.com"
	Wildcard        bool   // a wildcard identifier (only DNS-01 can issue these)
	Port80Reachable bool   // can the CA reach :80 for HTTP-01?
	DNSManaged      bool   // can trstctl publish the DNS-01 TXT record?
	Override        string // explicit method from profile/policy; wins when set
}

// SelectMethod chooses the domain-validation method by context and returns the
// method plus a human-readable rationale to record in the audit trail (AN-2):
// DNS-01 for wildcards, TLS-ALPN-01 where port 80 is closed, HTTP-01 otherwise —
// overridable by profile/policy. It fails closed when no method can satisfy the
// request.
func SelectMethod(c MethodContext) (method, rationale string, err error) {
	if c.Override != "" {
		if !knownMethod(c.Override) {
			return "", "", fmt.Errorf("acme: unknown DV method override %q", c.Override)
		}
		return c.Override, "policy/profile override", nil
	}
	switch {
	case c.Wildcard:
		if !c.DNSManaged {
			return "", "", fmt.Errorf("acme: wildcard %q requires DNS-01, but the zone is not managed", c.Domain)
		}
		return ChallengeDNS01, "wildcard identifier — only DNS-01 can issue wildcards", nil
	case !c.Port80Reachable:
		if c.DNSManaged {
			return ChallengeDNS01, "port 80 unreachable and DNS managed — DNS-01", nil
		}
		return ChallengeTLSALPN01, "port 80 unreachable — TLS-ALPN-01 over :443", nil
	default:
		return ChallengeHTTP01, "publicly reachable host — HTTP-01", nil
	}
}

func knownMethod(m string) bool {
	switch m {
	case ChallengeHTTP01, ChallengeDNS01, ChallengeTLSALPN01, ChallengeDNSPersist01:
		return true
	default:
		return false
	}
}
