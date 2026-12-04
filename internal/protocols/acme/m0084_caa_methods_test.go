// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"errors"
	"testing"
)

type m0084Policy struct{ domains []string }

func (p *m0084Policy) AllowedMethods(context.Context, string, string) ([]string, bool, error) {
	return []string{ChallengeHTTP01}, true, nil
}

func (p *m0084Policy) CheckDNS01CAA(_ context.Context, _ string, domain string) error {
	p.domains = append(p.domains, domain)
	return errors.New("caa denies")
}

// M0084: the tenant CAA policy is consulted for non-DNS-01 methods too.
func TestM0084ManagedCAAAppliesToAllMethods(t *testing.T) {
	p := &m0084Policy{}
	s := New(nil, AcceptAll{}).WithDomainValidationPolicy(p)
	if err := s.checkManagedCAA(context.Background(), "host.example.test"); err == nil {
		t.Fatal("CAA denial was not surfaced")
	}
	if len(p.domains) != 1 {
		t.Fatalf("policy consulted %d times", len(p.domains))
	}
	if err := New(nil, AcceptAll{}).checkManagedCAA(context.Background(), "host.example.test"); err != nil {
		t.Fatalf("no policy must not fail: %v", err)
	}
}
