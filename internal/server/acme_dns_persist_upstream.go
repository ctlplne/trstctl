// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	acme "trstctl.com/trstctl/internal/protocols/acme"
)

// dns-persist-01 on the upstream client (P1), behind the authority's
// upstream_dns_persist flag. The standing record is published once through
// the same DNS-01 provider config, consent and CAA check as a dns-01 answer,
// and is never retracted: while it names the authority and this account,
// later orders reuse it with no DNS change and no provider call.

// withPersist turns dns-persist-01 on for this authority's binding.
func (b *upstreamDVBinding) withPersist(on bool) *upstreamDVBinding {
	if b != nil {
		b.persist = on
	}
	return b
}

// withPersistIssuer pins the issuer domain name the standing record names
// (P1-L5); empty uses the authority's configured CAA issuer domain.
func (b *upstreamDVBinding) withPersistIssuer(name string) *upstreamDVBinding {
	if b != nil {
		b.persistIssuer = canonicalIssuerDomainName(name)
	}
	return b
}

func canonicalIssuerDomainName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// persistIssuerPattern is a lower-case DNS host name: the only shape an issuer
// domain name may have in a record this server publishes.
var persistIssuerPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// persistIssuerFor picks the issuer domain name the standing record names.
// The operator chooses it: the pinned name, or with no pin the authority's
// configured CAA issuer domain, which is the name the CAA check just above the
// publish authorizes. The authority must list that name. A name the authority
// lists but the operator did not choose is never published and never counts as
// standing, because the authority's responses are not the operator's consent.
func (s *upstreamACMEDNS01Solver) persistIssuerFor(listed []string) (string, []string, error) {
	want, setting := s.persistIssuer, "upstream_dns_persist_issuer"
	if want == "" {
		want, setting = canonicalIssuerDomainName(s.caaIssuerDomain), "caa_issuer_domain"
	}
	if len(want) > 253 || !persistIssuerPattern.MatchString(want) {
		return "", nil, fmt.Errorf("server: %s is not a DNS host name; no dns-persist-01 record was published", setting)
	}
	shown := make([]string, 0, len(listed))
	for _, name := range listed {
		if canonicalIssuerDomainName(name) == want {
			return want, []string{want}, nil
		}
		if len(shown) < 8 {
			shown = append(shown, strconv.QuoteToASCII(truncateIssuerName(name)))
		}
	}
	hint := ""
	if s.persistIssuer == "" {
		hint = "; set upstream_dns_persist_issuer to the listed name this authority should be known by"
	}
	return "", nil, fmt.Errorf("server: %s %q is not among the issuer domain names the authority lists (%s); no record was published%s",
		setting, want, strings.Join(shown, ", "), hint)
}

func truncateIssuerName(name string) string {
	if len(name) > 80 {
		return name[:80] + "..."
	}
	return name
}

// persistAccountURL refuses an account URL that could not stand unchanged as
// one parameter of a TXT record. The ACME client already holds it to the
// directory's own origin; this is the publisher's own check of what it writes.
func persistAccountURL(accountURI string) error {
	if len(accountURI) > 512 {
		return errors.New("server: the dns-persist-01 account URL is longer than 512 bytes")
	}
	for _, r := range accountURI {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune(";\"'`\\<>", r) {
			return errors.New("server: the dns-persist-01 account URL holds a character that is not allowed in the record")
		}
	}
	parsed, err := url.Parse(accountURI)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Scheme != "https" && parsed.Scheme != "http" {
		return errors.New("server: the dns-persist-01 account URL is not a plain http(s) URL")
	}
	return nil
}

// solvePersist publishes the standing record unless it already stands.
func (s *upstreamACMEDNS01Solver) solvePersist(ctx context.Context, req acmekey.ChallengeRequest) (func(context.Context) error, error) {
	tenantID, identifier := strings.TrimSpace(req.TenantID), strings.TrimSpace(req.Identifier)
	accountURI := strings.TrimSpace(req.AccountURI)
	if tenantID == "" || identifier == "" || accountURI == "" || len(req.IssuerDomainNames) == 0 {
		return nil, errors.New("server: a dns-persist-01 record needs a tenant, an identifier, the authority's issuer domain name and the account")
	}
	if err := persistAccountURL(accountURI); err != nil {
		return nil, err
	}
	cfg, err := s.automation.selectProviderConfigForUpstream(ctx, tenantID, identifier)
	if err != nil {
		return nil, err
	}
	wildcard := strings.HasPrefix(identifier, "*.")
	if wildcard && !cfg.AllowWildcards {
		return nil, fmt.Errorf("server: %s is a wildcard and the DNS-01 provider config for it does not allow wildcards", identifier)
	}
	issuer, standing, err := s.persistIssuerFor(req.IssuerDomainNames)
	if err != nil {
		return nil, err
	}
	if err := s.enforceUpstreamCAA(ctx, identifier); err != nil {
		return nil, err
	}
	// Only the name's own record counts here (P1-L2): whether the authority
	// honors a parent's policy=wildcard record is its choice.
	validator := acme.DNSPersistValidator{Resolver: s.persistResolver(), ExactNameOnly: true}
	recordName := acme.DNSPersistRecordName(identifier)
	who, accountRef := acme.DNSPersistAccount{URL: accountURI}, accountURI
	if prefix := strings.TrimSpace(req.AccountHashPrefix); prefix != "" {
		// P1-ACCOUNTURI: an authority that advertises accountHashPrefix takes
		// draft-ietf-acme-dns-persist-02's hashed accounturi, bound to the
		// name the record stands at.
		hashed, err := acme.DNSPersistHashedAccountURI(prefix, strings.TrimPrefix(recordName, "_validation-persist."),
			req.AccountKeyThumbprint, accountURI)
		if err != nil {
			return nil, fmt.Errorf("server: dns-persist-01 record for %s: %w", identifier, err)
		}
		validator.AccountHashPrefix = prefix
		who.KeyThumbprints = []string{req.AccountKeyThumbprint}
		accountRef = hashed
	}
	err = validator.ValidatePersistAccount(ctx, identifier, who, standing)
	if err == nil {
		return nil, nil
	}
	// A failed lookup tells us nothing about what is already published.
	var noMatch *acme.DNSPersistNoMatchError
	if !errors.As(err, &noMatch) {
		return nil, err
	}
	value := acme.DNSPersistRecordValue(issuer, accountRef, wildcard)
	// The record is meant to stand. Removing it is the operator's act, and the
	// next order then fails.
	present := func(ctx context.Context) error {
		return s.automation.presentStanding(ctx, tenantID, cfg, identifier, recordName, value)
	}
	return nil, orchestrator.WhileNothingIsAsked(ctx, func(ctx context.Context) error {
		if err := present(ctx); err != nil {
			return err
		}
		return s.automation.awaitRecord(ctx, publication{tenantID: tenantID, identifier: identifier, cfg: cfg,
			recordName: recordName, value: value, standing: true}, present)
	})
}

// persistResolver reads TXT the way the served ACME validator does.
func (s *upstreamACMEDNS01Solver) persistResolver() acme.Resolver {
	if s.automation != nil && len(s.automation.txtResolvers) > 0 && s.automation.txtResolvers[0] != nil {
		return s.automation.txtResolvers[0]
	}
	return netsec.ExactResolver{}
}
