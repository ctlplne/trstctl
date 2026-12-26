// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	acme "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// Unattended domain validation on the UPSTREAM client (epic B7).
//
// DNS-01 already shipped — for trstctl acting as the ACME server, where a
// client solves a challenge against us. The direction the compressing
// validation-reuse window acts on is the other one: trstctl as a client to a
// public CA, which could not validate at all. It looked only for http-01, and
// the production constructor wired a solver whose Present and Cleanup did
// nothing, so the whole path worked only against orders the authority had
// already authorized out of band.
//
// This solver closes that using the provider configs an operator has ALREADY
// created for the server direction: same credentials, same providers, same
// publish path through the outbox. What it does not reuse is the CAA check —
// see below, where reusing it would have been actively wrong.

// upstreamACMEDNS01Solver satisfies dns-01 challenges for the upstream client.
type upstreamACMEDNS01Solver struct {
	automation *servedACMEDNS01Automation
	log        *events.Log
	// caaIssuerDomain is the PUBLIC CA's CAA identifier, not ours.
	//
	// The served automation checks CAA against cfg.CAAIssuerDomain, which is
	// trstctl's own identifier — correct when trstctl is the issuer. Upstream,
	// the certificate comes from Let's Encrypt, so the CAA record must
	// authorize Let's Encrypt. Reusing the column would produce a check that
	// passes while authorizing the wrong issuer, which is worse than no check:
	// it would report the domain as safe to issue for and then fail at the
	// authority, or succeed against a CAA policy the operator believed
	// excluded it.
	caaIssuerDomain string
	// issuer is the configured authority's ID, recorded on every observation.
	// The same identifier authorized at two CAs has two independent reuse
	// windows; a row that did not name the authority would report their union
	// and hide whichever is about to lapse.
	issuer string
	// persist answers dns-persist-01 with a standing record (P1).
	persist bool
	// persistIssuer pins the issuer domain name that record names (P1-L5).
	persistIssuer string
}

// SolvableChallenges reports dns-01 only.
//
// http-01 is deliberately absent. Serving it would require an inbound listener
// on port 80 of the validated host, which this architecture does not have and
// is not going to grow — the whole design is outbound-only. Claiming it would
// make the driver select http-01 and then fail at publish time, which is
// exactly the shape of failure the census discipline exists to prevent.
func (s *upstreamACMEDNS01Solver) SolvableChallenges() []string {
	if s.persist {
		return []string{acmekey.ChallengeDNSPersist01, acmekey.ChallengeDNS01}
	}
	return []string{acmekey.ChallengeDNS01}
}

// Solve publishes the challenge record and returns its retraction.
func (s *upstreamACMEDNS01Solver) Solve(ctx context.Context, req acmekey.ChallengeRequest) (func(context.Context) error, error) {
	if s == nil || s.automation == nil {
		return nil, errors.New("server: upstream dns-01 solver is not configured")
	}
	if req.Type == acmekey.ChallengeDNSPersist01 && s.persist {
		return s.solvePersist(ctx, req)
	}
	if req.Type != acmekey.ChallengeDNS01 {
		return nil, fmt.Errorf("server: upstream solver was asked for %q; it solves dns-01 only", req.Type)
	}
	tenantID := strings.TrimSpace(req.TenantID)
	identifier := strings.TrimSpace(req.Identifier)
	if tenantID == "" || identifier == "" {
		return nil, errors.New("server: upstream dns-01 solve requires a tenant and an identifier")
	}
	// No separate propagation budget here on purpose. The publish goes through
	// the automation's outbox wait (acmeDNS01OutboxWait), which already bounds
	// it, and a second timeout layered on top would be a knob nobody sets —
	// this file previously carried exactly that: a budget field no constructor
	// ever assigned, so the branch guarding it could not run.

	// The identifier arrives with its "*." intact so the wildcard policy can
	// see it. A config that has not opted into wildcards must not silently
	// authorize one — a wildcard certificate covers every name under the label,
	// including hosts the operator never intended to cover.
	cfg, err := s.automation.selectProviderConfigForUpstream(ctx, tenantID, identifier)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(identifier, "*.") && !cfg.AllowWildcards {
		return nil, fmt.Errorf("server: %s is a wildcard and the DNS-01 provider config for it does "+
			"not allow wildcards", identifier)
	}
	if err := s.enforceUpstreamCAA(ctx, identifier); err != nil {
		return nil, err
	}

	recordName := acme.DNS01RecordName(identifier)
	value := acme.DNS01RecordValue(req.KeyAuth)
	retract, err := s.automation.presentRecord(ctx, tenantID, cfg, identifier, recordName, value)
	if err != nil {
		return nil, err
	}
	return retract, nil
}

// publishTXT publishes a vendor's own domain validation record (A165) under
// the rules an upstream dns-01 answer follows: a DNS-01 provider config that
// consented to upstream validation for the identifier, and CAA that authorizes
// this authority. The vendor names the record and its value. A165-L3: a
// wildcard arrives with its "*." intact — the vendors validate its base name,
// where the record goes — so the wildcard is held to the provider config's
// wildcard policy and to CAA's issuewild, exactly as an upstream ACME
// wildcard is.
func (s *upstreamACMEDNS01Solver) publishTXT(ctx context.Context, tenantID, identifier, recordName, value string) (func(context.Context) error, error) {
	if s == nil || s.automation == nil {
		return nil, errors.New("server: upstream domain validation is not configured")
	}
	tenantID, identifier, recordName = strings.TrimSpace(tenantID), strings.ToLower(strings.TrimSpace(identifier)), strings.TrimSpace(recordName)
	base := strings.TrimPrefix(identifier, "*.")
	if tenantID == "" || base == "" || strings.Contains(base, "*") || recordName == "" || value == "" {
		return nil, errors.New("server: a domain validation record needs a tenant, a name (at most one leading wildcard), a record and a value")
	}
	// C0390: the vendor names the record, so it is bound to the identifier
	// that consent, wildcard policy and CAA were evaluated for.
	recordName, err := boundVendorDCVRecord(base, recordName, value)
	if err != nil {
		return nil, err
	}
	cfg, err := s.automation.selectProviderConfigForUpstream(ctx, tenantID, identifier)
	if err != nil {
		return nil, err
	}
	if identifier != base && !cfg.AllowWildcards {
		return nil, fmt.Errorf("server: %s is a wildcard and the DNS-01 provider config for it does not allow wildcards", identifier)
	}
	if err := s.enforceUpstreamCAA(ctx, identifier); err != nil {
		return nil, err
	}
	retract, err := s.automation.presentRecord(ctx, tenantID, cfg, base, recordName, value)
	if err != nil {
		return nil, err
	}
	// A165-L4: the vendor checks DNS as soon as it is asked, so wait until
	// the record is visible through this install's DNS view, within the
	// provider config's propagation budget, before handing it back.
	if err := s.awaitDCVPropagation(ctx, cfg, recordName, value); err != nil {
		if retract != nil {
			err = errors.Join(err, retract(context.WithoutCancel(ctx)))
		}
		return nil, err
	}
	return retract, nil
}

// maxVendorDCVValueBytes bounds a vendor-supplied TXT value (one DNS
// character-string).
const maxVendorDCVValueBytes = 255

// boundVendorDCVRecord checks that a vendor-named validation record sits
// directly under the validated base name with an underscore-prefixed leading
// label (for example _dnsauth.<base>), and that its value is short printable
// ASCII. It returns the normalized record name (C0390).
func boundVendorDCVRecord(base, recordName, value string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(recordName)), ".")
	prefix, ok := strings.CutSuffix(name, "."+base)
	if !ok || prefix == "" || prefix[0] != '_' {
		return "", fmt.Errorf("server: the vendor's validation record %q is not an underscore-prefixed name under %s", recordName, base)
	}
	for _, label := range strings.Split(prefix, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("server: the vendor's validation record %q has an invalid label", recordName)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", fmt.Errorf("server: the vendor's validation record %q has an invalid label", recordName)
			}
		}
	}
	if len(value) > maxVendorDCVValueBytes {
		return "", fmt.Errorf("server: the vendor's validation value exceeds %d bytes", maxVendorDCVValueBytes)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return "", errors.New("server: the vendor's validation value is not printable ASCII")
		}
	}
	return name, nil
}

// dns01DefaultPropagation is the propagation budget of a provider config that
// names none (A165-L4).
const dns01DefaultPropagation = 120 * time.Second

// dns01PropagationBudget is a provider config's propagation budget: its
// config's propagation_timeout_seconds (1-3600), else the default.
func dns01PropagationBudget(cfg store.ACMEDNS01ProviderConfig) time.Duration {
	var settings struct {
		PropagationTimeoutSeconds int `json:"propagation_timeout_seconds"`
	}
	if json.Unmarshal(cfg.Config, &settings) == nil && settings.PropagationTimeoutSeconds > 0 && settings.PropagationTimeoutSeconds <= 3600 {
		return time.Duration(settings.PropagationTimeoutSeconds) * time.Second
	}
	return dns01DefaultPropagation
}

// awaitDCVPropagation waits until every configured TXT view shows the
// record; with no view configured there is nothing to wait on.
func (s *upstreamACMEDNS01Solver) awaitDCVPropagation(ctx context.Context, cfg store.ACMEDNS01ProviderConfig, recordName, value string) error {
	if len(s.automation.txtResolvers) == 0 {
		return nil
	}
	budget := dns01PropagationBudget(cfg)
	checker := &acme.PropagationChecker{Resolvers: append([]acme.Resolver(nil), s.automation.txtResolvers...), Interval: s.automation.dcvPropagationInterval,
		Timeout: budget}
	if err := checker.Wait(ctx, recordName, value); err != nil {
		return fmt.Errorf("server: the validation record %s did not appear in DNS within %s (the provider config's propagation budget): %w",
			recordName, budget, err)
	}
	return nil
}

// enforceUpstreamCAA checks the domain's CAA authorizes the EXTERNAL issuer.
//
// Skipped, loudly, when no issuer domain is configured: a CAA check against an
// empty issuer would pass everything, and passing everything while appearing to
// check is the failure mode this codebase keeps finding. Configuration
// validation requires the domain whenever upstream DV is enabled, so reaching
// here without one is a bug rather than a supported state.
func (s *upstreamACMEDNS01Solver) enforceUpstreamCAA(ctx context.Context, identifier string) error {
	issuer := strings.TrimSpace(s.caaIssuerDomain)
	if issuer == "" {
		return errors.New("server: upstream dns-01 needs the external CA's CAA issuer domain; " +
			"without it the CAA check would authorize any issuer")
	}
	if s.automation == nil {
		return errors.New("server: upstream dns-01 CAA check has no DNS-01 automation to resolve through")
	}
	// The wildcard flag matters: CAA distinguishes issue from issuewild, and a
	// wildcard authorized by an issue record alone is not authorized.
	wildcard := strings.HasPrefix(identifier, "*.")
	checker := acme.CAAChecker{Resolver: s.caaResolver(), IssuerDomain: issuer}
	if err := checker.Check(ctx, strings.TrimPrefix(identifier, "*."), wildcard); err != nil {
		// The order shows it: the refusal names a record that a person can change.
		return ca.Answered(err, err.Error())
	}
	return nil
}

// caaResolver returns the resolver the CAA check runs through, defaulting to a
// live one exactly as the served direction does.
//
// This defaulting is the whole check. The field it reads is assigned in tests
// and nowhere else, so an earlier version that returned nil when the field was
// nil skipped CAA entirely in every shipped binary — while configuration
// validation went on requiring caa_issuer_domain and telling the operator the
// check "must name the authority that will issue". That is precisely the shape
// this file's own comment warns about: a control that passes everything while
// appearing to check. The served-direction twin (enforceLiveCAA) has always
// defaulted; the asymmetry was the bug.
func (s *upstreamACMEDNS01Solver) caaResolver() acme.CAAResolver {
	if s != nil && s.automation != nil && s.automation.caaResolver != nil {
		return s.automation.caaResolver
	}
	return acme.DefaultCAAResolver()
}

// ObserveAuthorization records every authorization outcome, including the ones
// the authority reused without a challenge.
//
// Reuse is the number that matters as validation windows compress. An install
// whose authorizations are all reused has not demonstrated it can still
// validate, and the day the window closes it discovers that for every domain at
// once. Recording reuse is what lets an operator see it coming.
func (s *upstreamACMEDNS01Solver) ObserveAuthorization(ctx context.Context, tenantID string, out acmekey.DVOutcome) {
	if s == nil || s.log == nil || strings.TrimSpace(tenantID) == "" {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"identifier":     out.Identifier,
		"issuer":         s.issuer,
		"challenge_type": out.ChallengeType,
		"reused":         out.Reused,
		"expires_at":     out.ExpiresAt,
	})
	if err != nil {
		return
	}
	_, _ = s.log.Append(ctx, events.Event{
		Type: projections.EventACMEUpstreamAuthorizationObserved, TenantID: tenantID, Data: payload,
	})
}

// upstreamDVHolder late-binds the DNS-01 automation into the external-CA
// factories.
//
// The factories are built in run.go before the Server exists, and the Server
// builds the automation during configureIssuanceSurfaces. The holder is what
// lets the earlier stage reference the later one without reordering startup or
// keeping a second copy of the automation.
//
// It deliberately does NOT hold a solver. The CAA issuer domain belongs to a
// particular authority, so a single shared solver would give the second
// configured ACME CA the first one's issuer — a CAA check that passes against
// the wrong CA is the same defect as one that passes against an empty issuer,
// only harder to see. Each external CA binds its own.
type upstreamDVHolder struct {
	mu         sync.RWMutex
	automation *servedACMEDNS01Automation
	log        *events.Log
}

func (h *upstreamDVHolder) set(automation *servedACMEDNS01Automation, log *events.Log) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.automation, h.log = automation, log
}

func (h *upstreamDVHolder) current() (*servedACMEDNS01Automation, *events.Log) {
	if h == nil {
		return nil, nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.automation, h.log
}

// bind returns this authority's view of the holder.
func (h *upstreamDVHolder) bind(caaIssuerDomain, issuer string) *upstreamDVBinding {
	return &upstreamDVBinding{holder: h, caaIssuerDomain: caaIssuerDomain, issuer: issuer}
}

// upstreamDVBinding is one authority's solver and observer. It resolves the
// automation at solve time, so an order that arrives before startup finishes
// fails closed with the not-configured reason rather than appearing to validate.
type upstreamDVBinding struct {
	holder          *upstreamDVHolder
	caaIssuerDomain string
	issuer          string
	persist         bool
	persistIssuer   string
}

var (
	_ acmekey.ChallengeSolver     = (*upstreamDVBinding)(nil)
	_ acmekey.DVObserver          = (*upstreamDVBinding)(nil)
	_ ca.TXTPublisher             = (*upstreamDVBinding)(nil)
	_ ca.DomainValidationObserver = (*upstreamDVBinding)(nil)
)

func (b *upstreamDVBinding) solver() *upstreamACMEDNS01Solver {
	if b == nil {
		return nil
	}
	automation, log := b.holder.current()
	if automation == nil {
		return nil
	}
	return &upstreamACMEDNS01Solver{
		automation: automation, log: log,
		caaIssuerDomain: b.caaIssuerDomain, issuer: b.issuer, persist: b.persist, persistIssuer: b.persistIssuer,
	}
}

func (b *upstreamDVBinding) SolvableChallenges() []string {
	s := b.solver()
	if s == nil {
		return nil
	}
	return s.SolvableChallenges()
}

func (b *upstreamDVBinding) Solve(ctx context.Context, req acmekey.ChallengeRequest) (func(context.Context) error, error) {
	s := b.solver()
	if s == nil {
		return nil, acmekey.ErrSolverNotConfigured
	}
	return s.Solve(ctx, req)
}

// PublishTXT publishes a vendor's DNS TXT validation record (A165) through
// this authority's binding.
func (b *upstreamDVBinding) PublishTXT(ctx context.Context, tenantID, identifier, recordName, value string) (func(context.Context) error, error) {
	s := b.solver()
	if s == nil {
		return nil, acmekey.ErrSolverNotConfigured
	}
	return s.publishTXT(ctx, tenantID, identifier, recordName, value)
}

// ObserveDomainValidation records a vendor validation (DigiCert, Sectigo) as
// the same upstream authorization observation an ACME order records
// (A165-L2): a reuse with no challenge, or a validation by the TXT record
// this binding published, under this authority's issuer.
func (b *upstreamDVBinding) ObserveDomainValidation(ctx context.Context, tenantID string, out ca.DomainValidation) {
	b.ObserveAuthorization(ctx, tenantID, acmekey.DVOutcome{Identifier: out.Identifier, ChallengeType: out.Method, Reused: out.Reused})
}

func (b *upstreamDVBinding) ObserveAuthorization(ctx context.Context, tenantID string, out acmekey.DVOutcome) {
	if s := b.solver(); s != nil {
		s.ObserveAuthorization(ctx, tenantID, out)
	}
}
