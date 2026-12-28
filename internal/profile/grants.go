// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"math"
	"net/netip"
	"reflect"
	"slices"
	"time"
)

// GrantsWithin reports whether this rule lets a requester have nothing that rule e does not
// already let them have: the same authority, no longer a life, no other names, no weaker key,
// and a second person wherever e asks for one. When in doubt it answers no, so the rule
// waits for review.
func (p CertificateProfile) GrantsWithin(e CertificateProfile, now time.Time) bool {
	return !e.EndedAt(now) &&
		(p.RequiresApproval || !e.RequiresApproval) && p.protectsWithin(e) &&
		p.ManagedCAID == e.ManagedCAID && p.UpstreamExternalCA == e.UpstreamExternalCA &&
		p.keysWithin(e) &&
		subsetOf(p.EffectiveEKUs(), e.EffectiveEKUs()) &&
		p.lifetimeWithin(e) &&
		listWithin(p.AllowedProtocols, e.AllowedProtocols) &&
		(e.AllowWildcards || !p.AllowWildcards) &&
		(e.provesNoName() || !p.provesNoName()) &&
		p.namesWithin(e) &&
		(!p.ACMEDeviceAttestation.Enabled || reflect.DeepEqual(p.ACMEDeviceAttestation, e.ACMEDeviceAttestation)) &&
		(!e.HostKeyAttestation.Required || reflect.DeepEqual(p.HostKeyAttestation, e.HostKeyAttestation)) &&
		(e.EndsAt == nil || p.EndsAt != nil && !p.EndsAt.After(*e.EndsAt))
}

// protectsWithin compares what the approvals hold for: a rule that protects its names grants
// no more only when it does too and excepts nobody else.
func (p CertificateProfile) protectsWithin(e CertificateProfile) bool {
	return (!e.ProtectsNames() || p.ProtectsNames()) && !slices.ContainsFunc(p.ApprovalExceptions, func(x ApprovalException) bool {
		return !slices.ContainsFunc(e.ApprovalExceptions, func(y ApprovalException) bool { return reflect.DeepEqual(x, y) })
	})
}

// lifetimeWithin compares the ceilings, and what a request really gets when it names no
// lifetime and when it names the longest one.
func (p CertificateProfile) lifetimeWithin(e CertificateProfile) bool {
	const longest = time.Duration(math.MaxInt64)
	return (e.MaxValidity == 0 || p.MaxValidity != 0 && p.MaxValidity <= e.MaxValidity) &&
		p.LifetimeFor(0).Effective <= e.LifetimeFor(0).Effective &&
		p.LifetimeFor(longest).Effective <= e.LifetimeFor(longest).Effective
}

// provesNoName reports a rule whose ACME orders need no proof of control, read as the ACME
// server reads it.
func (p CertificateProfile) provesNoName() bool {
	mode, err := NormalizeACMEAuthMode(p.ACMEAuthMode)
	return err == nil && mode == ACMEAuthModeTrustAuthenticated
}

func (p CertificateProfile) keysWithin(e CertificateProfile) bool {
	return listWithin(p.AllowedKeyAlgorithms, e.AllowedKeyAlgorithms) &&
		p.EffectiveMinRSABits() >= e.EffectiveMinRSABits() && p.MinECDSABits >= e.MinECDSABits
}

// namesWithin compares the names. A rule that constrains no subject name at all allows any.
func (p CertificateProfile) namesWithin(e CertificateProfile) bool {
	if !listWithin(p.AllowedSubjectNames, e.AllowedSubjectNames) {
		return false
	}
	if !e.hasSANPolicy() {
		return true
	}
	if !p.hasSANPolicy() {
		return false
	}
	for _, suffix := range p.AllowedDNSSuffixes {
		if !suffixAllowed(suffix, e.AllowedDNSSuffixes) {
			return false
		}
	}
	for _, cidr := range p.AllowedIPCIDRs {
		if !cidrWithin(cidr, e.AllowedIPCIDRs) {
			return false
		}
	}
	for _, prefix := range p.AllowedURIPrefixes {
		if !uriPrefixAllowed(prefix, e.AllowedURIPrefixes) {
			return false
		}
	}
	return subsetOf(p.AllowedEmailDomains, e.AllowedEmailDomains)
}

// listWithin compares two allow-lists in which an empty list allows everything.
func listWithin(p, e []string) bool {
	return len(e) == 0 || len(p) > 0 && subsetOf(p, e)
}

func subsetOf(p, e []string) bool {
	for _, v := range p {
		if !slices.Contains(e, v) {
			return false
		}
	}
	return true
}

func cidrWithin(cidr string, allowed []string) bool {
	inner, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	for _, raw := range allowed {
		outer, err := netip.ParsePrefix(raw)
		if err == nil && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr()) {
			return true
		}
	}
	return false
}
