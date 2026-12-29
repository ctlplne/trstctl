// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/store"
)

// Reasons recorded on the discovery triage event of a claimed certificate file.
const (
	managedCertificateClaimReason = "The enrolled host agent reported this certificate at its destination's configured path, matching the latest delivery, restore or verified installation for this identity."
	managedChainCAClaimReason     = "The enrolled host agent reported this tenant's own CA certificate in the chain at the destination's configured path."
)

// managedCertificateFindings binds a certificate file observation to an identity
// only when the enrolled agent's ID, the destination's configured certificate
// path and the certificate it should hold all agree: the leaf trstctl delivered,
// restored or verified there, or one of this tenant's own CA certificates in the
// same file. The same certificate at another path or on another host is not
// claimed, so a copy outside the destination stays visible as unmanaged. A path
// claimed by two identities, or an overlarge candidate set, fails closed.
func (a *agentService) managedCertificateFindings(ctx context.Context, tenantID, agentID string, req *transport.InventoryRequest) (map[string]managedCertificateClaim, error) {
	if strings.TrimSpace(req.SourceKind) != agentdiscovery.SourceFilesystem || a.store == nil {
		return nil, nil
	}
	paths := make([]string, 0, len(req.Findings))
	seen := map[string]bool{}
	for _, f := range req.Findings {
		if !reportedCertificateFile(f) || seen[f.Ref] {
			continue
		}
		seen[f.Ref] = true
		paths = append(paths, f.Ref)
	}
	candidates, err := a.store.ManagedHostCertificateCandidates(ctx, tenantID, agentID, paths)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 || len(candidates) > store.MaxManagedHostCertificateCandidates {
		return nil, nil
	}
	identityByPath := make(map[string]string, len(candidates))
	expected := make(map[string]bool, len(candidates))
	ambiguous := map[string]bool{}
	for _, candidate := range candidates {
		if old, present := identityByPath[candidate.Path]; present && old != candidate.IdentityID {
			ambiguous[candidate.Path] = true
		}
		identityByPath[candidate.Path] = candidate.IdentityID
		expected[candidate.Path+"\x00"+strings.ToLower(candidate.Fingerprint)] = true
	}
	ownCAs, err := a.ownCAFingerprints(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	managed := map[string]managedCertificateClaim{}
	for _, f := range req.Findings {
		if !reportedCertificateFile(f) || ambiguous[f.Ref] {
			continue
		}
		identityID := identityByPath[f.Ref]
		fingerprint := strings.ToLower(f.Fingerprint)
		switch {
		case identityID == "":
		case expected[f.Ref+"\x00"+fingerprint]:
			managed[f.Ref+"\x00"+f.Fingerprint] = managedCertificateClaim{identityID: identityID}
		case ownCAs[fingerprint]:
			managed[f.Ref+"\x00"+f.Fingerprint] = managedCertificateClaim{identityID: identityID, chainCA: true}
		}
	}
	return managed, nil
}

// managedCertificateClaim is one certificate file observation to claim for an
// identity: the delivered leaf itself, or this tenant's CA in its chain.
type managedCertificateClaim struct {
	identityID string
	chainCA    bool
}

// reportedCertificateFile accepts one well-formed certificate observation: a
// file path and a lowercase SHA-256 fingerprint of the certificate.
func reportedCertificateFile(f transport.InventoryFinding) bool {
	return strings.TrimSpace(f.Kind) == "x509_certificate" && f.Ref != "" &&
		inputtext.ValidateString(f.Ref) == nil && len(f.Fingerprint) == 64 &&
		strings.Trim(f.Fingerprint, "0123456789abcdef") == ""
}

// ownCAFingerprints returns the SHA-256 fingerprints of this tenant's CA
// authority certificates. An authority whose stored certificate cannot be read
// matches nothing.
func (a *agentService) ownCAFingerprints(ctx context.Context, tenantID string) (map[string]bool, error) {
	authorities, err := a.store.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(authorities))
	for _, authority := range authorities {
		info, err := certinfo.Inspect([]byte(authority.CertificatePEM))
		if err != nil || !info.IsCA {
			continue
		}
		out[strings.ToLower(info.SHA256Fingerprint)] = true
	}
	return out, nil
}

// claimManagedCertificateFindings appends triage events after the inventory run
// is projected, exactly as for managed host keys. Explicit operator decisions
// such as dismissal or investigation are kept, and a repeated sighting keeps its
// stable finding ID and existing decision.
func (a *agentService) claimManagedCertificateFindings(ctx context.Context, tenantID, agentID, runID string, managed map[string]managedCertificateClaim) error {
	if len(managed) == 0 {
		return nil
	}
	rows, err := a.store.ListDiscoveryFindingsPage(ctx, tenantID, runID, store.ZeroUUID, 1000)
	if err != nil {
		return err
	}
	for _, row := range rows {
		claim := managed[row.Ref+"\x00"+row.Fingerprint]
		identityID := claim.identityID
		// The inventory claims a certificate of the tenant's own CAs in any file, without an
		// identity. In the chain of a destination's file the identity is known.
		ownCA := claim.chainCA && row.TriageStatus == string(discovery.TriageManaged) &&
			row.ManagedIdentityID == nil && row.TriageReason == discovery.OwnAuthorityReason
		if identityID == "" || row.Kind != "x509_certificate" || row.TriageStatus != string(discovery.TriageUnmanaged) && !ownCA {
			continue
		}
		reason := managedCertificateClaimReason
		if claim.chainCA {
			reason = managedChainCAClaimReason
		}
		actorCtx := events.ContextWithActor(ctx, events.Actor{Subject: "agent:" + agentID})
		if _, err := a.orch.ClaimDiscoveryFinding(actorCtx, tenantID, row.ID, &identityID, reason, nil); err != nil {
			return err
		}
	}
	return nil
}
