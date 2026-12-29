// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/store"
)

// managedPrivateKeyFindings binds a key observation to an identity only when
// the enrolled agent's ID, configured path, last completed delivery and public
// key all agree. Neither a client-supplied host label nor a matching filename
// alone is evidence of management. A corrupt or overlarge candidate set fails
// closed and leaves the ordinary unmanaged warning intact.
func (a *agentService) managedPrivateKeyFindings(ctx context.Context, tenantID, agentID string, req *transport.InventoryRequest) (map[string]string, error) {
	if req.SourceKind != "private-key" || a.store == nil {
		return nil, nil
	}
	paths := make([]string, 0, len(req.Findings))
	seen := map[string]bool{}
	for _, f := range req.Findings {
		if f.Kind != "private_key" || inputtext.ValidateString(f.Ref) != nil || inputtext.ValidateString(f.Fingerprint) != nil ||
			f.Metadata["fingerprint_basis"] != "public-spki-sha256" || len(f.Fingerprint) != 64 ||
			strings.Trim(f.Fingerprint, "0123456789abcdef") != "" || f.Ref == "" || seen[f.Ref] {
			continue
		}
		seen[f.Ref] = true
		paths = append(paths, f.Ref)
	}
	candidates, err := a.store.ManagedHostKeyCandidates(ctx, tenantID, agentID, paths)
	if err != nil {
		return nil, err
	}
	if len(candidates) > store.MaxManagedHostKeyCandidates {
		return nil, nil
	}
	byPath := make(map[string][]store.ManagedHostKeyCandidate, len(candidates))
	for _, candidate := range candidates {
		byPath[candidate.Path] = append(byPath[candidate.Path], candidate)
	}
	managed := map[string]string{}
	ambiguous := map[string]bool{}
	for _, f := range req.Findings {
		if f.Kind != "private_key" || f.Metadata["fingerprint_basis"] != "public-spki-sha256" {
			continue
		}
		key := f.Ref + "\x00" + f.Fingerprint
		for _, candidate := range byPath[f.Ref] {
			info, err := certinfo.Inspect(candidate.CertificateDER)
			if err != nil || info.SHA256Fingerprint != candidate.Fingerprint || info.SPKISHA256 != f.Fingerprint {
				continue
			}
			if old, present := managed[key]; present && old != candidate.IdentityID {
				ambiguous[key] = true
			}
			managed[key] = candidate.IdentityID
		}
	}
	for key := range ambiguous {
		delete(managed, key)
	}
	return managed, nil
}

// claimManagedPrivateKeyFindings appends triage events after the inventory run
// is projected. It respects explicit operator decisions such as dismissal or
// investigation. A repeated sighting keeps the stable finding ID and existing
// managed decision instead of creating another alert.
func (a *agentService) claimManagedPrivateKeyFindings(ctx context.Context, tenantID, agentID, runID string, managed map[string]string) error {
	if len(managed) == 0 {
		return nil
	}
	rows, err := a.store.ListDiscoveryFindingsPage(ctx, tenantID, runID, store.ZeroUUID, 1000)
	if err != nil {
		return err
	}
	for _, row := range rows {
		identityID := managed[row.Ref+"\x00"+row.Fingerprint]
		if identityID == "" || row.Kind != "private_key" || row.TriageStatus != "unmanaged" {
			continue
		}
		actorCtx := events.ContextWithActor(ctx, events.Actor{Subject: "agent:" + agentID})
		if _, err := a.orch.ClaimDiscoveryFinding(actorCtx, tenantID, row.ID, &identityID,
			"The enrolled host agent reported the public key at its configured path, matching the latest completed delivery for this identity.", nil); err != nil {
			return err
		}
	}
	return nil
}
