// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventProfileEvaluated is the audited decision of a certificate profile on one
// issuance. A decision made for an identity names it, so the identity can say which
// rule refused its certificate.
const EventProfileEvaluated = "issuance.profile_evaluated"

type profileEvaluated struct {
	Profile    string `json:"profile"`
	Version    int    `json:"version"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason"`
	IdentityID string `json:"identity_id"`
}

func (p *Projector) applyProfileEvaluatedTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventProfileEvaluated {
		return false, nil
	}
	var v profileEvaluated
	if err := decode(e, &v); err != nil {
		return true, err
	}
	// Decisions of the protocols, and those recorded before they named an
	// identity, belong to no identity.
	if !canonicalUUID(v.IdentityID) {
		return true, nil
	}
	switch v.Decision {
	case "deny":
		reason := store.BoundProfileRefusalReason(v.Reason)
		if reason == "" || v.Profile == "" || len(v.Profile) > 256 {
			return true, nil
		}
		return true, p.store.ApplyProfileRefusalTx(ctx, tx, e.TenantID, v.IdentityID,
			&store.ProfileRefusal{Profile: v.Profile, Version: v.Version, Reason: reason, At: e.Time.UTC()})
	case "allow":
		return true, p.store.ApplyProfileRefusalTx(ctx, tx, e.TenantID, v.IdentityID, nil)
	}
	return true, nil
}
