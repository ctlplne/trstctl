// SPDX-License-Identifier: BUSL-1.1

package quarantine

import (
	"context"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/reconcile/witness"
)

// ReleaseReasonConverged is the release reason when a later round found every
// authority the cause witness compared in agreement (N0054).
const ReleaseReasonConverged = "converged"

// Convergence is one round in which every compared authority committed to the
// same state.
type Convergence struct {
	TenantID    string
	RoundID     string
	Authorities []string
	// AgreedAt is the round time, in Unix seconds.
	AgreedAt int64
}

// ReleaseConverged closes each open quarantine of the tenant whose cause the
// round has resolved: the round compared the quarantined authority and every
// authority the cause witness compared, after the quarantine opened, and they
// all agreed. A record entered by an earlier release names no witness
// authorities; it is released by a round of at least two agreeing authorities
// that includes the quarantined one. Each release is an
// xrec.quarantine.released event keyed by the record and the round, so a
// replayed round releases nothing twice (AN-5).
//
// Before this, nothing produced a release: an opened quarantine refused the
// tenant's orchestrated issuance and renewal indefinitely, across restarts,
// even after the authorities agreed again (N0054).
func (m *Manager) ReleaseConverged(ctx context.Context, c Convergence) ([]Record, error) {
	if m == nil || m.log == nil || m.state == nil {
		return nil, ErrInvalidQuarantine
	}
	tenantID := strings.TrimSpace(c.TenantID)
	roundID := strings.TrimSpace(c.RoundID)
	agreed := make([]string, 0, len(c.Authorities))
	for _, a := range c.Authorities {
		if a = strings.TrimSpace(a); a != "" && !slices.Contains(agreed, a) {
			agreed = append(agreed, a)
		}
	}
	if tenantID == "" || roundID == "" || len(agreed) < 2 {
		return nil, nil
	}
	var released []Record
	for _, rec := range m.state.openForTenant(tenantID) {
		if !resolvedBy(rec, agreed, c.AgreedAt) {
			continue
		}
		id := releaseID(tenantID, rec.AuthorityID, rec.WitnessID, roundID, ReleaseReasonConverged)
		payload := Released{
			ReleaseID:        id,
			TenantID:         tenantID,
			AuthorityID:      rec.AuthorityID,
			WitnessID:        rec.WitnessID,
			FromState:        StateQuarantined,
			ToState:          StateConsistent,
			Reason:           ReleaseReasonConverged,
			AgreementRoundID: roundID,
			ReleasedAt:       m.now().Unix(),
		}
		if _, err := m.append(ctx, "release-converged:"+id, EventTypeReleased, tenantID, payload); err != nil {
			return released, err
		}
		if closed, ok := m.state.release(tenantID, rec.AuthorityID, rec.WitnessID); ok {
			released = append(released, closed)
		}
	}
	return released, nil
}

func resolvedBy(rec Record, agreed []string, agreedAt int64) bool {
	if agreedAt < rec.EnteredAt || !slices.Contains(agreed, rec.AuthorityID) {
		return false
	}
	for _, a := range rec.WitnessAuthorities {
		if !slices.Contains(agreed, a) {
			return false
		}
	}
	return true
}

// witnessAuthorities lists the authorities a witness body compared, in order.
func witnessAuthorities(body witness.Body) []string {
	out := make([]string, 0, len(body.DigestRefs))
	for _, ref := range body.DigestRefs {
		if a := strings.TrimSpace(ref.AuthorityID); a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
