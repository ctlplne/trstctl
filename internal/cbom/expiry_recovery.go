// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// EvaluateApplication uses one rollout decision for the live identity view,
// exported application inventory and expiry recovery.
func EvaluateApplication(now time.Time, tenantID, bound string, review store.ApplicationBackendReview, members []store.ApplicationBackend, cert, before store.Certificate, hasActive bool, delivery store.InventoryEvidence, rows []store.EndpointVerification) *ApplicationVerification {
	if review.ReviewID == "" {
		return nil
	}
	change := ApplicationChange{TenantID: tenantID, ReviewID: review.ReviewID, Direction: "replace", StartedAt: review.ReviewedAt}
	included := bound == ""
	for _, member := range members {
		change.Backends = append(change.Backends, ReviewedBackend{TargetID: member.TargetID, Name: member.Name, Address: strings.TrimSpace(member.Address), ServerName: strings.TrimSpace(member.ServerName), Revision: member.Revision, RevisionChanged: !member.Current})
		included = included || member.TargetID == bound
	}
	if hasActive && included {
		change.Fingerprint = cert.Fingerprint
		if cert.CreatedAt.After(change.StartedAt) {
			change.StartedAt = cert.CreatedAt
		}
		canRestore := false
		if cert.ReplacesID != nil {
			change.Previous = before.Fingerprint
			canRestore = before.Status == "active" || before.Status == "superseded"
		}
		// Use the same target-bound delivery as the inventory. A late
		// receipt from a previous route must not reverse this change.
		if bound != "" && !delivery.DeliveredAt.Before(cert.CreatedAt) {
			if delivery.DeliveredAt.After(change.StartedAt) {
				change.StartedAt = delivery.DeliveredAt
			}
			if delivery.ReceiptStatus == "rolled_back" {
				change.Direction = "rollback"
				if !canRestore || delivery.Fingerprint != change.Previous {
					change.Previous = ""
				}
			}
		}
	}
	result := change.Evaluate(now, rows)
	return &result
}

// ExpiryRecoveryProof binds a responder's decision to the specific successor,
// approved scope and relay readings, without retaining addresses in the decision.
type ExpiryRecoveryProof struct {
	IdentityID     string `json:"identity_id"`
	SuccessorID    string `json:"successor_id"`
	ReviewID       string `json:"review_id"`
	Servers        int    `json:"servers"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// ExpiryRecovery accepts only a direct replacement after a named acceptance.
// The caller supplies current, single-identity facts from one tenant snapshot.
// An older deployment, different certificate or rollback leaves the case open.
func ExpiryRecovery(now, accepted time.Time, tenant, originalID string, f store.ApplicationIdentityFacts) (ExpiryRecoveryProof, bool) {
	var none ExpiryRecoveryProof
	old, next := f.Previous, f.Current
	if tenant == "" || originalID == "" || f.ID == "" || accepted.IsZero() || accepted.After(now) ||
		old.TenantID != tenant || next.TenantID != tenant || old.ID != originalID || next.ID == "" || next.ID == old.ID ||
		next.ReplacesID == nil || *next.ReplacesID != old.ID || !validDigest(old.Fingerprint) || old.Fingerprint == strings.Repeat("0", 64) || next.Fingerprint == strings.Repeat("0", 64) || next.Status != "active" ||
		old.NotAfter == nil || next.NotAfter == nil || next.NotBefore == nil || next.NotBefore.After(now) ||
		!next.NotAfter.After(now) || !next.NotAfter.After(*old.NotAfter) || next.CreatedAt.IsZero() {
		return none, false
	}
	switch f.Status {
	case "issued", "deployed":
	default:
		return none, false
	}
	if f.Delivery.VerificationFailed() || f.Delivery.ReceiptStatus == "rolled_back" {
		return none, false
	}
	if f.Bound != "" && (!f.Enabled || !f.Delivery.Active || !strings.EqualFold(f.Delivery.Fingerprint, next.Fingerprint) || f.Delivery.DeliveredAt.Before(next.CreatedAt) || f.Delivery.DeliveredAt.After(now)) {
		return none, false
	}
	if f.Review.ReviewedAt.After(now) || len(f.Members) == 0 || len(f.Members) > store.MaxApplicationBackends || len(f.Members) != len(f.Review.Backends) || f.Review.ReviewedAt.IsZero() {
		return none, false
	}
	for i, m := range f.Members {
		if m.BackendRevision != f.Review.Backends[i] {
			return none, false
		}
	}
	v := EvaluateApplication(now, tenant, f.Bound, f.Review, f.Members, next, old, true, f.Delivery, f.Readings)
	if v == nil || v.State != "verified" || v.Direction != "replace" || v.Verified != v.Expected {
		return none, false
	}
	for _, member := range v.Backends {
		if member.CheckedAt == nil || member.CheckedAt.Before(accepted) || member.EvidenceDigest == strings.Repeat("0", 64) {
			return none, false
		}
	}
	// The evaluation time varies on identical reads. Only evidence and its
	// scope enter the digest, so every fresh relay receipt changes the binding.
	v.AsOf = time.Time{}
	payload, err := json.Marshal(struct {
		Tenant, Identity, Original, Successor string
		Acceptance                            time.Time
		Verification                          *ApplicationVerification
	}{tenant, f.ID, old.ID, next.ID, accepted.UTC(), v})
	if err != nil {
		return none, false
	}
	return ExpiryRecoveryProof{IdentityID: f.ID, SuccessorID: next.ID, ReviewID: v.ReviewID, Servers: v.Expected, EvidenceSHA256: crypto.SHA256Hex(payload)}, true
}
