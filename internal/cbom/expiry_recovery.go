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
type ExpiryRecoveryProof = store.ExpiryApplicationProof

// ExpiryRenewalPath requires every recorded replacement to lead back to
// this warning. The store has checked identity membership at every step.
// This says nothing about deployment, which requires separate live evidence.
func ExpiryRenewalPath(tenant, originalID string, f store.ApplicationIdentityFacts) bool {
	old, next := f.Previous, f.Current
	zero := strings.Repeat("0", 64)
	if tenant == "" || originalID == "" || f.ID == "" || old.TenantID != tenant || next.TenantID != tenant ||
		old.ID == "" || next.ID == "" || next.ID == old.ID || next.ReplacesID == nil || *next.ReplacesID != old.ID ||
		!validDigest(old.Fingerprint) || !validDigest(next.Fingerprint) || old.Fingerprint == zero || next.Fingerprint == zero || strings.EqualFold(old.Fingerprint, next.Fingerprint) {
		return false
	}
	if len(f.ExpiryAncestors) == 0 {
		return old.ID == originalID
	}
	if old.ReplacesID == nil || old.CreatedAt.IsZero() || old.CreatedAt.After(next.CreatedAt) || next.NotAfter == nil {
		return false
	}
	seen := map[string]bool{old.ID: true, next.ID: true}
	fps := map[string]bool{strings.ToLower(old.Fingerprint): true, strings.ToLower(next.Fingerprint): true}
	expected, created := *old.ReplacesID, old.CreatedAt
	for i, a := range f.ExpiryAncestors {
		fp := strings.ToLower(a.Fingerprint)
		if a.TenantID != tenant || a.ID == "" || a.ID != expected || seen[a.ID] || !validDigest(fp) || fp == zero || fps[fp] ||
			a.CreatedAt.IsZero() || a.CreatedAt.After(created) || (a.ID == originalID) != (i == len(f.ExpiryAncestors)-1) {
			return false
		}
		seen[a.ID], fps[fp] = true, true
		expected, created = a.ReplacesID, a.CreatedAt
	}
	original := f.ExpiryAncestors[len(f.ExpiryAncestors)-1]
	return original.NotAfter != nil && next.NotAfter.After(*original.NotAfter)
}

// ExpiryRecovery accepts a verified replacement after a named acceptance.
// The caller supplies one identity's current facts from one tenant snapshot.
// An older deployment, different certificate or rollback leaves the case open.
func ExpiryRecovery(now, accepted time.Time, tenant, originalID string, f store.ApplicationIdentityFacts) (ExpiryRecoveryProof, bool) {
	var none ExpiryRecoveryProof
	old, next := f.Previous, f.Current
	if !ExpiryRenewalPath(tenant, originalID, f) || accepted.IsZero() || accepted.After(now) || next.Status != "active" ||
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
		Ancestors                             []store.ExpiryAncestor `json:"ancestors,omitempty"`
	}{tenant, f.ID, originalID, next.ID, accepted.UTC(), v, f.ExpiryAncestors})
	if err != nil {
		return none, false
	}
	return ExpiryRecoveryProof{IdentityID: f.ID, SuccessorID: next.ID, ReviewID: v.ReviewID, Servers: v.Expected, EvidenceSHA256: crypto.SHA256Hex(payload)}, true
}

// ExpiryRecoveryScope verifies the complete retained set in the same
// snapshot and at the same time. The first identity is the canonical
// anchor on the existing API; it never suffices to close a shared warning.
func ExpiryRecoveryScope(now, accepted time.Time, tenant, original string, facts []store.ApplicationIdentityFacts) (store.ExpiryRecovery, bool) {
	var none store.ExpiryRecovery
	if len(facts) == 0 || len(facts) > store.MaxApplicationIdentities {
		return none, false
	}
	members := make([]store.ExpiryApplicationProof, 0, len(facts))
	total := 0
	for i, f := range facts {
		if i > 0 && f.ID <= facts[i-1].ID {
			return none, false
		}
		proof, ok := ExpiryRecovery(now, accepted, tenant, original, f)
		if !ok {
			return none, false
		}
		total += proof.Servers
		if total > store.MaxApplicationListeners {
			return none, false
		}
		members = append(members, proof)
	}
	first := members[0]
	out := store.ExpiryRecovery{IdentityID: first.IdentityID, SuccessorID: first.SuccessorID, ReviewID: first.ReviewID, Servers: total, EvidenceSHA256: first.EvidenceSHA256}
	if len(members) > 1 {
		out.Applications = members
		out.EvidenceSHA256 = store.SharedExpiryDigest(members)
	}
	return out, true
}

// ExpiryPoolFinding says what one server of a pool showed: the certificate its listener
// presents, when that was seen, and why it does not close the case, if it does not.
type ExpiryPoolFinding struct {
	IdentityID  string    `json:"identity_id"`
	Server      string    `json:"server"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	SeenAt      time.Time `json:"seen_at,omitzero"`
	Problem     string    `json:"problem,omitempty"`
}

// ExpiryRecoveryPoolScope closes an expiry case for a certificate that several servers
// serve, each with a certificate of its own. Every member must have a verified delivery of
// a certificate other than the old one, whose listener presented it. That reading may be
// older than the acceptance, because the servers renew by themselves and not when a person
// answers, but not older than readings of listeners stay fresh. One member that is missing,
// unreachable, still on the old certificate or not checked lately keeps the case open; its
// finding says what to do. The proof lists every server with its fingerprint and the time it
// was seen.
func ExpiryRecoveryPoolScope(now, accepted time.Time, tenant, originalID string, pool store.ExpiryPool) (store.ExpiryRecovery, []ExpiryPoolFinding, bool) {
	var none store.ExpiryRecovery
	members := pool.Members
	if tenant == "" || originalID == "" || !validDigest(pool.OriginalFingerprint) || accepted.IsZero() || accepted.After(now) ||
		len(members) < 2 || len(members) > store.MaxApplicationBackends {
		return none, nil, false
	}
	findings := make([]ExpiryPoolFinding, 0, len(members))
	good := true
	for _, m := range members {
		f := ExpiryPoolFinding{IdentityID: m.IdentityID, Server: m.TargetName, Fingerprint: m.ObservedFingerprint}
		if f.Server == "" {
			f.Server = m.IdentityID
		}
		f.Problem = poolMemberProblem(now, accepted, pool.OriginalFingerprint, m)
		if f.Problem == "" {
			f.SeenAt = m.Delivery.ObservedAt.UTC()
		} else {
			good = false
		}
		findings = append(findings, f)
	}
	if !good {
		return none, findings, false
	}
	payload, err := json.Marshal(struct {
		Tenant, Original, Fingerprint string
		Acceptance                    time.Time
		Servers                       []ExpiryPoolFinding
	}{tenant, originalID, pool.OriginalFingerprint, accepted.UTC(), findings})
	if err != nil {
		return none, findings, false
	}
	first := members[0]
	return store.ExpiryRecovery{IdentityID: first.RootID, SuccessorID: first.CertificateID, ReviewID: first.RootID,
		Servers: len(members), EvidenceSHA256: crypto.SHA256Hex(payload)}, findings, true
}

// poolMemberProblem is empty for a server that serves a verified new certificate.
func poolMemberProblem(now, accepted time.Time, original string, m store.HostPoolMember) string {
	e := m.Delivery
	switch {
	case m.Status == "revoked" || m.Status == "retired":
		return "This server is retired or revoked. Remove it from the group of servers, or renew it."
	case !m.Enabled || m.Paused || m.TargetID == "" || m.Address == "" || m.AgentID == "":
		return "This server cannot renew now: its destination is off, held or has no host agent. Repair the destination, then renew it."
	case m.Status == "renewing":
		return "A renewal is still running here. Check again when it ends."
	case e.DeliveryVerificationFailed() || m.Status == "renewal_failed":
		return "The last delivery failed. Open its delivery receipt and repair the cause."
	case e.ProbeFailed:
		return "The last check of its listener failed: it did not answer, or it served another certificate. Look at the server; the check repeats every hour."
	case e.Fingerprint == "" || !validDigest(e.Fingerprint) || strings.EqualFold(e.Fingerprint, original):
		return "This server still has the old certificate. Renew it."
	case m.Status != "deployed" || !e.Active || !e.ConnectorVerified() || !m.SignedForTarget || m.CertificateID == "":
		return "No verified delivery of a new certificate yet. Renew it, or check its host agent."
	case e.ObservedAt == nil || !strings.EqualFold(m.ObservedFingerprint, e.Fingerprint):
		return "Its listener was not seen with the new certificate. Check that the host is reachable and that it serves the new certificate."
	case e.ObservedAt.After(now):
		return "The last check of its listener lies in the future. Compare the clocks of its host and of this server."
	case e.ObservedAt.Before(accepted) && now.Sub(*e.ObservedAt) >= ApplicationObservationLifetime:
		return "Its listener was not checked in the last two hours. Its agent checks every hour: start the agent, or update it if it is older than this server."
	}
	return ""
}
