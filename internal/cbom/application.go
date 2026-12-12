// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/hex"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// ApplicationChange fixes the denominator before any observations arrive.
// A replacement and its rollback use different start times, even if the
// rollback restores a leaf that used to be valid on every member.
type ApplicationChange struct {
	ReviewID    string            `json:"review_id"`
	TenantID    string            `json:"tenant_id"`
	Direction   string            `json:"direction"`
	Fingerprint string            `json:"fingerprint"`
	Previous    string            `json:"previous,omitempty"`
	StartedAt   time.Time         `json:"started_at"`
	Backends    []ReviewedBackend `json:"backends"`
}

// ReviewedBackend identifies a particular revision of a destination. A
// shared address cannot establish which of several backends answered.
type ReviewedBackend struct {
	RevisionChanged bool   `json:"revision_changed,omitempty"`
	TargetID        string `json:"target_id"`
	Name            string `json:"name"`
	Revision        string `json:"revision"`
	Address         string `json:"address"`
	ServerName      string `json:"server_name,omitempty"`
}

// ApplicationVerification is a point-in-time claim about live service.
// It must be recomputed even after a successful rollout.
type ApplicationVerification struct {
	ReviewID    string                `json:"review_id"`
	Previous    string                `json:"previous,omitempty"`
	State       string                `json:"state"`
	Expected    int                   `json:"expected"`
	Verified    int                   `json:"verified"`
	Direction   string                `json:"direction"`
	Fingerprint string                `json:"fingerprint,omitempty"`
	StartedAt   time.Time             `json:"started_at"`
	AsOf        time.Time             `json:"as_of"`
	Backends    []BackendVerification `json:"backends"`
}

// BackendVerification preserves the observed leaf independently of the
// inventory's intended leaf, including on a mismatch.
type BackendVerification struct {
	ReviewedBackend
	State               string     `json:"state"`
	ObservedFingerprint string     `json:"observed_fingerprint,omitempty"`
	CheckedAt           *time.Time `json:"checked_at,omitempty"`
	EvidenceDigest      string     `json:"evidence_digest,omitempty"`
	Agent               string     `json:"agent,omitempty"`
	NextAction          string     `json:"next_action,omitempty"`
}

// The default relay checks hourly. After two missed sweeps, an old success
// remains useful history but cannot establish the current state.
const ApplicationObservationLifetime = 2 * time.Hour

func validDigest(text string) bool {
	if len(text) != 64 {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

func (c ApplicationChange) valid(now time.Time) bool {
	if c.TenantID == "" || c.StartedAt.IsZero() || now.Before(c.StartedAt) || len(c.Backends) == 0 ||
		(c.Direction != "replace" && c.Direction != "rollback") || !validDigest(c.Fingerprint) {
		return false
	}
	if (c.Direction == "rollback" || c.Previous != "") && (!validDigest(c.Previous) || strings.EqualFold(c.Previous, c.Fingerprint)) {
		return false
	}
	ids, addresses := map[string]bool{}, map[string]bool{}
	for _, b := range c.Backends {
		address := strings.ToLower(strings.TrimSpace(b.Address))
		if b.TargetID == "" || b.Revision == "" || address == "" || ids[b.TargetID] || addresses[address] {
			return false
		}
		ids[b.TargetID], addresses[address] = true, true
	}
	return true
}

// Evaluate consumes the latest event-projected evidence for the tenant.
// One relay can refresh a member repeatedly. It can never add a member.
// Local observations can contradict the network view but cannot supply it.
func (c ApplicationChange) Evaluate(now time.Time, rows []store.EndpointVerification) ApplicationVerification {
	out := ApplicationVerification{State: "unknown", Direction: c.Direction, Expected: len(c.Backends), Fingerprint: c.Fingerprint, StartedAt: c.StartedAt, AsOf: now.UTC(), Backends: []BackendVerification{}}
	out.ReviewID = c.ReviewID
	out.Previous = c.Previous
	if c.Direction == "rollback" {
		out.Fingerprint = c.Previous
	}
	if !c.valid(now) {
		for _, b := range c.Backends {
			out.Backends = append(out.Backends, BackendVerification{ReviewedBackend: b, State: "unknown", NextAction: "Review the membership and active certificate before comparing readings."})
		}
		return out
	}
	local, relay := map[string]store.EndpointVerification{}, map[string]store.EndpointVerification{}
	for _, row := range rows {
		if row.TenantID != c.TenantID {
			continue
		}
		var dest map[string]store.EndpointVerification
		switch row.Vantage {
		case "local":
			dest = local
		case "relay":
			dest = relay
		default:
			continue
		}
		if last, ok := dest[row.EndpointID]; !ok || row.EventSequence > last.EventSequence {
			dest[row.EndpointID] = row
		}
	}
	out.State = "open"
	for _, b := range c.Backends {
		r := relay[b.TargetID]
		member := BackendVerification{ReviewedBackend: b}
		if r.EndpointID != "" {
			member.ObservedFingerprint = r.ObservedFingerprint
			member.EvidenceDigest = r.EvidenceDigest
			member.Agent = r.AgentCommonName
			checked := r.LastCheckedAt.UTC()
			member.CheckedAt = &checked
		}
		member.State, member.NextAction = c.classifyBackend(now, out.Fingerprint, b, r, local[b.TargetID])
		if member.State == "verified" {
			out.Verified++
		}
		out.Backends = append(out.Backends, member)
	}
	if out.Expected == out.Verified {
		out.State = "verified"
		if c.Direction == "rollback" {
			out.State = "rolled_back"
		}
	}
	return out
}

func (c ApplicationChange) classifyBackend(now time.Time, want string, b ReviewedBackend, r, local store.EndpointVerification) (string, string) {
	switch {
	case b.RevisionChanged:
		return "revision_changed", "Review the changed, disabled or removed destination before accepting the rollout."
	case r.EndpointID == "":
		return "missing", "Collect a reading from a network relay for this backend."
	case r.Address != b.Address:
		return "address_changed", "Review the destination address and check the intended backend."
	case r.LastCheckedAt.Before(c.StartedAt) || r.LastCheckedAt.After(now) || now.Sub(r.LastCheckedAt) >= ApplicationObservationLifetime:
		return "stale", "Obtain a fresh reading after this change."
	case !validDigest(r.EvidenceDigest) || r.EventSequence == 0 || r.AgentCommonName == "":
		return "unconfirmed", "Obtain a signed receipt from the relay."
	case !r.Reached:
		return "unreachable", "Restore connectivity from the relay and check this backend again."
	case c.Direction == "replace" && c.Previous != "" && strings.EqualFold(r.ObservedFingerprint, c.Previous):
		return "previous", "This backend still serves the previous certificate. Check delivery and reload."
	case !strings.EqualFold(r.ObservedFingerprint, want):
		return "different", "Compare the served certificate with the intended fingerprint."
	case !strings.EqualFold(r.ExpectedFingerprint, want):
		return "superseded", "Check again with the expectation for this change."
	case r.Mismatch != "" || r.NotBefore.IsZero() || r.NotBefore.After(r.LastCheckedAt) || !now.Before(r.NotAfter):
		return "invalid", "Check the certificate validity, names and chain."
	case local.EndpointID != "" && !local.LastCheckedAt.Before(c.StartedAt) &&
		(local.Address != b.Address || !strings.EqualFold(local.ExpectedFingerprint, want) ||
			!local.LastCheckedAt.Before(r.LastCheckedAt) && (!local.Verified() || !strings.EqualFold(local.ObservedFingerprint, want))):
		return "conflict", "Reconcile the latest host observation with the relay reading."
	default:
		return "verified", ""
	}
}
