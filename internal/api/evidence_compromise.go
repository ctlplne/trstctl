// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// What a revocation reason says happened counts in the incident report, however
// the revocation was made: the reason is read from the event, not guessed from
// its type.

// compromiseEventTypes are the revocations whose reason can declare a compromise.
var compromiseEventTypes = []string{"certificate.revoked", "certificate.revocation.batch.applied", "ca.authority.revoked",
	"agent.cert.revoked", "identity.revoked", "ca.certificate.revoked"}

// CompromiseDeclaration is one revocation for compromise.
type CompromiseDeclaration struct {
	DeclaredAt time.Time `json:"declared_at"`
	Reason     string    `json:"reason"`
	Event      string    `json:"event"`
	EventID    string    `json:"event_id"`
	// Count is how many credentials the one act revoked.
	Count int `json:"count"`
	// DecidedBy is left out of a scheduled report, which is retained; the audit
	// log names the person under EventID.
	DecidedBy string `json:"decided_by,omitempty"`
}

// CompromiseExposure is how long one checked site still presented a certificate
// of a compromised key or authority after it was declared, by trstctl's own checks.
type CompromiseExposure struct {
	EndpointID  string    `json:"endpoint_id"`
	Address     string    `json:"address"`
	Fingerprint string    `json:"fingerprint"`
	DeclaredAt  time.Time `json:"declared_at"`
	// StoppedAt is when a check first saw another certificate; absent while
	// the last check still saw the compromised one.
	StoppedAt      *time.Time `json:"stopped_at,omitempty"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	ExposedSeconds int64      `json:"exposed_seconds"`
}

type compromiseTracker struct {
	declarations []CompromiseDeclaration
	declared     map[string]time.Time // fingerprint to the first declaration
	authorities  map[string]time.Time
	observations []projections.EndpointVerificationObserved
}

func newCompromiseTracker() *compromiseTracker {
	return &compromiseTracker{declared: map[string]time.Time{}, authorities: map[string]time.Time{}}
}

func isCompromiseReason(reason string) bool {
	return reason == string(crypto.RevocationReasonKeyCompromise) || reason == "cACompromise" || reason == "aACompromise"
}

func declare(times map[string]time.Time, key string, at time.Time) {
	key = strings.ToLower(key)
	if prior, ok := times[key]; key != "" && (!ok || at.Before(prior)) {
		times[key] = at
	}
}

// observe reads one event. Verification results are kept whatever the window:
// when a site stopped presenting a certificate can be later than the window.
func (t *compromiseTracker) observe(e events.Event, inWindow bool) {
	if e.Type == projections.EventEndpointVerified {
		var seen projections.EndpointVerificationObserved
		if json.Unmarshal(e.Data, &seen) == nil && seen.Reached && seen.ObservedFingerprint != "" {
			if seen.ObservedAt.IsZero() {
				seen.ObservedAt = e.Time
			}
			t.observations = append(t.observations, seen)
		}
		return
	}
	if !inWindow || !slices.Contains(compromiseEventTypes, e.Type) {
		return
	}
	var revoked struct {
		ID          string `json:"id"`
		Fingerprint string `json:"fingerprint"`
		Reason      string `json:"reason"`
		Items       []struct {
			Fingerprint string `json:"fingerprint"`
			Matched     bool   `json:"matched"`
		} `json:"items"`
	}
	if json.Unmarshal(e.Data, &revoked) != nil || !isCompromiseReason(revoked.Reason) {
		return
	}
	d := CompromiseDeclaration{DeclaredAt: e.Time, Reason: revoked.Reason, Event: e.Type, EventID: e.ID, Count: 1}
	if e.Actor != nil {
		d.DecidedBy = e.Actor.Subject
	}
	declare(t.declared, revoked.Fingerprint, e.Time)
	if len(revoked.Items) > 0 {
		d.Count = 0
		for _, item := range revoked.Items {
			if item.Matched {
				d.Count++
				declare(t.declared, item.Fingerprint, e.Time)
			}
		}
	}
	if e.Type == projections.EventCAAuthorityRevoked {
		declare(t.authorities, revoked.ID, e.Time)
	}
	t.declarations = append(t.declarations, d)
}

// exposure reports every checked site that presented a compromised certificate
// after, or up to, its declaration.
func (t *compromiseTracker) exposure(through time.Time) []CompromiseExposure {
	sort.SliceStable(t.observations, func(i, j int) bool { return t.observations[i].ObservedAt.Before(t.observations[j].ObservedAt) })
	open := map[string]*CompromiseExposure{}
	presented := map[string]string{}
	var out []CompromiseExposure
	for _, seen := range t.observations {
		key := seen.EndpointID + "\x00" + seen.Vantage
		fingerprint := strings.ToLower(seen.ObservedFingerprint)
		declared, compromised := t.declared[fingerprint]
		if current := open[key]; current != nil && current.Fingerprint != fingerprint && !compromised {
			at := seen.ObservedAt
			current.StoppedAt = &at
			current.ExposedSeconds = max(0, int64(at.Sub(current.DeclaredAt).Seconds()))
			out = append(out, *current)
			delete(open, key)
		}
		if compromised && open[key] == nil && (!seen.ObservedAt.Before(declared) || presented[key] != fingerprint) {
			// Seen before the declaration: the site presents it until a check says otherwise.
			open[key] = &CompromiseExposure{EndpointID: seen.EndpointID, Address: seen.Address, Fingerprint: fingerprint, DeclaredAt: declared, LastSeenAt: seen.ObservedAt}
		}
		if compromised && open[key] != nil {
			open[key].Fingerprint, open[key].LastSeenAt = fingerprint, seen.ObservedAt
		}
		presented[key] = fingerprint
	}
	for _, current := range open {
		current.ExposedSeconds = max(0, int64(through.Sub(current.DeclaredAt).Seconds()))
		out = append(out, *current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		return out[i].DeclaredAt.Before(out[j].DeclaredAt)
	})
	return out
}

// addAuthorityCertificates counts every certificate of a compromised authority
// as compromised from the authority's declaration.
func (a *API) addAuthorityCertificates(ctx context.Context, tenantID string, t *compromiseTracker) error {
	for id, at := range t.authorities {
		fingerprints, err := a.store.AuthorityCertificateFingerprints(ctx, tenantID, id)
		if err != nil {
			return err
		}
		for _, fingerprint := range fingerprints {
			declare(t.declared, fingerprint, at)
		}
	}
	return nil
}

func compromiseSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	declaration := &Schema{Type: "object", Properties: map[string]*Schema{"declared_at": timestamp(), "reason": str(), "event": str(), "event_id": str(), "count": integer(), "decided_by": str()},
		Required: []string{"declared_at", "reason", "event", "event_id", "count"}}
	exposure := &Schema{Type: "object", Properties: map[string]*Schema{"endpoint_id": str(), "address": str(), "fingerprint": str(), "declared_at": timestamp(),
		"stopped_at": timestamp(), "last_seen_at": timestamp(), "exposed_seconds": integer()},
		Required: []string{"endpoint_id", "address", "fingerprint", "declared_at", "last_seen_at", "exposed_seconds"}}
	return map[string]*Schema{"CompromiseDeclaration": declaration, "CompromiseExposure": exposure}
}
