// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// What a revocation reason says happened counts in the incident report, however
// the revocation was made: the reason is read from the event, not guessed from
// its type.

// compromiseEventTypes are the revocations whose reason can declare a compromise.
var compromiseEventTypes = []string{"certificate.revoked", "certificate.revocation.batch.applied", "ca.authority.revoked",
	"agent.cert.revoked", "identity.revoked", "ca.certificate.revoked", "ssh.cert.revoked", "codesign.key_disabled"}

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
	EndpointID string `json:"endpoint_id"`
	Address    string `json:"address"`
	// Site names the identities bound to the destination, and Destination the destination:
	// many hosts answer at the same address.
	Site        string    `json:"site,omitempty"`
	Destination string    `json:"destination,omitempty"`
	Vantage     string    `json:"vantage,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	DeclaredAt  time.Time `json:"declared_at"`
	// StoppedAt is when a check last saw the change to another certificate; absent while
	// the last check still saw the compromised one.
	StoppedAt      *time.Time `json:"stopped_at,omitempty"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	ExposedSeconds int64      `json:"exposed_seconds"`
}

type compromiseTracker struct {
	declarations []CompromiseDeclaration
	// declared and authorities hold the moment from which each certificate, by fingerprint,
	// and each CA authority counts as compromised: the earliest of every way it was said.
	declared    map[string]time.Time
	authorities map[string]time.Time
	// counted are those of which one of the ways lies in the report's window.
	counted      map[string]bool
	observations []projections.EndpointVerificationObserved
}

func newCompromiseTracker() *compromiseTracker {
	return &compromiseTracker{declared: map[string]time.Time{}, authorities: map[string]time.Time{}, counted: map[string]bool{}}
}

// declare records that key counts as compromised from at.
func (t *compromiseTracker) declare(times map[string]time.Time, key string, at time.Time, inWindow bool) {
	if key = strings.ToLower(key); key == "" {
		return
	}
	if prior, ok := times[key]; !ok || at.Before(prior) {
		times[key] = at
	}
	t.counted[key] = t.counted[key] || inWindow
}

// observe reads one event. Verification results and declarations are kept whatever the
// window: a site can stop presenting a certificate later than the window, and can have
// been declared compromised before it.
func (t *compromiseTracker) observe(e events.Event, inWindow bool) {
	switch {
	case e.Type == projections.EventEndpointVerified:
		var seen projections.EndpointVerificationObserved
		if json.Unmarshal(e.Data, &seen) == nil && seen.Reached && seen.ObservedFingerprint != "" {
			if seen.ObservedAt.IsZero() {
				seen.ObservedAt = e.Time
			}
			t.observations = append(t.observations, seen)
		}
	case e.Type == projections.EventMigrationLedRunStarted:
		t.observeReplacementRun(e, inWindow)
	case e.Type == projections.EventIncidentFleetReissuanceRecorded:
		var run projections.IncidentFleetReissuanceRecorded
		if json.Unmarshal(e.Data, &run) == nil && run.Mode == string(migration.IncidentModeLive) {
			t.declare(t.authorities, run.IssuerID, e.Time, inWindow)
		}
	case slices.Contains(compromiseEventTypes, e.Type):
		t.observeRevocation(e, inWindow)
	}
}

// observeReplacementRun reads the start of a live replacement of a compromised authority.
func (t *compromiseTracker) observeReplacementRun(e events.Event, inWindow bool) {
	var started projections.MigrationRunRecorded
	if json.Unmarshal(e.Data, &started) != nil || started.Run.Incident == nil || started.Run.Incident.Mode != migration.IncidentModeLive {
		return
	}
	t.declare(t.authorities, started.Run.Incident.CompromisedIssuerID, e.Time, inWindow)
	for _, wave := range started.Run.Waves {
		for _, member := range wave.Members {
			t.declare(t.declared, member.Binding.PredecessorFingerprint, e.Time, inWindow)
		}
	}
}

func (t *compromiseTracker) observeRevocation(e events.Event, inWindow bool) {
	var revoked struct {
		ID          string `json:"id"`
		Fingerprint string `json:"fingerprint"`
		Reason      string `json:"reason"`
		Items       []struct {
			Fingerprint string `json:"fingerprint"`
			Matched     bool   `json:"matched"`
		} `json:"items"`
	}
	if json.Unmarshal(e.Data, &revoked) != nil {
		return
	}
	reason := projections.CompromiseReason(revoked.Reason)
	if reason == "" {
		return
	}
	d := CompromiseDeclaration{DeclaredAt: e.Time, Reason: reason, Event: e.Type, EventID: e.ID, Count: 1}
	if e.Actor != nil {
		d.DecidedBy = e.Actor.Subject
	}
	t.declare(t.declared, revoked.Fingerprint, e.Time, inWindow)
	if len(revoked.Items) > 0 {
		d.Count = 0
		for _, item := range revoked.Items {
			if item.Matched {
				d.Count++
				t.declare(t.declared, item.Fingerprint, e.Time, inWindow)
			}
		}
	}
	if e.Type == projections.EventCAAuthorityRevoked {
		t.declare(t.authorities, revoked.ID, e.Time, inWindow)
	}
	if inWindow {
		t.declarations = append(t.declarations, d)
	}
}

// declareIncidents applies the incidents that a person opened: what such an incident covers
// counts from the moment it was opened. An incident that a revocation opened says no more
// than the revocations themselves, and one act can take in a later, other compromise.
func (t *compromiseTracker) declareIncidents(incidents []store.CompromiseIncident, from, through time.Time) {
	for _, incident := range incidents {
		if incident.Source != "manual" || incident.DeclaredAt.After(through) {
			continue
		}
		inWindow := incident.ClosedAt == nil || !incident.ClosedAt.Before(from)
		for _, covered := range incident.Covers {
			switch covered.Kind {
			case store.CoveredCertificate:
				t.declare(t.declared, covered.Ref, incident.DeclaredAt, inWindow)
			case store.CoveredAuthority:
				t.declare(t.authorities, covered.Ref, incident.DeclaredAt, inWindow)
			}
		}
	}
}

// siteExposure is one checked site while its observations are read in order.
type siteExposure struct {
	row     CompromiseExposure
	open    bool
	since   time.Time
	total   time.Duration
	checked bool
}

// see takes one observation of the site. A site that was taken back and moved again adds up
// its times; the time between, on a clean certificate, does not count.
func (s *siteExposure) see(seen projections.EndpointVerificationObserved, declared time.Time, compromised bool) {
	at := seen.ObservedAt
	checked := s.checked
	s.checked = true
	if !compromised {
		if s.open {
			s.total += max(0, at.Sub(s.since))
			s.open = false
			// A change seen before the declaration ends no exposure. A check gives its time in
			// whole seconds, so one in the second of the declaration counts as after it.
			if at.After(s.row.DeclaredAt.Add(-time.Second)) {
				s.row.StoppedAt = &at
			}
		}
		return
	}
	fingerprint := strings.ToLower(seen.ObservedFingerprint)
	if s.row.DeclaredAt.IsZero() || declared.Before(s.row.DeclaredAt) {
		s.row.DeclaredAt = declared
	}
	s.row.Fingerprint, s.row.LastSeenAt = fingerprint, at
	if !s.open {
		s.open, s.row.StoppedAt, s.since = true, nil, declared
		// A site that was last seen on a clean certificate came back to this one when the
		// check saw it, not at the declaration.
		if checked && at.After(declared) {
			s.since = at
		}
	}
}

// exposure reports every checked site that presented a counted, compromised certificate at
// or after its declaration, and still did or stopped inside the window.
func (t *compromiseTracker) exposure(from, through time.Time) []CompromiseExposure {
	sort.SliceStable(t.observations, func(i, j int) bool { return t.observations[i].ObservedAt.Before(t.observations[j].ObservedAt) })
	sites := map[string]*siteExposure{}
	for _, seen := range t.observations {
		key := seen.EndpointID + "\x00" + seen.Vantage
		site := sites[key]
		if site == nil {
			site = &siteExposure{row: CompromiseExposure{EndpointID: seen.EndpointID, Address: seen.Address, Vantage: seen.Vantage}}
			sites[key] = site
		}
		fingerprint := strings.ToLower(seen.ObservedFingerprint)
		declared, known := t.declared[fingerprint]
		site.see(seen, declared, known && t.counted[fingerprint])
	}
	var out []CompromiseExposure
	for _, site := range sites {
		total := site.total
		switch {
		case site.open:
			total += max(0, through.Sub(site.since))
		case site.row.StoppedAt == nil || site.row.StoppedAt.Before(from):
			continue
		}
		site.row.ExposedSeconds = int64(total.Seconds())
		out = append(out, site.row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		if out[i].EndpointID != out[j].EndpointID {
			return out[i].EndpointID < out[j].EndpointID
		}
		return out[i].Vantage < out[j].Vantage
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
			t.declare(t.declared, fingerprint, at, t.counted[strings.ToLower(id)])
		}
	}
	return nil
}

func compromiseSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	declaration := &Schema{Type: "object", Properties: map[string]*Schema{"declared_at": timestamp(), "reason": str(), "event": str(), "event_id": str(), "count": integer(), "decided_by": str()},
		Required: []string{"declared_at", "reason", "event", "event_id", "count"}}
	exposure := &Schema{Type: "object", Properties: map[string]*Schema{"endpoint_id": str(), "address": str(), "site": str(), "destination": str(), "vantage": str(), "fingerprint": str(), "declared_at": timestamp(),
		"stopped_at": timestamp(), "last_seen_at": timestamp(), "exposed_seconds": integer()},
		Required: []string{"endpoint_id", "address", "fingerprint", "declared_at", "last_seen_at", "exposed_seconds"}}
	return map[string]*Schema{"CompromiseDeclaration": declaration, "CompromiseExposure": exposure}
}
