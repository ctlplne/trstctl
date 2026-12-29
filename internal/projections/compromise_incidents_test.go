// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestCompromisedByEventNamesWhatIsCoveredExactly(t *testing.T) {
	for _, c := range []struct {
		name, kind, data string
		want             []store.CoveredCredential
	}{
		{"the largest SSH serial number", projections.EventSSHCertificateRevoked, `{"serial":18446744073709551615,"reason":"key compromise"}`,
			[]store.CoveredCredential{{Kind: store.CoveredSSHCertificate, Ref: "18446744073709551615"}}},
		{"a key ID, which can be a person's name", projections.EventSSHCertificateRevoked, `{"key_id":"ana@example.test","reason":"keyCompromise"}`,
			[]store.CoveredCredential{{Kind: store.CoveredSSHCertificate, Ref: "by key ID, the-event"}}},
		{"an agent's certificate by its serial number", projections.EventAgentCertRevoked, `{"id":"agent-1","serial":"0a1b","fingerprint":"ff","reason":"Key Compromise"}`,
			[]store.CoveredCredential{{Kind: store.CoveredAgentCertificate, Ref: "0a1b", AgentID: "agent-1"}}},
		{"an agent's certificate by its fingerprint", projections.EventAgentCertRevoked, `{"id":"agent-1","fingerprint":"ff","reason":"keyCompromise"}`,
			[]store.CoveredCredential{{Kind: store.CoveredAgentCertificate, Ref: "ff", AgentID: "agent-1"}}},
		{"no compromise", projections.EventSSHCertificateRevoked, `{"serial":7,"reason":"left the company"}`, nil},
	} {
		_, got, ok := projections.CompromisedByEvent(events.Event{ID: "the-event", Type: c.kind, Data: []byte(c.data)})
		if fmt.Sprint(got) != fmt.Sprint(c.want) || ok != (c.want != nil) {
			t.Errorf("%s: %v %v, want %v", c.name, got, ok, c.want)
		}
	}
}

// Revocations from before an organization's mark open no incident, neither when the read
// model is built again. An act that takes back many credentials is one incident that covers
// each of them once.
func TestRevocationsOpenIncidentsFromTheMarkOn(t *testing.T) {
	s, log := newStore(t), openLog(t)
	p := projections.New(s)
	revoke := func(serial int) {
		t.Helper()
		appendEvent(t, t.Context(), log, events.Event{Type: projections.EventSSHCertificateRevoked, TenantID: tenantA,
			Data: fmt.Appendf(nil, `{"serial":%d,"reason":"keyCompromise"}`, serial)})
	}
	appendEvent(t, t.Context(), log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("a")})
	revoke(1)
	if err := p.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	unmarked, err := s.TenantsWithoutIncidentTracking(t.Context())
	if err != nil || len(unmarked) != 1 || unmarked[0].ID != tenantA || unmarked[0].RegisteredAt == 0 {
		t.Fatalf("organizations without the mark: %v, %v", unmarked, err)
	}
	appendEvent(t, t.Context(), log, events.Event{Type: projections.EventIncidentTrackingStarted, TenantID: tenantA, Data: []byte(`{}`)})
	const act = 1500
	for serial := 2; serial < 2+act; serial++ {
		revoke(serial)
	}
	revoke(2) // the same certificate again
	check := func(when string) {
		t.Helper()
		open, err := s.ListCompromiseIncidents(t.Context(), tenantA, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(open) != 1 || len(open[0].Covers) != act || open[0].Covers[0].Ref != "2" || open[0].Covers[act-1].Ref != fmt.Sprint(act+1) {
			t.Fatalf("%s: %d incidents, the first covers %d of %d", when, len(open), len(open[0].Covers), act)
		}
	}
	if err := p.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	check("as the events came")
	if err := projections.New(s).Rebuild(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	check("after a rebuild")
	if unmarked, err = s.TenantsWithoutIncidentTracking(t.Context()); err != nil || len(unmarked) != 0 {
		t.Fatalf("organizations without the mark after it was set: %v, %v", unmarked, err)
	}
}
