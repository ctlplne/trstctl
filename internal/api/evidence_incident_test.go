// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func incidentEvent(t *testing.T, at time.Time, kind, who string, payload any) events.Event {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	e := events.Event{ID: kind + at.String(), Type: kind, Time: at, Data: data}
	if who != "" {
		e.Actor = &events.Actor{Subject: who}
	}
	return e
}

// A site is exposed from the moment the compromise was declared, by whichever way came
// first, until its new certificate was verified. A later revocation of the leaf does not
// move that moment.
func TestIncidentExposureCountsFromTheDeclaration(t *testing.T) {
	start := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	tracker := newCompromiseTracker()
	read := func(e events.Event) { tracker.observe(e, true) }
	seen := func(seconds int, site, fingerprint string) {
		read(incidentEvent(t, at(seconds), projections.EventEndpointVerified, "", projections.EndpointVerificationObserved{
			EndpointID: site, Address: "127.0.0.1:443", Vantage: "local", Reached: true, ObservedFingerprint: fingerprint}))
	}
	for _, site := range []string{"auth", "git", "pay", "wiki"} {
		seen(-3600, site, "old-"+site)
	}
	// pay's own certificate was revoked before anybody declared the incident.
	read(incidentEvent(t, at(-600), projections.EventCertificateRevoked, "lead", map[string]any{"fingerprint": "old-pay", "reason": "keyCompromise"}))
	// wiki left its certificate before the declaration and was never exposed.
	seen(-30, "wiki", "new-wiki")
	// The replacement of the CA starts at 0: that is the declaration for its sites.
	read(incidentEvent(t, at(0), projections.EventMigrationLedRunStarted, "lead", projections.MigrationRunRecorded{Run: migration.Run{
		ID: "run", Incident: &migration.IncidentPlan{Mode: migration.IncidentModeLive, CompromisedIssuerID: "ca-a"},
		Waves: []migration.RunWave{{Members: []migration.RunMember{
			{Binding: migration.MemberBinding{PredecessorFingerprint: "old-auth"}},
			{Binding: migration.MemberBinding{PredecessorFingerprint: "old-git"}},
			{Binding: migration.MemberBinding{PredecessorFingerprint: "old-pay"}},
			{Binding: migration.MemberBinding{PredecessorFingerprint: "old-wiki"}},
		}}},
	}}))
	seen(-500, "pay", "new-pay")
	seen(4, "auth", "new-auth")   // moved after 4 seconds
	seen(100, "auth", "old-auth") // taken back
	seen(220, "auth", "new-auth") // and moved again: 4 + 120 seconds in all
	seen(200, "git", "old-git")   // git never moves
	// The leaves are revoked later, which says nothing new about when this began.
	for i, fingerprint := range []string{"old-auth", "old-git"} {
		read(incidentEvent(t, at(260+i), projections.EventCertificateRevoked, "lead", map[string]any{"fingerprint": fingerprint, "reason": "keyCompromise"}))
	}
	rows := map[string]CompromiseExposure{}
	for _, row := range tracker.exposure(at(-3600), at(900)) {
		rows[row.EndpointID] = row
	}
	for site, want := range map[string]struct {
		seconds  int64
		declared int
		stopped  bool
	}{"auth": {124, 0, true}, "git": {900, 0, false}, "pay": {100, -600, true}} {
		row, ok := rows[site]
		if !ok || row.ExposedSeconds != want.seconds || !row.DeclaredAt.Equal(at(want.declared)) || (row.StoppedAt != nil) != want.stopped {
			t.Errorf("%s: %+v, want %d seconds from %v", site, row, want.seconds, at(want.declared))
		}
	}
	if len(rows) != 3 {
		t.Errorf("rows: %+v", rows)
	}
}

// What a person's incident covers counts from when the person opened it.
func TestIncidentExposureCountsFromAnIncidentAPersonOpened(t *testing.T) {
	start := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	tracker := newCompromiseTracker()
	tracker.observe(incidentEvent(t, start.Add(-time.Hour), projections.EventEndpointVerified, "", projections.EndpointVerificationObserved{
		EndpointID: "site", Vantage: "local", Reached: true, ObservedFingerprint: "leaf"}), true)
	tracker.observe(incidentEvent(t, start.Add(time.Minute), projections.EventCertificateRevoked, "lead",
		map[string]any{"fingerprint": "leaf", "reason": "keyCompromise"}), true)
	tracker.declareIncidents([]store.CompromiseIncident{{Source: "manual", DeclaredAt: start,
		Covers: []store.CoveredCredential{{Kind: store.CoveredCertificate, Ref: "leaf"}}}}, start.Add(-time.Hour), start.Add(time.Hour))
	rows := tracker.exposure(start.Add(-time.Hour), start.Add(time.Hour))
	// A check gives its time in whole seconds: a change seen in the second of the
	// declaration still lists the site, with no time exposed.
	quick := newCompromiseTracker()
	for i, fingerprint := range []string{"leaf", "next"} {
		quick.observe(incidentEvent(t, start.Add(time.Duration(i)*time.Minute), projections.EventEndpointVerified, "", projections.EndpointVerificationObserved{
			EndpointID: "site", Vantage: "local", Reached: true, ObservedFingerprint: fingerprint, ObservedAt: start}), true)
	}
	quick.observe(incidentEvent(t, start.Add(300*time.Millisecond), projections.EventCertificateRevoked, "lead",
		map[string]any{"fingerprint": "leaf", "reason": "keyCompromise"}), true)
	if got := quick.exposure(start.Add(-time.Hour), start.Add(time.Hour)); len(got) != 1 || got[0].StoppedAt == nil || got[0].ExposedSeconds != 0 {
		t.Fatalf("a change in the second of the declaration: %+v", got)
	}
	if len(rows) != 1 || !rows[0].DeclaredAt.Equal(start) || rows[0].ExposedSeconds != 3600 {
		t.Fatalf("rows: %+v", rows)
	}
}

// Every decision of a person about a replacement is listed with who and when; what the
// system does by itself is not.
func TestIncidentDecisionsListWhatPeopleDidToTheRun(t *testing.T) {
	start := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	run := migration.Run{ID: "run", Status: migration.RunRunning, Incident: &migration.IncidentPlan{CompromisedIssuerID: "ca-a"}}
	log := newDecisionLog()
	step := 0
	read := func(kind, who string, payload any) {
		step++
		log.observe(incidentEvent(t, start.Add(time.Duration(step)*time.Second), kind, who, payload), true)
	}
	advance := func(who string, change func(*migration.Run)) {
		next := run
		incident := *run.Incident
		next.Incident = &incident
		change(&next)
		run = next
		read(projections.EventMigrationLedRunAdvanced, who, projections.MigrationRunRecorded{Run: run})
	}
	read(projections.EventCACeremonyStarted, "lead", projections.CACeremonyStarted{CeremonyID: "c", Purpose: "revoke-ca:abc"})
	read(projections.EventCACeremonyApproved, "colleague", projections.CACeremonyApproved{CeremonyID: "c"})
	read(projections.EventMigrationLedRunStarted, "lead", projections.MigrationRunRecorded{Run: run})
	advance("agent:web1", func(r *migration.Run) { r.Status, r.AwaitingConfirmation = migration.RunPaused, "second" })
	advance("lead", func(r *migration.Run) { r.Status, r.AwaitingConfirmation = migration.RunRunning, "" })
	advance("lead", func(r *migration.Run) { r.Status = migration.RunPaused })
	advance("lead", func(r *migration.Run) { r.Status, r.TakeBack = migration.RunRollingBack, []string{"auth"} })
	advance("agent:web1", func(r *migration.Run) { r.Status = migration.RunComplete })
	advance("lead", func(r *migration.Run) { r.Status, r.Incident.RevocationStarted = migration.RunRunning, true })
	advance("lead", func(r *migration.Run) { r.AnchorRemovals = []migration.AnchorRemoval{{}} })
	read(projections.EventBreakglassOfflineRecorded, "lead", projections.BreakglassOfflineRecorded{
		Requester: "oncall", Approvals: []string{"lead", "officer"}, IssuedAt: start})
	var got []string
	for _, d := range log.items {
		got = append(got, d.Action+" "+d.DecidedBy)
	}
	want := []string{"asked_to_revoke_ca lead", "approved_revoking_ca colleague", "started_move lead", "went_on lead", "stopped lead",
		"took_back lead", "revoked_replaced lead", "removed_trust lead", "asked_for_emergency_certificate oncall",
		"approved_emergency_certificate lead", "approved_emergency_certificate officer"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("decisions:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
