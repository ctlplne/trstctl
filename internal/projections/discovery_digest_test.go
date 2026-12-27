// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const digestSourceID = "00000000-0000-4000-8000-000000009701"

func digestRunID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-00000000970%d", n+1) }

// digestScan appends one scan of the source: its queue, a finding for each place, its end.
func digestScan(t *testing.T, log *events.Log, n int, at time.Time, places map[string]int) {
	t.Helper()
	run := digestRunID(n)
	mustAppend(t, log, events.Event{Type: projections.EventDiscoveryRunQueued, TenantID: tenantA, Time: at,
		Data: mustJSONAUD96(t, projections.DiscoveryRunQueued{ID: run, SourceID: digestSourceID, RequestedBy: "test"})})
	for ref, score := range places {
		mustAppend(t, log, events.Event{Type: projections.EventDiscoveryFindingRecorded, TenantID: tenantA, Time: at.Add(time.Second),
			Data: mustJSONAUD96(t, projections.DiscoveryFindingRecorded{
				ID: fmt.Sprintf("00000000-0000-4000-8000-%012x", len(ref)*1000+score), RunID: run, SourceID: digestSourceID,
				Kind: "x509_certificate", Ref: ref, Provenance: "network-relay:lab:" + ref, Fingerprint: "fp-" + ref, RiskScore: score,
				Metadata: json.RawMessage(`{"subject":"CN=` + ref + `","sans":["` + ref + `"],"issuer":"CN=Lab CA","not_after":"` + digestEnd(ref) + `"}`),
			})})
	}
	mustAppend(t, log, events.Event{Type: projections.EventDiscoveryRunCompleted, TenantID: tenantA, Time: at.Add(2 * time.Second),
		Data: mustJSONAUD96(t, projections.DiscoveryRunCompleted{ID: run, Status: "succeeded", Targets: len(places), Discovered: len(places)})})
}

// digestEnd gives one endpoint an expired certificate, the worst problem of the lot.
func digestEnd(ref string) string {
	if strings.HasPrefix(ref, "host12") {
		return "2020-01-02T00:00:00Z"
	}
	return "2030-01-02T00:00:00Z"
}

func digestMessages(t *testing.T, s *store.Store) []string {
	t.Helper()
	rows, err := s.SystemPool().Query(context.Background(),
		`SELECT idempotency_key || E'\n' || (convert_from(payload,'UTF8')::jsonb->>'subject') || E'\n' || (convert_from(payload,'UTF8')::jsonb->>'detail')
		   FROM outbox WHERE tenant_id = $1 AND destination = 'notification.risk' ORDER BY id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func startDigestSource(t *testing.T, log *events.Log, config string) {
	t.Helper()
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("Acme")})
	mustAppend(t, log, events.Event{Type: projections.EventDiscoverySourceUpserted, TenantID: tenantA,
		Data: mustJSONAUD96(t, projections.DiscoverySourceUpserted{ID: digestSourceID, Kind: "network", Name: "estate", Config: json.RawMessage(config)})})
}

// A scan of many endpoints sends one message that counts the urgent findings, names the worst
// first and says where the rest are. A second scan that sees the same findings sends nothing, and
// a rebuild of the read model sends nothing again and keeps what was reported.
func TestScanEndsWithOneMessageAndNeverRepeatsItself(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	log := openLog(t)
	p := projections.New(s)
	startDigestSource(t, log, `{"segment":"lab"}`)
	places := map[string]int{}
	for i := 0; i < 13; i++ {
		places[fmt.Sprintf("host%02d.lab.test:443", i)] = 80 + i
	}
	places["fine.lab.test:443"] = 10
	digestScan(t, log, 0, time.Now().Add(-3*time.Hour), places)
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	got := digestMessages(t, s)
	if len(got) != 1 {
		t.Fatalf("a scan of 14 endpoints queued %d messages, want 1: %q", len(got), got)
	}
	for _, want := range []string{"urgent-risk-run:" + digestRunID(0) + ":none", "found 13 urgent risks", "3 more", "Risk page", "1. host12.lab.test:443: Expired"} {
		if !strings.Contains(strings.ToLower(got[0]), strings.ToLower(want)) {
			t.Errorf("message lacks %q:\n%s", want, got[0])
		}
	}
	if strings.Contains(got[0], "fine.lab.test") || strings.Contains(got[0], "11. ") {
		t.Errorf("message names a finding that is not urgent or beyond the first ten:\n%s", got[0])
	}
	if strings.Contains(got[0], "New and not from trstctl") {
		t.Errorf("the first scan of a source is the starting point, but its message has a part for new certificates:\n%s", got[0])
	}

	digestScan(t, log, 1, time.Now().Add(-2*time.Hour), places)
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	if again := digestMessages(t, s); len(again) != 1 {
		t.Fatalf("a second scan of unchanged findings queued more messages: %q", again)
	}

	var before []string
	rows, err := s.SystemPool().Query(ctx, `SELECT id::text || alert_reported FROM discovery_findings WHERE tenant_id = $1 ORDER BY id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		before = append(before, v)
	}
	rows.Close()
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	if after := digestMessages(t, s); len(after) != 1 {
		t.Fatalf("a rebuild queued %d messages in all, want the 1 from the first projection", len(after))
	}
	rows, err = s.SystemPool().Query(ctx, `SELECT id::text || alert_reported FROM discovery_findings WHERE tenant_id = $1 ORDER BY id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		if i >= len(before) || before[i] != v {
			t.Fatalf("rebuilt finding %d reads %q, want %q", i, v, before)
		}
		i++
	}
	if i != len(before) {
		t.Fatalf("rebuild kept %d findings, want %d", i, len(before))
	}
}

// A certificate that nobody ordered, at a source that was scanned before, gets its own part in the
// message. A source can switch the part off.
func TestScanSaysWhatNobodyOrdered(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		wantPart     bool
	}{
		{"on by default", `{"segment":"lab"}`, true},
		{"switched off", `{"segment":"lab","new_certificate_alerts":false}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := newStore(t)
			log := openLog(t)
			startDigestSource(t, log, tc.config)
			digestScan(t, log, 0, time.Now().Add(-3*time.Hour), map[string]int{"old.lab.test:443": 10})
			digestScan(t, log, 1, time.Now().Add(-2*time.Hour), map[string]int{"old.lab.test:443": 10, "stranger.lab.test:8443": 10})
			if err := projections.New(s).ProjectCatchUp(ctx, log); err != nil {
				t.Fatal(err)
			}
			got := digestMessages(t, s)
			if !tc.wantPart {
				if len(got) != 0 {
					t.Fatalf("the source switched the part off, but a message went out: %q", got)
				}
				return
			}
			if len(got) != 1 || digestRunID(1) == "" || !strings.Contains(got[0], "urgent-risk-run:"+digestRunID(1)) {
				t.Fatalf("messages = %q, want one for the second scan only", got)
			}
			for _, want := range []string{"New and not from trstctl: 1", "stranger.lab.test:8443", "names stranger.lab.test", "issued by CN=Lab CA", "ends 2030-01-02"} {
				if !strings.Contains(got[0], want) {
					t.Errorf("message lacks %q:\n%s", want, got[0])
				}
			}
			if strings.Contains(got[0], "old.lab.test") {
				t.Errorf("message names the certificate that the first scan already saw:\n%s", got[0])
			}
		})
	}
}

// A reconciled emergency certificate was ordered, offline: a scan does not say otherwise.
func TestScanDoesNotCallAReconciledEmergencyCertificateUnordered(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	startDigestSource(t, log, `{"segment":"lab"}`)
	mustAppend(t, log, events.Event{Type: projections.EventBreakglassOfflineRecorded, TenantID: tenantA,
		Data: mustJSONAUD96(t, projections.BreakglassOfflineRecorded{RequestID: "op-1", Subject: "rescue.lab.test",
			Fingerprint: "fp-rescue.lab.test:443", IssuedAt: time.Now().Add(-3 * time.Hour), NotAfter: time.Now().Add(time.Hour)})})
	digestScan(t, log, 0, time.Now().Add(-3*time.Hour), map[string]int{"old.lab.test:443": 10})
	digestScan(t, log, 1, time.Now().Add(-2*time.Hour), map[string]int{"rescue.lab.test:443": 10, "stranger.lab.test:8443": 10})
	if err := projections.New(s).ProjectCatchUp(context.Background(), log); err != nil {
		t.Fatal(err)
	}
	got := digestMessages(t, s)
	if len(got) != 1 || !strings.Contains(got[0], "New and not from trstctl: 1") || strings.Contains(got[0], "rescue.lab.test") {
		t.Fatalf("messages = %q, want only the stranger", got)
	}
}
