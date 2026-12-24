// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// P14-L2-O1: a finding a later run observes again at another urgent score —
// a certificate distrusted since, say — is recorded at the new score, and the
// message of that run says it got worse. The re-observation does not fail on
// the message's key. Another destination under that key is still a conflict.
func TestReobservedFindingAtAnotherUrgentScoreIsReportedAgainP14L2O1(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := context.Background()
	const (
		sourceID = "00000000-0000-4000-8000-0000000014a1"
		firstRun = "00000000-0000-4000-8000-0000000014a2"
		laterRun = "00000000-0000-4000-8000-0000000014a3"
	)
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
			ID: sourceID, TenantID: tenantA, Kind: "agent", Name: "p14l2o1-host",
			Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		for _, run := range []string{firstRun, laterRun} {
			if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{
				ID: run, TenantID: tenantA, SourceID: sourceID, Status: "running", CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, nil)
	input := store.DiscoveryFinding{
		RunID: firstRun, SourceID: sourceID, Kind: "x509_certificate", Ref: "edge.p14l2o1.example.test:443",
		Provenance: "agent:filesystem", Fingerprint: "p14l2o1-fingerprint", RiskScore: 80,
		Metadata: json.RawMessage(`{"display_name":"edge certificate"}`),
	}
	endRun := func(run string) {
		t.Helper()
		if err := orch.CompleteDiscoveryRun(ctx, tenantA, store.DiscoveryRun{ID: run, Status: "succeeded", Targets: 1, Discovered: 1}); err != nil {
			t.Fatalf("end run %s: %v", run, err)
		}
	}
	first, err := orch.RecordDiscoveryFinding(ctx, tenantA, input)
	if err != nil {
		t.Fatalf("first observation: %v", err)
	}
	endRun(firstRun)
	later := input
	later.RunID, later.RiskScore = laterRun, 95
	second, err := orch.RecordDiscoveryFinding(ctx, tenantA, later)
	if err != nil {
		t.Fatalf("the re-observation at a new urgent score: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("the re-observation is finding %s, not %s", second.ID, first.ID)
	}
	endRun(laterRun)
	var risk int
	if err := s.SystemPool().QueryRow(ctx, `SELECT risk_score FROM discovery_findings WHERE tenant_id = $1 AND id = $2`,
		tenantA, first.ID).Scan(&risk); err != nil {
		t.Fatal(err)
	}
	if risk != 95 {
		t.Fatalf("the finding reads risk %d after the re-observation, want 95", risk)
	}
	// The first scan reported the finding as urgent; the second reports it again only because it
	// is now critical.
	for _, run := range []string{firstRun, laterRun} {
		var payload []byte
		if err := s.SystemPool().QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`,
			tenantA, "urgent-risk-run:"+run+":none").Scan(&payload); err != nil {
			t.Fatalf("message of run %s: %v", run, err)
		}
		var alert notify.Alert
		if json.Unmarshal(payload, &alert) != nil || alert.Kind != notify.KindUrgentRisk {
			t.Fatalf("message of run %s = %+v", run, alert)
		}
	}

	// A key that is already bound to one destination refuses another.
	err = s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.EnqueueDiscoveryDigestTx(ctx, tx, tenantA, "notification.elsewhere", []byte(`{"kind":"risk.urgent"}`), "urgent-risk-run:"+laterRun+":none")
	})
	if !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("another destination under the message's key = %v, want ErrIdempotencyConflict", err)
	}
}
