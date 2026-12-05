// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A redelivered outbox row re-applies the recorded result of its own request.
// When a newer request for the same action has since been recorded, the
// finding keeps showing the newer one.
func TestProviderActionKeepsTheNewerRequestOverAReappliedOlderStep(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	sourceID, runID, findingID := uuid(tenantA, 29411), uuid(tenantA, 29412), uuid(tenantA, 29413)
	step := func(requestID, status string, at time.Time) store.DiscoveryFindingProviderAction {
		return store.DiscoveryFindingProviderAction{
			TenantID: tenantA, FindingID: findingID, Action: "revoke_grant", Status: status,
			Provider: "okta", RequestID: requestID, At: at,
		}
	}
	apply := func(steps ...store.DiscoveryFindingProviderAction) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			for _, one := range steps {
				if err := s.ApplyDiscoveryFindingProviderActionTx(ctx, tx, one); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	shown := func() (requestID, status string) {
		t.Helper()
		var raw []byte
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT metadata #> '{provider_actions,revoke_grant}' FROM discovery_findings WHERE tenant_id=$1 AND id=$2`,
				tenantA, findingID).Scan(&raw)
		}); err != nil {
			t.Fatal(err)
		}
		var state struct {
			RequestID string `json:"request_id"`
			Status    string `json:"status"`
		}
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		return state.RequestID, state.Status
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
			ID: sourceID, TenantID: tenantA, Kind: "oauth_grant", Name: "provider-action-order", Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: tenantA, SourceID: sourceID, Status: "queued", CreatedAt: now}); err != nil {
			return err
		}
		return s.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{
			ID: findingID, TenantID: tenantA, RunID: runID, SourceID: sourceID, Kind: "oauth_grant", Ref: "ref-" + findingID,
			Provenance: "provider-action-order", Fingerprint: "fp-" + findingID, RiskScore: 40, Metadata: []byte(`{}`), DiscoveredAt: now,
		})
	}); err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	firstFailed := step("request-1", "failed", now.Add(time.Second))
	apply(step("request-1", "queued", now), firstFailed)
	apply(step("request-2", "queued", now.Add(2*time.Second)), step("request-2", "failed", now.Add(3*time.Second)))
	// The first request's row is delivered again and records its result again.
	apply(firstFailed)
	if id, status := shown(); id != "request-2" || status != "failed" {
		t.Fatalf("the finding shows %s %s; want the newer request-2 failed", id, status)
	}
	// The same step applied twice, and a later step, still land.
	apply(step("request-2", "failed", now.Add(3*time.Second)), step("request-3", "confirmed", now.Add(4*time.Second)))
	if id, status := shown(); id != "request-3" || status != "confirmed" {
		t.Fatalf("the finding shows %s %s; want request-3 confirmed", id, status)
	}
}
