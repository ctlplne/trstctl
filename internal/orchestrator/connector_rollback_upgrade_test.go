// SPDX-License-Identifier: BUSL-1.1
package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Migration0211 assigns zero to existing rows; an old snapshot shape can omit
// the nullable column. Both must retain the current receipt when a lagging tail
// reaches an older authentic result already present in the same event history.
func TestRollbackLegacyCursorRebuiltBeforeLaggingTail(t *testing.T) {
	for _, legacy := range []string{"zero", "null"} {
		t.Run(legacy, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			s, log, _ := recordingSpine(t)
			o := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
			seedRollbackPredecessor(t, o)
			request := orchestrator.ConnectorRollbackRequest{Connector: "f5", Target: "execution-route", PredecessorFingerprint: "old-leaf", SuccessorFingerprint: "new-leaf"}
			q, _, err := requestRollbackReceipt(ctx, o, request, "first-restore")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE outbox SET status='delivered', claim_attempts=1, claim_completed_at=now(), delivered_at=now() WHERE tenant_id=$1 AND id=$2`, tenantA, q.OutboxID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := o.RecordConnectorRollbackResult(ctx, tenantA, q.IdempotencyKey, 1, store.ConnectorDeliveryReceipt{
				OutboxID: &q.OutboxID, Destination: "connector.rollback", Connector: "f5", Target: request.Target, Fingerprint: "old-leaf", Status: "rolled_back",
			}); err != nil {
				t.Fatal(err)
			}
			var oldResult events.Event
			if err := log.Replay(ctx, 0, func(ev events.Event) error {
				if ev.Type != projections.EventConnectorDeliveryRecorded {
					return nil
				}
				var p projections.ConnectorDeliveryRecorded
				if err := json.Unmarshal(ev.Data, &p); err != nil {
					return err
				}
				row, rowErr := projections.OutboxRowIDPtr(tenantA, p.OutboxRef)
				if p.Status == "rolled_back" && rowErr == nil && row != nil && *row == q.OutboxID {
					oldResult = ev
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if oldResult.ID == "" {
				t.Fatal("missing authentic old result")
			}
			_, second, err := requestRollbackReceipt(ctx, o, request, "second-restore")
			if err != nil {
				t.Fatal(err)
			}
			// Keep the prior application's row bytes, replacing only the newly added
			// column with the value supplied by upgrade or an omitted snapshot field.
			var legacyCursor any = int64(0)
			if legacy == "null" {
				legacyCursor = nil
			}
			if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE connector_delivery_receipts SET latest_event_sequence=$3 WHERE tenant_id=$1 AND id=$2`, tenantA, second.ID, legacyCursor)
				return err
			}); err != nil {
				t.Fatal(err)
			}

			// An existing shared NATS consumer can lag PostgreSQL after a prior boot's
			// catch-up. Build that durable cursor using the real API, stopping before
			// acknowledging the old result. No receipt projection runs during priming.
			pause := errors.New("controlled legacy-consumer pause")
			err = log.TailFrom(ctx, func(context.Context) (uint64, error) { return 0, nil }, func(ev events.Event) error {
				if ev.Sequence == oldResult.Sequence {
					return pause
				}
				return nil
			})
			if !errors.Is(err, pause) {
				t.Fatalf("consumer prime: %v", err)
			}
			// A worker that already read this SQL checkpoint can still receive
			// the old result after another replica has finished catching up.
			if err := s.AdvanceProjectionCheckpoint(ctx, oldResult.Sequence-1); err != nil {
				t.Fatal(err)
			}
			laggingCheckpoint, err := s.ProjectionCheckpoint(ctx)
			if err != nil || laggingCheckpoint != oldResult.Sequence-1 {
				t.Fatalf("prior worker checkpoint = %d, err = %v, want %d", laggingCheckpoint, err, oldResult.Sequence-1)
			}
			head, err := log.LastSequence(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.AdvanceProjectionCheckpoint(ctx, head); err != nil {
				t.Fatal(err)
			}
			// Warm startup must rebuild the receipt cursor from retained history
			// even though the shared SQL checkpoint has already reached the head.
			if err := projections.New(s).ProjectCatchUp(ctx, log); err != nil {
				t.Fatal(err)
			}
			var resumed uint64
			err = log.TailFrom(ctx, func(context.Context) (uint64, error) { return laggingCheckpoint, nil }, func(ev events.Event) error {
				resumed = ev.Sequence
				if err := projections.New(s).Apply(ctx, ev); err != nil {
					return err
				}
				return pause
			})
			if !errors.Is(err, pause) || resumed != oldResult.Sequence {
				t.Fatalf("legacy tail did not resume old result: seq=%d err=%v", resumed, err)
			}

			// A newly started worker reads the current SQL checkpoint. JetStream
			// still has the old unacknowledged result; the tail must acknowledge
			// that prefix and deliver the next genuinely new event to the projector.
			next, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantB, Data: tenantRegisteredJSON("post-upgrade")})
			if err != nil {
				t.Fatal(err)
			}
			var delivered events.Event
			err = log.TailFrom(ctx, s.ProjectionCheckpoint, func(ev events.Event) error {
				delivered = ev
				if err := projections.New(s).Apply(ctx, ev); err != nil {
					return err
				}
				return pause
			})
			if !errors.Is(err, pause) || delivered.ID != next.ID || delivered.Sequence != next.Sequence {
				t.Fatalf("first fresh callback after checkpoint %d = %q seq=%d err=%v, want %q seq=%d", head, delivered.ID, delivered.Sequence, err, next.ID, next.Sequence)
			}

			read, err := s.GetConnectorDeliveryReceipt(ctx, tenantA, second.ID)
			if err != nil {
				t.Fatal(err)
			}
			if read.Status != "rollback_queued" || read.IdempotencyKey != "second-restore" {
				t.Fatalf("legacy %s cursor let older result replace retained request: sequence=%d receipt=%s key=%s", legacy, oldResult.Sequence, read.Status, read.IdempotencyKey)
			}
		})
	}
}

func TestRollbackLegacyRebuildQuarantinesUnsupportedTenantHistory(t *testing.T) {
	ctx := t.Context()
	s, log, _ := recordingSpine(t)
	o := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	seedRollbackPredecessor(t, o)
	request := orchestrator.ConnectorRollbackRequest{Connector: "f5", Target: "execution-route", PredecessorFingerprint: "old-leaf", SuccessorFingerprint: "new-leaf"}
	_, prior, err := requestRollbackReceipt(ctx, o, request, "retained-restore")
	if err != nil {
		t.Fatal(err)
	}
	head, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AdvanceProjectionCheckpoint(ctx, head); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE connector_delivery_receipts SET latest_event_sequence=0 WHERE tenant_id=$1 AND id=$2`, tenantA, prior.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A retained event with an unsupported known schema confines the tenant
	// while preserving the last valid rollback receipt.
	if _, err := log.Append(ctx, events.Event{Type: projections.EventConnectorDeliveryRecorded, TenantID: tenantA, SchemaVersion: 999, Data: json.RawMessage(`{"id":"unsupported","status":"rolled_back"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := projections.New(s).ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("legacy rebuild did not confine the unsupported tenant event: %v", err)
	}
	if quarantined, err := s.ProjectionTenantQuarantined(ctx, tenantA); err != nil || !quarantined {
		t.Fatalf("unsupported tenant history quarantine=%t err=%v", quarantined, err)
	}
	got, err := s.GetConnectorDeliveryReceipt(ctx, tenantA, prior.ID)
	if err != nil || got.Status != "rollback_queued" || got.IdempotencyKey != "retained-restore" {
		t.Fatalf("confined rebuild changed prior receipt: %+v %v", got, err)
	}
	if legacy, err := s.ConnectorRollbackProjectionNeedsRebuild(ctx); err != nil || legacy {
		t.Fatalf("confined rebuild retained a stale legacy cursor: %t %v", legacy, err)
	}
	if after, err := s.ProjectionCheckpoint(ctx); err != nil || after != head+1 {
		t.Fatalf("confined rebuild checkpoint = %d, err=%v, want %d", after, err, head+1)
	}
}
