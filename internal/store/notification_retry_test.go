// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestNotificationRetryBindsOnlyTheOriginalDelivery(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	var id int64
	var req store.NotificationRetry
	const other = "f1124d92-6725-4810-9e9e-69dfec48b32c"
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,attempts,last_error,status)
 VALUES($1,'notification.expiry',$2,'private-retry-identity',10,'old provider reported private-address','failed') RETURNING id`, tenantA, []byte("private-body")).Scan(&id); err != nil {
			return err
		}
		candidate, eligible, err := s.LockNotificationRetryTx(ctx, tx, tenantA, id)
		if err == nil && !eligible {
			t.Error("expected eligible original command")
		}
		req = candidate
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(req)
	if err != nil || bytes.Contains(raw, []byte("private-")) || req.FailureClass != "external_delivery_failed" {
		t.Fatal("arbitrary delivery detail escaped into retry audit")
	}
	if err := s.WithTenant(ctx, other, func(tx pgx.Tx) error {
		_, _, err := s.LockNotificationRetryTx(ctx, tx, other, id)
		return err
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("other tenant got a retry candidate: %v", err)
	}
	apply := func(r store.NotificationRetry) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyNotificationRetryTx(ctx, tx, tenantA, "retry-record", r) })
	}
	changed := req
	changed.PreviousAttempts++
	if !errors.Is(apply(changed), store.ErrIdempotencyConflict) {
		t.Fatal("changed attempt count accepted")
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET payload=$3 WHERE tenant_id=$1 AND id=$2`, tenantA, id, []byte("different-receiver"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(apply(req), store.ErrIdempotencyConflict) {
		t.Fatal("changed payload accepted")
	}
	row, err := s.GetNotificationOutbox(ctx, tenantA, id)
	if err != nil || row.OutboxStatus != "failed" || row.Attempts != 10 || row.HasRetryHistory {
		t.Fatal("rejected request changed the delivery")
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantA, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := apply(req); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNotificationOutbox(ctx, tenantA, id); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("replay recreated a pruned command")
	}
}
