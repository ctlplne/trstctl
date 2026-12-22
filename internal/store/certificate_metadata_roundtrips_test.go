// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateMetadataReceiptAndOrderRoundTrips(t *testing.T) {
	s, tracer := tracedStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	event := eventspec.Event{TenantID: tenantA, ID: "metadata-roundtrips", Type: "certificate.recorded", Sequence: 10}
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		applied := 0
		apply := func() error { applied++; return nil }
		summary := func() (store.CertificateIssuanceReceipt, error) {
			tracer.take()
			tracer.takeBatched()
			return store.CertificateIssuanceReceipt{Status: "not_mint"}, nil
		}
		if err := s.WithCertificateMetadataEventTx(ctx, tx, event, apply, summary); err != nil {
			return err
		}
		checkBatch := func(want ...string) {
			t.Helper()
			sent := tracer.take()
			statements := tracer.takeBatched()
			if !slices.Equal(sent, []string{"[batch]"}) || !slices.EqualFunc(statements, want, strings.Contains) {
				t.Errorf("expected one ordered batch of %q, got %q with statements %q", want, sent, statements)
			}
		}
		checkBatch("INSERT INTO certificate_metadata_receipts", "INSERT INTO certificate_metadata_watermarks")
		if err := s.GuardCertificateRecordingMetadataTx(ctx, tx, tenantA, "unrecorded", nil, 0); !errors.Is(err, store.ErrCertificateRecordingRebuildRequired) {
			t.Fatalf("zero head after a newer metadata event returned %v", err)
		}
		checkBatch("lock_certificate_metadata_order", "FROM certificate_metadata_watermarks", "FOR UPDATE")
		if err := s.WithCertificateMetadataEventTx(ctx, tx, event, apply, summary); err != nil {
			return err
		}
		checkBatch("lock_certificate_metadata_order", "FROM certificate_metadata_receipts", "FROM certificate_metadata_watermarks")
		if applied != 1 {
			t.Errorf("exact metadata receipt replay applied the event %d times", applied)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A statement that reads the watermark and takes the lock in the same
// snapshot can miss the writer it just waited for. The second statement
// has to see the committed receipt even when both use one network request.
func TestCertificateMetadataGuardSeesCommitAfterLockWait(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	reader := make(chan error, 1)
	err := s.WithTenant(ctx, tenantA, func(writer pgx.Tx) error {
		if err := s.LockCertificateMetadataOrderTx(ctx, writer, tenantA); err != nil {
			return err
		}
		var key int64
		if err := writer.QueryRow(ctx, `SELECT (classid::bigint << 32) | objid::bigint FROM pg_locks
			WHERE pid=pg_backend_pid() AND locktype='advisory' AND mode='ExclusiveLock' AND granted`).Scan(&key); err != nil {
			return err
		}
		go func() {
			reader <- s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				return s.GuardCertificateRecordingMetadataTx(ctx, tx, tenantA, "unrecorded", nil, 9)
			})
		}()
		waitForAdvisoryLockWaiter(t, s, key)
		e := eventspec.Event{TenantID: tenantA, ID: "concurrent-metadata", Type: "certificate.recorded", Sequence: 10}
		return s.WithCertificateMetadataEventTx(ctx, writer, e, func() error { return nil }, func() (store.CertificateIssuanceReceipt, error) {
			return store.CertificateIssuanceReceipt{Status: "not_mint"}, nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-reader; !errors.Is(err, store.ErrCertificateRecordingRebuildRequired) {
		t.Fatalf("recording at 9 after waiting for event 10 returned %v", err)
	}
}
