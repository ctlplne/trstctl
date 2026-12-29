// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// WithCertificateProjectionOrderTx makes the actual envelope sequence visible
// only during one projector call. It does not authorize a tenant or replace RLS.
// The previous value is restored so unrelated writes in the same transaction
// cannot borrow this event's provenance. Rebuild uses the same event path.
// This scope does not acquire the certificate fence: unrelated event handlers
// may already hold their own domain locks. Certificate-dependent projectors
// admit before their first dependency read/row lock; direct SQL writers share
// the same fence through the BEFORE STATEMENT trigger.
//
// A caller that stages the event (WithStagedCertificateOrder) lets the scope span the
// round trips it makes anyway: AdmitProjectionTx has opened it, and the event's receipt
// closes it. A failed apply always ends its transaction or the savepoint around it, and
// PostgreSQL then restores the settings itself.
func (s *Store) WithCertificateProjectionOrderTx(ctx context.Context, tx pgx.Tx, tenantID string, sequence uint64, apply func() error) (err error) {
	order := stagedCertificateOrder(ctx)
	staged := order != nil
	if !staged {
		order = &CertificateProjectionOrder{}
	}
	if !order.open {
		if sequence > math.MaxInt64 {
			return errors.New("store: certificate projection sequence exceeds PostgreSQL bigint")
		}
		if err := order.scanEnter(tx.QueryRow(ctx, enterCertificateProjectionOrderSQL, tenantID, strconv.FormatUint(sequence, 10)), tenantID, sequence); err != nil {
			return err
		}
	} else if order.tenantID != tenantID || order.sequence != sequence {
		return errors.New("store: certificate projection order belongs to another event")
	}
	defer func() {
		if err == nil && staged {
			return
		}
		if leaveErr := order.LeaveTx(ctx, tx); err == nil {
			err = leaveErr
		}
	}()
	err = apply()
	var pgerr *pgconn.PgError
	if errors.As(err, &pgerr) && pgerr.Code == "TC001" {
		return fmt.Errorf("%w: %s", ErrCertificateRecordingRebuildRequired, pgerr.Message)
	}
	return err
}

// CertificateProjectionOrder is the certificate order of one event while its
// projection runs, and the settings it replaced.
type CertificateProjectionOrder struct {
	open                     bool
	tenantID                 string
	sequence                 uint64
	previous, previousTenant string
}

type stagedCertificateOrderKey struct{}

// WithStagedCertificateOrder returns the context for staging one event, whose
// certificate order AdmitProjectionTx opens and RecordStagedProjectionEventReceiptTx
// (or LeaveTx) closes.
func WithStagedCertificateOrder(ctx context.Context) (context.Context, *CertificateProjectionOrder) {
	order := &CertificateProjectionOrder{}
	return context.WithValue(ctx, stagedCertificateOrderKey{}, order), order
}

func stagedCertificateOrder(ctx context.Context) *CertificateProjectionOrder {
	order, _ := ctx.Value(stagedCertificateOrderKey{}).(*CertificateProjectionOrder)
	return order
}

// enterCertificateProjectionOrderSQL materializes the previous settings before setting
// either value. A scope mismatch yields no row, so it changes neither setting.
const enterCertificateProjectionOrderSQL = `WITH prior AS MATERIALIZED (
		SELECT coalesce(current_setting('trstctl.certificate_projection_sequence', true), '') AS sequence,
		       coalesce(current_setting('trstctl.certificate_projection_tenant', true), '') AS tenant
		WHERE current_setting('trstctl.tenant_id', true)::uuid = $1::text::uuid
	)
	SELECT sequence, tenant,
	       set_config('trstctl.certificate_projection_sequence', $2, true),
	       set_config('trstctl.certificate_projection_tenant', $1, true)
	FROM prior`

const leaveCertificateProjectionOrderSQL = `SELECT set_config('trstctl.certificate_projection_sequence',$1,true),set_config('trstctl.certificate_projection_tenant',$2,true)`

func (o *CertificateProjectionOrder) scanEnter(row pgx.Row, tenantID string, sequence uint64) error {
	err := row.Scan(&o.previous, &o.previousTenant, nil, nil)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("store: certificate projection tenant differs from transaction scope (AN-1)")
	}
	if err != nil {
		return err
	}
	o.open, o.tenantID, o.sequence = true, tenantID, sequence
	return nil
}

// LeaveTx closes the scope if it is open, restoring the settings it replaced.
func (o *CertificateProjectionOrder) LeaveTx(ctx context.Context, tx pgx.Tx) error {
	if o == nil || !o.open {
		return nil
	}
	o.open = false
	if _, err := tx.Exec(ctx, leaveCertificateProjectionOrderSQL, o.previous, o.previousTenant); err != nil {
		return fmt.Errorf("store: restore certificate projection scope: %w", err)
	}
	return nil
}

// queueLeave is LeaveTx at the head of a batch; the returned function reads it.
func (o *CertificateProjectionOrder) queueLeave(batch *pgx.Batch) func(pgx.BatchResults) error {
	if o == nil || !o.open {
		return func(pgx.BatchResults) error { return nil }
	}
	o.open = false
	batch.Queue(leaveCertificateProjectionOrderSQL, o.previous, o.previousTenant)
	return func(r pgx.BatchResults) error {
		if _, err := r.Exec(); err != nil {
			return fmt.Errorf("store: restore certificate projection scope: %w", err)
		}
		return nil
	}
}

// GuardCertificateRecordingMetadataTx locks the leaf AND the predecessor that
// recording can supersede, before checking order. Ordinary metadata writers do
// not share the fingerprint advisory lock. The statement-level tenant fence
// covers even zero-row writers; row metadata retains per-leaf provenance too.
// Unknown legacy metadata and later effects require the existing full ordered
// rebuild. This method never restores a field or pretends the event was applied.
func (s *Store) GuardCertificateRecordingMetadataTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string, replacesID *string, sequence uint64) error {
	_, err := s.GuardCertificateRecordingTx(ctx, tx, tenantID, fingerprint, replacesID, sequence)
	return err
}

// GuardCertificateRecordingTx is GuardCertificateRecordingMetadataTx, and says whether
// the leaf it locked is already recorded.
func (s *Store) GuardCertificateRecordingTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string, replacesID *string, sequence uint64) (recorded bool, err error) {
	if sequence > math.MaxInt64 {
		return false, errors.New("store: invalid certificate metadata sequence")
	}
	// Keep these as two ordered statements. Under READ COMMITTED the watermark
	// read takes its snapshot after a competing writer releases the fence.
	batch := &pgx.Batch{}
	batch.Queue(certificateMetadataOrderLockSQL, tenantID)
	batch.Queue(`SELECT latest_sequence,unknown_write FROM certificate_metadata_watermarks WHERE tenant_id=$1`, tenantID)
	batch.Queue(`SELECT id::text,metadata_sequence,fingerprint=$2 FROM certificates
        WHERE tenant_id=$1 AND (fingerprint=$2 OR id=$3::uuid)
        ORDER BY id FOR UPDATE`, tenantID, fingerprint, replacesID)
	err = runTxBatch(ctx, tx, batch, func(results pgx.BatchResults) error {
		if _, err := results.Exec(); err != nil {
			return err
		}
		var latest int64
		var unknown bool
		if err := results.QueryRow().Scan(&latest, &unknown); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if unknown || latest < 0 || uint64(latest) > sequence {
			return fmt.Errorf("%w: tenant certificate statement at %d (unknown=%t) is later than retained recording %d", ErrCertificateRecordingRebuildRequired, latest, unknown, sequence)
		}
		rows, err := results.Query()
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var latest int64
			var own bool
			if err := rows.Scan(&id, &latest, &own); err != nil {
				return err
			}
			recorded = recorded || own
			// A zero head checks only the tenant statement fence above.
			if sequence > 0 && (latest <= 0 || uint64(latest) > sequence) {
				return fmt.Errorf("%w: retained event %d cannot overwrite certificate %s metadata at %d; stop incremental recovery and run the authorized ordered rebuild", ErrCertificateRecordingRebuildRequired, sequence, id, latest)
			}
		}
		return rows.Err()
	})
	return recorded, err
}

// LockCertificateMetadataOrderTx shares the statement trigger's tenant lock.
// Projectors take it before their row/fingerprint locks; a recording command
// holds it before scanning the log and before any irreversible append.
func (s *Store) LockCertificateMetadataOrderTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, certificateMetadataOrderLockSQL, tenantID)
	return err
}

const certificateMetadataOrderLockSQL = `SELECT lock_certificate_metadata_order($1::uuid)`
