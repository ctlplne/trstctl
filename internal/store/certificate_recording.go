// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// LockCertificateRecordingTx serializes even the first record, when no row yet
// exists. The transaction is already tenant/RLS scoped; this lock does not
// replace that boundary. Hash collisions only serialize unrelated fingerprints.
func (s *Store) LockCertificateRecordingTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string) error {
	return s.lockCertificateRecordingThenTx(ctx, tx, tenantID, fingerprint, nil, nil)
}

// LockCertificateRecordingHeadTx is LockCertificateRecordingTx followed by
// CertificateRecordingHeadTx, which reads under the locks, in one round trip.
func (s *Store) LockCertificateRecordingHeadTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string) (head CertificateRecordingHead, err error) {
	err = s.lockCertificateRecordingThenTx(ctx, tx, tenantID, fingerprint,
		func(batch *pgx.Batch) { batch.Queue(certificateRecordingHeadSQL, tenantID, fingerprint) },
		func(r pgx.BatchResults) (err error) {
			head, err = scanCertificateRecordingHead(r.QueryRow())
			return err
		})
	return head, err
}

func (s *Store) lockCertificateRecordingThenTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string,
	queue func(*pgx.Batch), read func(pgx.BatchResults) error,
) error {
	if tenantID == "" || fingerprint == "" {
		return errors.New("store: certificate recording requires tenant and fingerprint")
	}
	batch := &pgx.Batch{}
	// A transaction of another tenant fails here, and PostgreSQL then runs nothing
	// that follows: no lock is taken for a tenant outside the transaction's scope.
	batch.Queue(`SELECT 1 / CASE WHEN current_setting('trstctl.tenant_id',true)::uuid = $1::uuid THEN 1 ELSE 0 END`, tenantID)
	// Live writers must take the relation lock before the fingerprint lock.
	// Otherwise a rebuild could hold the table and wait on our fingerprint
	// while we hold that fingerprint and wait on its table: a lock inversion.
	// PostgreSQL executes this finite batch in the same relation -> metadata ->
	// fingerprint order as individual calls, and any statement failure is
	// returned before the caller can read history or append an event.
	batch.Queue(`LOCK TABLE certificates IN ROW EXCLUSIVE MODE`)
	batch.Queue(certificateMetadataOrderLockSQL, tenantID)
	// Atomic rebuild/restore already excludes every other certificate writer.
	// The SQL predicate avoids retaining an advisory lock per replayed leaf.
	// Canonical PostgreSQL UUID spelling keeps equivalent tenant IDs together.
	//trstctl:system-query — within the tenant's RLS context, inspect only this backend's granted lock in the system pg_locks catalog; no tenant data or other backend identity is selected (AN-1 exemption).
	batch.Queue(`SELECT pg_advisory_xact_lock(hashtextextended(
		'certificate-recording' || chr(31) || $1::uuid::text || chr(31) || $2::text,0))
		WHERE NOT EXISTS (
		SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='relation'
		AND relation='certificates'::regclass AND mode='AccessExclusiveLock' AND granted
	)`, tenantID, fingerprint)
	if queue != nil {
		queue(batch)
	}
	return runTxBatch(ctx, tx, batch, func(r pgx.BatchResults) error {
		if _, err := r.Exec(); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "22012" {
				return errors.New("store: certificate recording tenant differs from transaction scope (AN-1)")
			}
			return err
		}
		for range 3 {
			if _, err := r.Exec(); err != nil {
				return err
			}
		}
		if read == nil {
			return nil
		}
		return read(r)
	})
}

// ErrCertificateRecordingRebuildRequired distinguishes an upgraded old row from
// a first record. Replaying only certificate events over an old row could erase
// newer ownership projections; a complete ordered rebuild is required instead.
var ErrCertificateRecordingRebuildRequired = errors.New("store: certificate recording requires a full retained read-model rebuild")

type CertificateRecordingHead struct {
	EventID  string
	Sequence uint64
	Exists   bool
}

func (s *Store) CertificateRecordingHeadTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string) (CertificateRecordingHead, error) {
	return scanCertificateRecordingHead(tx.QueryRow(ctx, certificateRecordingHeadSQL, tenantID, fingerprint))
}

const certificateRecordingHeadSQL = `SELECT recording_event_id,recording_sequence FROM certificates WHERE tenant_id=$1 AND fingerprint=$2`

func scanCertificateRecordingHead(row pgx.Row) (CertificateRecordingHead, error) {
	var head CertificateRecordingHead
	var seq int64
	err := row.Scan(&head.EventID, &seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return head, nil
	}
	if err != nil {
		return head, err
	}
	if seq < 0 || (seq > 0 && head.EventID == "") {
		return head, errors.New("store: invalid certificate recording cursor")
	}
	head.Sequence, head.Exists = uint64(seq), true
	return head, nil
}

// CertificateRecordingRecoveryState is how far a tenant's certificate
// recording recovery has verified its metadata history (migration 0436).
type CertificateRecordingRecoveryState struct {
	// Through: every metadata event of the tenant at or below it had an exact
	// completion receipt when an earlier scan, under the metadata fence, last
	// verified it.
	Through uint64
	// Cursor is where the rotating re-verification of the history at or below
	// Through resumes.
	Cursor uint64
	// RecheckFrom is 0, or the lowest sequence whose receipt changed since the
	// last scan; the next scan re-verifies from there.
	RecheckFrom uint64
}

// CertificateRecordingRecoveryStateTx reads the tenant's recovery state. A
// tenant with no watermark row has recorded no certificate metadata: its
// state is zero and its next scan starts at the lifetime floor.
func (s *Store) CertificateRecordingRecoveryStateTx(ctx context.Context, tx pgx.Tx, tenantID string) (CertificateRecordingRecoveryState, error) {
	var through, cursor int64
	var recheck *int64
	err := tx.QueryRow(ctx, `SELECT recovered_through,reverify_cursor,recheck_from FROM certificate_metadata_watermarks WHERE tenant_id=$1`,
		tenantID).Scan(&through, &cursor, &recheck)
	if errors.Is(err, pgx.ErrNoRows) {
		return CertificateRecordingRecoveryState{}, nil
	}
	if err != nil {
		return CertificateRecordingRecoveryState{}, err
	}
	var from int64
	if recheck != nil {
		from = *recheck
		if from <= 0 {
			return CertificateRecordingRecoveryState{}, errors.New("store: invalid certificate recording recheck marker")
		}
	}
	if through < 0 || cursor < 0 || from < 0 {
		return CertificateRecordingRecoveryState{}, errors.New("store: invalid certificate recording recovery state")
	}
	return CertificateRecordingRecoveryState{Through: uint64(through), Cursor: uint64(cursor), RecheckFrom: uint64(from)}, nil
}

// SaveCertificateRecordingRecoveryStateTx records a completed scan: every
// metadata event of the tenant through `through` now has an exact receipt in
// this transaction, the rotating re-verification resumes at cursor, and no
// receipt has changed since. The caller holds the tenant metadata fence; a
// rollback undoes the save with the scan. The checkpoint never moves back. A
// tenant without a watermark row yet keeps none.
func (s *Store) SaveCertificateRecordingRecoveryStateTx(ctx context.Context, tx pgx.Tx, tenantID string, through, cursor uint64) error {
	if through > math.MaxInt64 || cursor > math.MaxInt64 {
		return errors.New("store: certificate recording recovery state exceeds PostgreSQL bigint")
	}
	_, err := tx.Exec(ctx, `UPDATE certificate_metadata_watermarks
		SET recovered_through=greatest(recovered_through,$2),reverify_cursor=$3,recheck_from=NULL
		WHERE tenant_id=$1`, tenantID, int64(through), int64(cursor))
	return err
}

// ApplyCertificateRecordingHeadTx runs only after the projector's effects for
// this exact event succeed in the same transaction. SQL rollback cannot erase
// the source event that command recovery must replay before its next append.
func (s *Store) ApplyCertificateRecordingHeadTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint, eventID string, sequence uint64, issued bool) error {
	// An unsequenced projection cannot establish an immutable log origin or
	// a recovery checkpoint. Only events actually returned by the log can.
	if sequence == 0 {
		return nil
	}
	if sequence > math.MaxInt64 || eventID == "" {
		return errors.New("store: invalid certificate event cursor")
	}
	tag, err := tx.Exec(ctx, `UPDATE certificates SET recording_event_id=$3,recording_sequence=$4,
		issuance_event_id=CASE WHEN issuance_event_id='' AND $5::boolean THEN $3 ELSE issuance_event_id END
		WHERE tenant_id=$1 AND fingerprint=$2 AND recording_sequence<$4`,
		tenantID, fingerprint, eventID, int64(sequence), issued)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("store: certificate recording cursor did not advance")
	}
	return nil
}

// ValidateCertificateIssuanceBindingTx runs after missing source events have
// been recovered, under the same fingerprint transaction lock as the append.
// Empty ordinary import fields update metadata without replacing public output.
func (s *Store) ValidateCertificateIssuanceBindingTx(ctx context.Context, tx pgx.Tx, tenantID string, in Certificate) error {
	if len(in.CertificateDER) != 0 {
		info, err := certinfo.InspectDER(in.CertificateDER)
		if err != nil || info.SHA256Fingerprint != in.Fingerprint ||
			(in.Serial != "" && info.SerialNumber != in.Serial) {
			return fmt.Errorf("%w: certificate identity differs from exact DER", ErrIdempotencyConflict)
		}
	}
	if in.ValidityAnchor != nil {
		if in.NotBefore == nil || in.NotAfter == nil {
			return fmt.Errorf("%w: validity anchor requires both signed bounds", ErrIdempotencyConflict)
		}
		if err := validateCertificateValidityAnchor(in, in.CertificateDER); err != nil {
			return err
		}
	}
	var retainedKey, binding string
	var der, public []byte
	var anchor *time.Time
	err := tx.QueryRow(ctx, `SELECT issuance_idempotency_key,issuance_request_binding,certificate_der,certificate_pem,validity_anchor
		FROM certificates WHERE tenant_id=$1 AND fingerprint=$2`, tenantID, in.Fingerprint).
		Scan(&retainedKey, &binding, &der, &public, &anchor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if anchor != nil {
		if len(in.CertificateDER) > 0 && !bytes.Equal(in.CertificateDER, der) {
			return fmt.Errorf("%w: anchored certificate public material differs", ErrIdempotencyConflict)
		}
		if in.ValidityAnchor != nil && !anchor.Equal(*in.ValidityAnchor) {
			return fmt.Errorf("%w: certificate validity anchor differs", ErrIdempotencyConflict)
		}
		// A later observation cannot change the signed bounds used with this
		// immutable anchor. Missing observation fields preserve those bounds.
		retained := in
		retained.ValidityAnchor = anchor
		if err := validateCertificateValidityAnchor(retained, der); err != nil {
			return err
		}
	}
	if strings.HasPrefix(retainedKey, "broker-issue:") &&
		((in.IssuanceIdempotencyKey != "" && in.IssuanceIdempotencyKey != retainedKey) ||
			(in.IssuanceRequestBinding != "" && in.IssuanceRequestBinding != binding)) {
		return fmt.Errorf("%w: certificate broker binding differs", ErrIdempotencyConflict)
	}
	if strings.HasPrefix(retainedKey, "issue:transition:") &&
		((in.IssuanceIdempotencyKey != "" && in.IssuanceIdempotencyKey != retainedKey) ||
			(len(in.CertificatePEM) > 0 && len(public) > 0 && !bytes.Equal(in.CertificatePEM, public)) ||
			(len(in.CertificateDER) > 0 && len(der) > 0 && !bytes.Equal(in.CertificateDER, der))) {
		return fmt.Errorf("%w: certificate issuance key or public material differs", ErrIdempotencyConflict)
	}
	return nil
}

func validateCertificateValidityAnchor(in Certificate, der []byte) error {
	if len(in.CertificatePEM) > 0 {
		if _, err := certinfo.ParsePublicPEMChain(in.CertificatePEM, der); err != nil {
			return fmt.Errorf("%w: anchored certificate public envelope differs: %v", ErrIdempotencyConflict, err)
		}
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		return fmt.Errorf("%w: validity anchor requires the signed certificate: %v", ErrIdempotencyConflict, err)
	}
	anchor := in.ValidityAnchor
	if anchor == nil || anchor.IsZero() || anchor.Before(info.NotBefore) || !anchor.Before(info.NotAfter) ||
		!anchor.Equal(anchor.Truncate(time.Microsecond)) ||
		info.SHA256Fingerprint != in.Fingerprint ||
		(in.NotBefore != nil && !in.NotBefore.Equal(info.NotBefore)) ||
		(in.NotAfter != nil && !in.NotAfter.Equal(info.NotAfter)) {
		return fmt.Errorf("%w: certificate validity anchor or signed bounds differ", ErrIdempotencyConflict)
	}
	return nil
}
