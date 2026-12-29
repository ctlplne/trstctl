// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/tenancy"
)

// ProjectionTenantQuarantined reports whether replay found an immutable event
// whose payload cannot be safely represented in this tenant's read model.
func (s *Store) ProjectionTenantQuarantined(ctx context.Context, tenantID string) (bool, error) {
	var quarantined bool
	err := s.poolFor(ctx).QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM projection_tenant_quarantines WHERE tenant_id=$1)`, tenantID).Scan(&quarantined)
	if err != nil {
		return false, fmt.Errorf("store: read projection tenant quarantine: %w", err)
	}
	return quarantined, nil
}

// ProjectionTenantQuarantinedTx sees an offboard deletion staged by atomic
// rebuild before a later registration of the same tenant UUID is replayed.
func (s *Store) ProjectionTenantQuarantinedTx(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	// The marker lock, then the read with a snapshot taken under it, in one
	// round trip.
	var quarantined bool
	batch := &pgx.Batch{}
	queueTenantQuarantineCheck(batch, tenantID)
	if err := runTxBatch(ctx, tx, batch, func(r pgx.BatchResults) (err error) {
		quarantined, err = readTenantQuarantineCheck(r)
		return err
	}); err != nil {
		return false, err
	}
	return quarantined, nil
}

func queueTenantQuarantineCheck(batch *pgx.Batch, tenantID string) {
	batch.Queue(lockProjectionTenantQuarantineSQL, projectionTenantQuarantineLockName(tenantID))
	batch.Queue(`SELECT EXISTS (SELECT 1 FROM projection_tenant_quarantines WHERE tenant_id=$1)`, tenantID)
}

func readTenantQuarantineCheck(r pgx.BatchResults) (quarantined bool, err error) {
	if _, err := r.Exec(); err != nil {
		return false, fmt.Errorf("store: lock projection tenant quarantine: %w", err)
	}
	if err := r.QueryRow().Scan(&quarantined); err != nil {
		return false, fmt.Errorf("store: read projection tenant quarantine in transaction: %w", err)
	}
	return quarantined, nil
}

// ProjectionTenantQuarantineMarker returns the tenant's quarantine coordinate:
// the first event that could not be projected and its fixed reason code.
func (s *Store) ProjectionTenantQuarantineMarker(ctx context.Context, tenantID string) (seq uint64, reasonCode string, found bool, err error) {
	return scanProjectionTenantQuarantineMarker(s.poolFor(ctx).QueryRow(ctx,
		`SELECT first_failed_seq, reason_code FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenantID))
}

// ProjectionTenantQuarantineMarkerTx is ProjectionTenantQuarantineMarker inside
// an atomic rebuild, under the tenant's marker lock.
func (s *Store) ProjectionTenantQuarantineMarkerTx(ctx context.Context, tx pgx.Tx, tenantID string) (seq uint64, reasonCode string, found bool, err error) {
	if err := lockProjectionTenantQuarantineTx(ctx, tx, tenantID); err != nil {
		return 0, "", false, err
	}
	return scanProjectionTenantQuarantineMarker(tx.QueryRow(ctx,
		`SELECT first_failed_seq, reason_code FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenantID))
}

func scanProjectionTenantQuarantineMarker(row pgx.Row) (uint64, string, bool, error) {
	var seq int64
	var reason string
	if err := row.Scan(&seq, &reason); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, "", false, nil
		}
		return 0, "", false, fmt.Errorf("store: read projection tenant quarantine marker: %w", err)
	}
	if seq <= 0 {
		return 0, "", false, fmt.Errorf("store: projection tenant quarantine marker has no sequence")
	}
	return uint64(seq), reason, true, nil // #nosec G115 -- checked positive above (CWE-190)
}

// ProjectionTenantQuarantine is one stopped organization: the first record that
// could not be projected and its fixed reason code.
type ProjectionTenantQuarantine struct {
	TenantID       string
	FailedSequence uint64
	ReasonCode     string
}

// ListProjectionTenantQuarantines returns every stopped organization, by the order of
// the records that stopped them.
func (s *Store) ListProjectionTenantQuarantines(ctx context.Context) ([]ProjectionTenantQuarantine, error) {
	rows, err := s.poolFor(ctx).Query(ctx,
		//trstctl:system-query — cross-tenant by design: a start and the operator's health views name every stopped organization
		`SELECT tenant_id::text, first_failed_seq, reason_code FROM projection_tenant_quarantines ORDER BY first_failed_seq`)
	if err != nil {
		return nil, fmt.Errorf("store: list projection tenant quarantines: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ProjectionTenantQuarantine, error) {
		var q ProjectionTenantQuarantine
		var seq int64
		err := row.Scan(&q.TenantID, &seq, &q.ReasonCode)
		q.FailedSequence = uint64(seq) // #nosec G115 -- the table accepts only positive sequences (CWE-190)
		return q, err
	})
}

// ProjectionTenantStopped returns the refusal of a stopped organization, or nil.
func (s *Store) ProjectionTenantStopped(ctx context.Context, tenantID string) error {
	sequence, reason, found, err := s.ProjectionTenantQuarantineMarker(ctx, tenantID)
	if err != nil || !found {
		return err
	}
	return stoppedRefusal(sequence, reason)
}

func stoppedRefusal(sequence uint64, reasonCode string) error {
	return &tenancy.Stopped{Record: sequence, NewerVersion: reasonCode == "unknown_core_schema"}
}

// DeleteAllProjectionTenantQuarantinesTx removes every marker at the start of an atomic
// rebuild, which records again the ones that are still true.
func (s *Store) DeleteAllProjectionTenantQuarantinesTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: the rebuild of every tenant judges every marker again
		`DELETE FROM projection_tenant_quarantines`)
	if err != nil {
		return fmt.Errorf("store: delete projection tenant quarantines: %w", err)
	}
	return nil
}

// DeleteProjectionTenantQuarantineTx ends the old tenant lifecycle during an
// atomic rebuild. The new registration of this UUID must not inherit its denial.
func (s *Store) DeleteProjectionTenantQuarantineTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if err := lockProjectionTenantQuarantineTx(ctx, tx, tenantID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx,
		`DELETE FROM projection_tenant_quarantines WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return fmt.Errorf("store: delete projection tenant quarantine in transaction: %w", err)
	}
	return nil
}

// RecordProjectionTenantQuarantine keeps the first failed sequence. It writes
// only bounded, fixed diagnostic codes; the event remains the audit source.
// Replaying the same history after a crash is idempotent.
func (s *Store) RecordProjectionTenantQuarantine(ctx context.Context, tenantID string, seq uint64, reasonCode string) error {
	if !validProjectionTenantQuarantine(tenantID, seq, reasonCode) {
		return fmt.Errorf("store: invalid projection tenant quarantine coordinate")
	}
	tx, err := s.poolFor(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: start projection tenant quarantine transaction: %w", err)
	}
	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}()
	if err := s.RecordProjectionTenantQuarantineTx(ctx, tx, tenantID, seq, reasonCode); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit projection tenant quarantine: %w", err)
	}
	return nil
}

// RecordProjectionTenantQuarantineTx participates in atomic rebuild so a later
// offboard event in that same transaction can erase the marker it just derived.
func (s *Store) RecordProjectionTenantQuarantineTx(ctx context.Context, tx pgx.Tx, tenantID string, seq uint64, reasonCode string) error {
	if !validProjectionTenantQuarantine(tenantID, seq, reasonCode) {
		return fmt.Errorf("store: invalid projection tenant quarantine coordinate")
	}
	if err := lockProjectionTenantQuarantineTx(ctx, tx, tenantID); err != nil {
		return err
	}
	return recordProjectionTenantQuarantine(ctx, tx, tenantID, seq, reasonCode)
}

// A marker writer and event admission share this tenant key through commit,
// so admission reads the committed marker after an in-flight writer settles.
const lockProjectionTenantQuarantineSQL = `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`

func projectionTenantQuarantineLockName(tenantID string) string {
	return "projection-tenant-quarantine\x1f" + tenantID
}

func lockProjectionTenantQuarantineTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if _, err := tx.Exec(ctx, lockProjectionTenantQuarantineSQL, projectionTenantQuarantineLockName(tenantID)); err != nil {
		return fmt.Errorf("store: lock projection tenant quarantine: %w", err)
	}
	return nil
}

type projectionTenantQuarantineWriter interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func recordProjectionTenantQuarantine(ctx context.Context, writer projectionTenantQuarantineWriter, tenantID string, seq uint64, reasonCode string) error {
	if !validProjectionTenantQuarantine(tenantID, seq, reasonCode) {
		return fmt.Errorf("store: invalid projection tenant quarantine coordinate")
	}
	_, err := writer.Exec(ctx,
		`INSERT INTO projection_tenant_quarantines (tenant_id, first_failed_seq, reason_code)
		 VALUES ($1,$2,$3) ON CONFLICT (tenant_id) DO NOTHING`, tenantID, int64(seq), reasonCode) // #nosec G115 -- range checked above (CWE-190)
	if err != nil {
		return fmt.Errorf("store: record projection tenant quarantine: %w", err)
	}
	return nil
}

func validProjectionTenantQuarantine(tenantID string, seq uint64, reasonCode string) bool {
	return tenantID != "" && seq > 0 && seq <= math.MaxInt64 &&
		(reasonCode == "nul_text" || reasonCode == "invalid_utf8" || reasonCode == "workload_source_target_conflict" ||
			reasonCode == "json_unicode_escape" || reasonCode == "json_number_range" ||
			reasonCode == "pcas_delegation_floor_out_of_range" || reasonCode == "discovery_finding_unprojectable" ||
			reasonCode == "agent_heartbeat_invalid" || reasonCode == "native_failure_receipt_invalid" ||
			reasonCode == "migration_approval_duplicate_start" ||
			reasonCode == "migration_restore_inconsistent" ||
			reasonCode == "attester_trust_source_referenced" || reasonCode == "secret_sync_trust_source_missing" ||
			reasonCode == "projection_rejected" || reasonCode == "unknown_core_schema")
}
