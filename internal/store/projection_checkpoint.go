// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ProjectionAdvisoryLockKey is the fixed PostgreSQL advisory-lock key every
// instance takes for the duration of a boot projection catch-up (RESIL-004).
// Because all replicas of one deployment share the database and the key, only one
// catch-up runs at a time: a second replica booting concurrently BLOCKS on this
// lock until the first finishes, then resumes from the advanced checkpoint and has
// little or nothing left to apply. This serializes the otherwise-uncoordinated
// per-replica catch-up into the shared read-model tables, so a non-idempotent
// apply ordering cannot interleave between two projectors. The value spells ASCII
// "ctlprj"; operators can see it held in pg_locks (locktype = 'advisory'). It is a
// DIFFERENT key from the migration lock so a catch-up and a migration do not block
// each other.
const ProjectionAdvisoryLockKey int64 = 0x63746C70726A // "ctlprj"

// maxProjectionTailErrorBytes keeps one poison diagnostic small enough for
// readiness and operator readout paths. The raw event payload is never stored;
// this is only the bounded error returned by the projector.
const maxProjectionTailErrorBytes = 2048

type projectionSessionKey struct{}
type projectionSession struct {
	store  *Store
	conn   *pgxpool.Conn
	active atomic.Bool
	// use serializes statements on conn. It is shared with the key-state
	// admission grant when the lock was taken on that grant's session.
	use *sync.Mutex
}

// ProjectionTailHealth is the persisted, tenant-neutral state of the ordered
// projection cursor. FailedSequence == 0 means there is no unresolved poison.
// LastError is bounded operational metadata that can still contain tenant or
// dependency detail. Callers must treat it as protected data and choose a safer
// summary for unauthenticated probes.
type ProjectionTailHealth struct {
	AppliedSequence uint64
	FailedSequence  uint64
	LastError       string
	FailedAt        *time.Time
	UpdatedAt       time.Time
}

// WithProjectionLock runs fn while holding the projection advisory lock on a
// dedicated session connection (RESIL-004), so concurrent boot catch-ups across
// replicas serialize rather than racing into the read model. The lock is released
// when fn returns (even on error or a canceled ctx). It is a system operation on
// the pool, like the migration lock.
func (s *Store) WithProjectionLock(ctx context.Context, fn func(context.Context) error) error {
	// The lock-holding session comes from the lock pool: a command parked on
	// the advisory lock must not hold a request-pool connection, because the
	// holder's nested transactions need that pool and a burst of waiters starved
	// it into the acquire window (DP2-061). The callback still runs its own
	// transactions on the pool ctx is entitled to.
	var conn *pgxpool.Conn
	var sessionUse *sync.Mutex
	if parent, _ := ctx.Value(projectionSessionKey{}).(*projectionSession); parent != nil &&
		(parent.store != s || !parent.active.Load()) {
		return errors.New("store: projection session has ended or belongs to another store")
	}
	if custody, _ := ctx.Value(eventProtectionGuardKey{}).(*eventProtectionGuard); custody != nil {
		if custody.store != s || !custody.active.Load() {
			return errors.New("store: event protection fence has ended or belongs to another store")
		}
		conn = custody.conn
	} else if parent, _ := ctx.Value(projectionSessionKey{}).(*projectionSession); parent != nil {
		if !parent.use.TryLock() {
			return ErrDatastoreBusy
		}
		defer parent.use.Unlock()
		conn = parent.conn
	} else if fence, _ := ctx.Value(identityIssuanceFenceKey{}).(*identityIssuanceFence); fence != nil {
		if fence.store != s || !fence.active.Load() {
			return errors.New("store: identity issuance fence has ended")
		}
		conn = fence.conn
	} else if keyState, _ := ctx.Value(keyStateAdmissionContextKey{}).(*keyStateAdmissionGrant); keyState != nil && keyState.conn != nil {
		// The key-state admission already holds a lock-pool session. Waiting
		// for a second one can wait forever: with every lock-pool connection
		// held by admissions that each need one more, none is ever returned
		// (a one-connection pool deadlocked at boot restore). The projection
		// lock is a different advisory key, so it stacks on that session; the
		// shared mutex keeps the two users' statements apart.
		if keyState.store != s || !keyState.active.Load() {
			return ErrKeyStateAdmissionUnavailable
		}
		conn, sessionUse = keyState.conn, keyState.use
	} else {
		borrowed, release, err := s.borrowTenantServiceSession(ctx)
		if err != nil {
			return err
		}
		defer release()
		conn = borrowed
		if conn == nil {
			conn, err = s.lockSessionPool(ctx).Acquire(ctx)
			if err != nil {
				return fmt.Errorf("store: acquire projection-lock connection: %w", err)
			}
			defer conn.Release()
		}
	}
	if sessionUse != nil {
		sessionUse.Lock()
	}
	lockErr := lockSessionSayingSo(ctx, conn, ProjectionAdvisoryLockKey, "the read model, which another operation is updating")
	if sessionUse != nil {
		sessionUse.Unlock()
	}
	if lockErr != nil {
		return fmt.Errorf("store: acquire projection lock: %w", lockErr)
	}
	defer func() {
		if sessionUse != nil {
			sessionUse.Lock()
			defer sessionUse.Unlock()
		}
		// Release on a fresh context so the lock drops even if ctx is done.
		unlockCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", ProjectionAdvisoryLockKey); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()
	if sessionUse == nil {
		sessionUse = new(sync.Mutex)
	}
	grant := &projectionSession{store: s, conn: conn, use: sessionUse}
	grant.active.Store(true)
	defer grant.active.Store(false)
	return fn(context.WithValue(ctx, projectionSessionKey{}, grant))
}

// ProjectionCheckpoint reads the relational read model's high-water mark: the
// highest event-stream sequence that has been applied (SPINE-007). It is a system
// (cross-tenant, RLS-bypassing) read of the single-row projection_checkpoint
// table — the watermark is one global number for the whole deployment, since the
// event-stream sequence is global and monotonic. A fresh database returns 0 (no
// events applied yet), which drives a full catch-up on first boot.
func (s *Store) ProjectionCheckpoint(ctx context.Context) (uint64, error) {
	var seq int64
	// projection_checkpoint is a system table (no tenant_id by design); it is read
	// on the pool, not under a tenant RLS context, like schema_migrations.
	err := s.poolFor(ctx).QueryRow(ctx,
		`SELECT applied_seq FROM projection_checkpoint WHERE id = 1`).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("store: read projection checkpoint: %w", err)
	}
	if seq < 0 {
		seq = 0
	}
	return uint64(seq), nil
}

// ProjectionCheckpointTx reads the high-water mark on the caller's
// transaction, so a full rebuild learns which events were projected before it
// resets the mark (A237L4-L1). It is a system read of the single-row table.
func (s *Store) ProjectionCheckpointTx(ctx context.Context, tx pgx.Tx) (uint64, error) {
	var seq int64
	if err := tx.QueryRow(ctx, `SELECT applied_seq FROM projection_checkpoint WHERE id = 1`).Scan(&seq); err != nil {
		return 0, fmt.Errorf("store: read projection checkpoint: %w", err)
	}
	if seq < 0 {
		seq = 0
	}
	return uint64(seq), nil
}

// ProjectionTailHealth reads the global projection checkpoint together with its
// unresolved failure marker. The event stream is globally ordered, so this is a
// system read with no tenant_id, just like ProjectionCheckpoint.
func (s *Store) ProjectionTailHealth(ctx context.Context) (ProjectionTailHealth, error) {
	var (
		health     ProjectionTailHealth
		appliedSeq int64
		failedSeq  *int64
		lastError  *string
		failedAt   *time.Time
	)
	err := s.poolFor(ctx).QueryRow(ctx,
		`SELECT applied_seq, failed_seq, last_error, failed_at, updated_at
		   FROM projection_checkpoint
		  WHERE id = 1`).Scan(&appliedSeq, &failedSeq, &lastError, &failedAt, &health.UpdatedAt)
	if err != nil {
		return ProjectionTailHealth{}, fmt.Errorf("store: read projection tail health: %w", err)
	}
	if appliedSeq > 0 {
		health.AppliedSequence = uint64(appliedSeq)
	}
	if failedSeq != nil && *failedSeq > 0 {
		health.FailedSequence = uint64(*failedSeq)
	}
	if lastError != nil {
		health.LastError = *lastError
	}
	health.FailedAt = failedAt
	return health, nil
}

// RecordProjectionTailFailure persists the earliest unresolved event sequence
// before TailWorker returns. The shared JetStream consumer can lag behind this
// relational checkpoint when a live command projected an event before its ACK,
// so even an older sequence is an unresolved failure until that consumer replays
// it. Once a failure is recorded, another sequence cannot replace it: with
// MaxAckPending=1 a second sequence is a stale or later replica observation.
func (s *Store) RecordProjectionTailFailure(ctx context.Context, seq uint64, cause error) error {
	if seq == 0 {
		return errors.New("store: projection tail failure sequence must be positive")
	}
	detail := sanitizeProjectionTailError(cause)
	_, err := s.poolFor(ctx).Exec(ctx,
		`UPDATE projection_checkpoint
		    SET failed_seq = $1, last_error = $2, failed_at = now(), updated_at = now()
		  WHERE id = 1
		    AND (failed_seq IS NULL OR failed_seq = $1)`,
		int64(seq), detail) // #nosec G115 -- event sequence fits the PostgreSQL bigint used by the event log (CWE-190)
	if err != nil {
		return fmt.Errorf("store: record projection tail failure at seq %d: %w", seq, err)
	}
	return nil
}

func sanitizeProjectionTailError(cause error) string {
	detail := "projection failed"
	if cause != nil {
		detail = strings.ToValidUTF8(cause.Error(), "�")
	}
	detail = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, detail)
	detail = strings.Join(strings.Fields(detail), " ")
	if detail == "" {
		detail = "projection failed"
	}
	if len(detail) <= maxProjectionTailErrorBytes {
		return detail
	}
	detail = detail[:maxProjectionTailErrorBytes]
	for !utf8.ValidString(detail) {
		detail = detail[:len(detail)-1]
	}
	return detail
}

// AdvanceProjectionCheckpoint moves the read model's high-water mark forward to
// seq (SPINE-007). It only ever advances — a concurrent or stale caller writing a
// lower value is ignored (GREATEST), so two catch-up paths cannot rewind the
// watermark and cause a re-replay. It is a system (RLS-bypassing) write of the
// single-row table.
func (s *Store) AdvanceProjectionCheckpoint(ctx context.Context, seq uint64) error {
	// System table (no tenant_id by design): advance the single global watermark
	// row on the pool. GREATEST makes the advance monotonic and idempotent.
	_, err := s.poolFor(ctx).Exec(ctx,
		`UPDATE projection_checkpoint
		    SET applied_seq = GREATEST(applied_seq, $1),
		        failed_seq = CASE
		            WHEN failed_seq <= $1 THEN NULL
		            ELSE failed_seq
		        END,
		        last_error = CASE
		            WHEN failed_seq <= $1 THEN NULL
		            ELSE last_error
		        END,
		        failed_at = CASE
		            WHEN failed_seq <= $1 THEN NULL
		            ELSE failed_at
		        END,
		        updated_at = now()
		  WHERE id = 1`, int64(seq)) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	if err != nil {
		return fmt.Errorf("store: advance projection checkpoint: %w", err)
	}
	return nil
}

// SetProjectionCheckpointTx sets the read model's high-water mark to an exact
// value on the caller's transaction (SPINE-007). After a full Rebuild re-derives
// the read model from sequence 0, it advances the watermark to the rebuilt head in
// the SAME transaction, so the post-rebuild boot resumes catch-up from there
// rather than re-replaying everything. Current-format snapshots contain both
// break-glass receipt tables, so a complete rebuild or snapshot restore also
// attests their indexed recovery cursors through this exact head. Warm
// AdvanceProjectionCheckpoint intentionally does not advance those cursors.
// The CA issuer-name cursor is deliberately separate: an older snapshot can
// contain the stale label even when its applied_seq reaches the head. Only an
// indexed recovery pass may attest that field. This is a system write of the
// single-row table.
func (s *Store) SetProjectionCheckpointTx(ctx context.Context, tx pgx.Tx, seq uint64) error {
	_, err := tx.Exec(ctx,
		`UPDATE projection_checkpoint
		    SET applied_seq = $1,
		        breakglass_issue_checked_through = $1,
		        breakglass_authority_checked_through = $1,
		        failed_seq = CASE WHEN failed_seq <= $1 THEN NULL ELSE failed_seq END,
		        last_error = CASE WHEN failed_seq <= $1 THEN NULL ELSE last_error END,
		        failed_at = CASE WHEN failed_seq <= $1 THEN NULL ELSE failed_at END,
		        updated_at = now()
		  WHERE id = 1`, int64(seq)) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	if err != nil {
		return fmt.Errorf("store: set projection checkpoint: %w", err)
	}
	return nil
}

// ResetProjectionCheckpointTx sets the read model's high-water mark back to 0 on
// the caller's transaction (SPINE-007). A full Rebuild (disaster recovery /
// migration) re-derives the entire read model from sequence 0, so it must clear
// the watermark, receipt cursors, and old failure marker in the SAME transaction as the
// truncate+replay — otherwise a crash could leave a non-zero watermark over an
// emptied read model and skip a re-replay. A failed rebuild rolls this reset back,
// so its poison remains visible. It runs on the rebuild's transaction (the owner
// role); it is a system write of the single-row table.
func (s *Store) ResetProjectionCheckpointTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx,
		`UPDATE projection_checkpoint
		    SET applied_seq = 0, failed_seq = NULL, last_error = NULL,
		        failed_at = NULL, legacy_managed_ca_inventory_checked_through = 0,
		        external_issuer_checked_through = 0,
		        key_origin_derivation_checked_through = 0,
		        breakglass_issue_checked_through = 0,
		        breakglass_authority_checked_through = 0,
		        ca_reprotection_name_checked_through = 0,
		        updated_at = now()
		  WHERE id = 1`)
	if err != nil {
		return fmt.Errorf("store: reset projection checkpoint: %w", err)
	}
	return nil
}

// LegacyManagedCAInventoryRecoveryCursor is a system recovery cursor. It is
// intentionally separate from applied_seq so an older writer can advance the
// projection without falsely attesting that inventory replay was checked.
func (s *Store) LegacyManagedCAInventoryRecoveryCursor(ctx context.Context) (uint64, uint64, error) {
	var applied, checked int64
	err := s.poolFor(ctx).QueryRow(ctx, `SELECT applied_seq,legacy_managed_ca_inventory_checked_through
		FROM projection_checkpoint WHERE id=1`).Scan(&applied, &checked)
	if err != nil {
		return 0, 0, fmt.Errorf("store: read legacy managed CA recovery cursor: %w", err)
	}
	if applied < 0 || checked < 0 {
		return 0, 0, errors.New("store: invalid legacy managed CA recovery cursor")
	}
	return uint64(applied), uint64(checked), nil
}

// MarkLegacyManagedCAInventoryCheckedThrough advances only after the retained
// projected history has been compared with exact per-event receipts. The caller
// holds the projection lock and history-generation read fence.
func (s *Store) MarkLegacyManagedCAInventoryCheckedThrough(ctx context.Context, seq uint64) error {
	_, err := s.poolFor(ctx).Exec(ctx, `UPDATE projection_checkpoint
		SET legacy_managed_ca_inventory_checked_through=$1,updated_at=now()
		WHERE id=1 AND applied_seq >= $1`, int64(seq)) // #nosec G115 -- log sequence fits PostgreSQL bigint (CWE-190)
	return err
}

// The full rebuild derives this cursor inside the same transaction as the read
// model and applied checkpoint. A failed rebuild keeps the previous cursor.
func (s *Store) SetLegacyManagedCAInventoryCheckedThroughTx(ctx context.Context, tx pgx.Tx, seq uint64) error {
	_, err := tx.Exec(ctx, `UPDATE projection_checkpoint
		SET legacy_managed_ca_inventory_checked_through=$1,updated_at=now()
		WHERE id=1 AND applied_seq=$1`, int64(seq)) // #nosec G115 -- log sequence fits PostgreSQL bigint (CWE-190)
	return err
}

// ExternalIssuerRecoveryCursor is distinct from applied_seq because a warm
// upgrade must inspect retained external-CA events the old projection skipped.
func (s *Store) ExternalIssuerRecoveryCursor(ctx context.Context) (uint64, uint64, error) {
	var applied, checked int64
	err := s.poolFor(ctx).QueryRow(ctx, `SELECT applied_seq,external_issuer_checked_through
		FROM projection_checkpoint WHERE id=1`).Scan(&applied, &checked)
	if err != nil {
		return 0, 0, fmt.Errorf("store: read external issuer recovery cursor: %w", err)
	}
	if applied < 0 || checked < 0 {
		return 0, 0, errors.New("store: invalid external issuer recovery cursor")
	}
	return uint64(applied), uint64(checked), nil
}

func (s *Store) MarkExternalIssuerCheckedThrough(ctx context.Context, seq uint64) error {
	_, err := s.poolFor(ctx).Exec(ctx, `UPDATE projection_checkpoint
		SET external_issuer_checked_through=$1,updated_at=now()
		WHERE id=1 AND applied_seq >= $1`, int64(seq)) // #nosec G115 -- log sequence fits PostgreSQL bigint (CWE-190)
	return err
}

func (s *Store) SetExternalIssuerCheckedThroughTx(ctx context.Context, tx pgx.Tx, seq uint64) error {
	_, err := tx.Exec(ctx, `UPDATE projection_checkpoint
		SET external_issuer_checked_through=$1,updated_at=now()
		WHERE id=1 AND applied_seq=$1`, int64(seq)) // #nosec G115 -- log sequence fits PostgreSQL bigint (CWE-190)
	return err
}

// KeyOriginDerivationRecoveryCursor is distinct from applied_seq because a
// warm upgrade must inspect retained certificate events the old projection
// applied without deriving their key origin (owner decision 2026-10-24).
func (s *Store) KeyOriginDerivationRecoveryCursor(ctx context.Context) (uint64, uint64, error) {
	var applied, checked int64
	err := s.poolFor(ctx).QueryRow(ctx, `SELECT applied_seq,key_origin_derivation_checked_through
		FROM projection_checkpoint WHERE id=1`).Scan(&applied, &checked)
	if err != nil {
		return 0, 0, fmt.Errorf("store: read key origin derivation recovery cursor: %w", err)
	}
	if applied < 0 || checked < 0 {
		return 0, 0, errors.New("store: invalid key origin derivation recovery cursor")
	}
	return uint64(applied), uint64(checked), nil
}

func (s *Store) MarkKeyOriginDerivationCheckedThrough(ctx context.Context, seq uint64) error {
	_, err := s.poolFor(ctx).Exec(ctx, `UPDATE projection_checkpoint
		SET key_origin_derivation_checked_through=$1,updated_at=now()
		WHERE id=1 AND applied_seq >= $1`, int64(seq)) // #nosec G115 -- log sequence fits PostgreSQL bigint (CWE-190)
	return err
}

func (s *Store) SetKeyOriginDerivationCheckedThroughTx(ctx context.Context, tx pgx.Tx, seq uint64) error {
	_, err := tx.Exec(ctx, `UPDATE projection_checkpoint
		SET key_origin_derivation_checked_through=$1,updated_at=now()
		WHERE id=1 AND applied_seq=$1`, int64(seq)) // #nosec G115 -- log sequence fits PostgreSQL bigint (CWE-190)
	return err
}

// ProjectionRecoveryCursorsReached reports whether every recovery pass over
// retained history has looked at the records through seq. A system read of the
// single-row table.
func (s *Store) ProjectionRecoveryCursorsReached(ctx context.Context, seq uint64) (bool, error) {
	var reached bool
	err := s.poolFor(ctx).QueryRow(ctx,
		`SELECT LEAST(legacy_managed_ca_inventory_checked_through, external_issuer_checked_through,
		        key_origin_derivation_checked_through, COALESCE(breakglass_issue_checked_through, 0),
		        COALESCE(breakglass_authority_checked_through, 0), COALESCE(ca_reprotection_name_checked_through, 0)) >= $1
		   FROM projection_checkpoint WHERE id = 1`,
		int64(seq)).Scan(&reached) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	if err != nil {
		return false, fmt.Errorf("store: read projection recovery cursors: %w", err)
	}
	return reached, nil
}

// AdvanceProjectionRecoveryCursors moves the recovery passes for what older
// programs projected from from to through, after this program projected those
// records itself. A cursor that lags behind from stays where it is.
func (s *Store) AdvanceProjectionRecoveryCursors(ctx context.Context, from, through uint64) error {
	_, err := s.poolFor(ctx).Exec(ctx,
		`UPDATE projection_checkpoint
		    SET legacy_managed_ca_inventory_checked_through = CASE WHEN legacy_managed_ca_inventory_checked_through >= $1
		            THEN GREATEST(legacy_managed_ca_inventory_checked_through, $2) ELSE legacy_managed_ca_inventory_checked_through END,
		        external_issuer_checked_through = CASE WHEN external_issuer_checked_through >= $1
		            THEN GREATEST(external_issuer_checked_through, $2) ELSE external_issuer_checked_through END,
		        key_origin_derivation_checked_through = CASE WHEN key_origin_derivation_checked_through >= $1
		            THEN GREATEST(key_origin_derivation_checked_through, $2) ELSE key_origin_derivation_checked_through END,
		        updated_at = now()
		  WHERE id = 1`, int64(from), int64(through)) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	if err != nil {
		return fmt.Errorf("store: advance projection recovery cursors: %w", err)
	}
	return nil
}
