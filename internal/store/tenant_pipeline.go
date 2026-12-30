// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/tenancy"
)

// Transactions whose first statement is known up front (CI-L37 d′).
//
// pgx sends a batch as one write: each statement's Parse/Bind/Execute and one
// Sync. A tenant transaction can start that way — BEGIN, the shared backup
// write fence, the RLS role and the tenant GUC WithTenant runs, in its order,
// then the caller's statement with its parameters; nothing is written into the
// SQL.
//
//   - A read (tenantQueryRow, tenantQuery) is BEGIN READ ONLY through COMMIT in
//     one round trip. PostgreSQL refuses any write inside it, so committing
//     before the caller has looked at the rows changes nothing.
//   - A write (WithTenantFirst, WithSystemFirst) sends BEGIN, the setup and its
//     first statement in one round trip, and COMMIT only after the caller has
//     seen the result and returned nil, as WithTenant does. A caller that fails
//     or gives up before then commits nothing: the session is rolled back.
//
// Work that depends on a key-state admission carries the proof that the admission
// still stands ahead of its COMMIT, in the same batch (admittedCommitSQL).
//
// When a statement fails, PostgreSQL skips the rest of the batch, and the
// session is rolled back before it returns to the pool. A caller holding the
// exclusive backup fence, and a tenant routed to a schema of its own, keep
// WithTenant's path: the fence owner's tenant work runs on the fence's own
// session, and a per-schema route statement would take a prepared-statement
// slot per schema in every pooled session.

// TxStatements is what a transaction's later statements run on: a pgx.Tx, or
// the session a pipelined transaction began on.
type TxStatements interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// tenantSetupStatements is how many statements queueTenantSetup queues.
const tenantSetupStatements = 4

// queueTenantSetup queues a tenant transaction's begin and WithTenant's setup.
func queueTenantSetup(batch *pgx.Batch, begin, tenantID string) {
	batch.Queue(begin)
	batch.Queue("SELECT pg_advisory_xact_lock_shared($1)", BackupWriteFenceAdvisoryLockKey)
	batch.Queue("SET LOCAL ROLE " + appRole)
	batch.Queue("SELECT set_config('trstctl.tenant_id', $1, true), "+scheduleProtocolSetting, tenantID)
}

// pipelinesTenant reports whether a transaction for tenantID may start as one
// batch in ctx, resolving the tenant's route as WithTenant does.
func (s *Store) pipelinesTenant(ctx context.Context, tenantID string) (bool, error) {
	if underBackupWriteFence(ctx, s) {
		return false, nil
	}
	schema, err := tenancy.PostgresSchema(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("store: resolve tenant route: %w", err)
	}
	return schema == "", nil
}

// tenantQuery runs one SELECT in a read-only tenant transaction of its own and
// hands its rows to read. A failure to begin is returned as WithTenant returns
// it; the statement's own error is returned as Query's is.
func (s *Store) tenantQuery(ctx context.Context, tenantID, sql string, args []any, read func(pgx.Rows) error) error {
	consume := func(rows pgx.Rows) error {
		defer rows.Close()
		if err := read(rows); err != nil {
			return err
		}
		rows.Close()
		return rows.Err()
	}
	pipelined, err := s.pipelinesTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if !pipelined {
		return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, sql, args...)
			if err != nil {
				return err
			}
			return consume(rows)
		})
	}
	admitted, err := s.admissionFor(ctx)
	if err != nil {
		return err
	}
	var upcoming *upcomingReads
	if admitted == nil {
		upcoming = s.upcomingReads(ctx, tenantID)
	}
	answer, along := upcoming.answer(sql, args)
	if answer != nil {
		return consume(answer)
	}
	conn, err := s.acquireTenantConn(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	batch := &pgx.Batch{}
	queueTenantSetup(batch, "begin read only", tenantID)
	batch.Queue(sql, args...)
	for _, other := range along {
		batch.Queue(other.sql, other.args...)
	}
	queueCommit(batch, admitted)
	results := conn.SendBatch(ctx, batch)
	var alongErr error
	err = func() error {
		for i := 0; i < tenantSetupStatements; i++ {
			if _, err := results.Exec(); err != nil {
				return fmt.Errorf("store: begin tenant transaction (fence, role, tenant): %w", err)
			}
		}
		rows, err := results.Query()
		if err != nil {
			return err
		}
		if err := consume(rows); err != nil {
			return err
		}
		if len(along) > 0 {
			if alongErr = upcoming.readAlong(results, along); alongErr != nil {
				return nil // this read has its rows; the one that failed is made again
			}
		}
		return readCommit(results, admitted)
	}()
	if closeErr := results.Close(); err == nil && alongErr == nil {
		err = closeErr
	}
	if alongErr != nil {
		upcoming.giveUp()
	}
	if err != nil || alongErr != nil {
		rollbackSession(conn)
	}
	return err
}

// readStep is one SELECT of several that are sent together, and what takes its rows. read is
// nil for a statement whose answer nobody needs.
type readStep struct {
	TenantRead
	read func(pgx.Rows) error
}

// tenantReads runs SELECTs that do not depend on each other's answers in one read-only
// tenant transaction, BEGIN through COMMIT in one round trip. They run in order, and the
// first error ends all of them.
func (s *Store) tenantReads(ctx context.Context, tenantID string, steps ...readStep) error {
	if len(steps) == 0 {
		return nil
	}
	consume := func(rows pgx.Rows, read func(pgx.Rows) error) error {
		defer rows.Close()
		if read != nil {
			if err := read(rows); err != nil {
				return err
			}
		}
		rows.Close()
		return rows.Err()
	}
	pipelined, err := s.pipelinesTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if !pipelined {
		return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			for _, step := range steps {
				rows, err := tx.Query(ctx, step.sql, step.args...)
				if err != nil {
					return err
				}
				if err := consume(rows, step.read); err != nil {
					return err
				}
			}
			return nil
		})
	}
	admitted, err := s.admissionFor(ctx)
	if err != nil {
		return err
	}
	conn, err := s.acquireTenantConn(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	defer rollbackSession(conn)
	batch := &pgx.Batch{}
	queueTenantSetup(batch, "begin read only", tenantID)
	for _, step := range steps {
		batch.Queue(step.sql, step.args...)
	}
	queueCommit(batch, admitted)
	results := conn.SendBatch(ctx, batch)
	err = func() error {
		for range tenantSetupStatements {
			if _, err := results.Exec(); err != nil {
				return fmt.Errorf("store: begin tenant transaction (fence, role, tenant): %w", err)
			}
		}
		for _, step := range steps {
			rows, err := results.Query()
			if err != nil {
				return err
			}
			if err := consume(rows, step.read); err != nil {
				return err
			}
		}
		return readCommit(results, admitted)
	}()
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	return err
}

// tenantQueryRow is tenantQuery for a statement read as QueryRow reads it.
func (s *Store) tenantQueryRow(ctx context.Context, tenantID, sql string, args []any, scan func(pgx.Row) error) error {
	return s.tenantQuery(ctx, tenantID, sql, args, func(rows pgx.Rows) error {
		return scan(firstRow{rows})
	})
}

// firstRow reads the first of rows as pgx's QueryRow does: no row is
// pgx.ErrNoRows, and Scan closes the rows.
type firstRow struct{ rows pgx.Rows }

func (r firstRow) Scan(dest ...any) error {
	if err := r.rows.Err(); err != nil {
		return err
	}
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := r.rows.Scan(dest...); err != nil {
		r.rows.Close()
		return err
	}
	r.rows.Close()
	return r.rows.Err()
}

// WithTenantFirst is WithTenant for a transaction whose first statement is
// known up front: BEGIN, the setup and that statement travel as one batch. fn
// sees the statement's command tag and error, and may run more statements in
// the same transaction on tx. COMMIT is sent only after fn returns nil; an
// error from fn, or a statement that failed, rolls the transaction back.
func (s *Store) WithTenantFirst(ctx context.Context, tenantID, sql string, args []any, fn func(first pgconn.CommandTag, err error, tx TxStatements) error) error {
	pipelined, err := s.pipelinesTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if !pipelined {
		return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, args...)
			return fn(tag, err, tx)
		})
	}
	admitted, err := s.admissionFor(ctx)
	if err != nil {
		return err
	}
	conn, err := s.acquireTenantConn(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	batch := &pgx.Batch{}
	queueTenantSetup(batch, "begin", tenantID)
	batch.Queue(sql, args...)
	tag, stmtErr, setupErr := firstResult(conn.SendBatch(ctx, batch), tenantSetupStatements)
	if setupErr != nil {
		rollbackSession(conn)
		return fmt.Errorf("store: begin tenant transaction (fence, role, tenant): %w", setupErr)
	}
	return finishFirst(ctx, conn, admitted, tag, stmtErr, fn)
}

// ExecTenant runs one statement in a tenant transaction of its own, BEGIN through
// COMMIT in one round trip. It is for a statement that decides by itself what
// changes: nothing the caller could learn from its result would stop the commit.
// The commit waits for the disk unless ctx leaves that to a later one (commit_flush.go).
func (s *Store) ExecTenant(ctx context.Context, tenantID, sql string, args ...any) (tag pgconn.CommandTag, err error) {
	pipelined, err := s.pipelinesTenant(ctx, tenantID)
	if err != nil {
		return tag, err
	}
	if !pipelined {
		err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var err error
			tag, err = tx.Exec(ctx, sql, args...)
			return err
		})
		return tag, err
	}
	admitted, err := s.admissionFor(ctx)
	if err != nil {
		return tag, err
	}
	conn, err := s.acquireTenantConn(ctx)
	if err != nil {
		return tag, err
	}
	defer conn.Release()
	batch := &pgx.Batch{}
	setup := tenantSetupStatements
	queueTenantSetup(batch, "begin", tenantID)
	if leavesFlush(ctx) {
		batch.Queue(leaveFlushSQL)
		setup++
	}
	tag, setupErr, err := execOnly(ctx, conn, admitted, batch, setup, sql, args)
	if setupErr != nil {
		return tag, fmt.Errorf("store: begin tenant transaction (fence, role, tenant): %w", setupErr)
	}
	return tag, err
}

// ExecSystem is ExecTenant on the system pool; see WithSystemFirst.
func (s *Store) ExecSystem(ctx context.Context, sql string, args ...any) (tag pgconn.CommandTag, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return tag, err
	}
	defer conn.Release()
	batch := &pgx.Batch{}
	batch.Queue("begin")
	tag, setupErr, err := execOnly(ctx, conn, nil, batch, 1, sql, args)
	return tag, errors.Join(setupErr, err)
}

// WithSystemBatch runs statements as one transaction on the system pool, BEGIN through
// COMMIT in one round trip; see ExecTenant for what may be written so. read reads their
// results in order. An error it returns is returned after the statements have run: it
// does not undo them. The commit waits for the disk as ExecTenant's does.
func (s *Store) WithSystemBatch(ctx context.Context, statements *pgx.Batch, read func(pgx.BatchResults) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	defer rollbackSession(conn)
	batch := &pgx.Batch{}
	setup := 1
	batch.Queue("begin")
	if leavesFlush(ctx) {
		batch.Queue(leaveFlushSQL)
		setup++
	}
	batch.QueuedQueries = append(batch.QueuedQueries, statements.QueuedQueries...)
	batch.Queue("commit")
	results := conn.SendBatch(ctx, batch)
	err = func() error {
		for range setup {
			if _, err := results.Exec(); err != nil {
				return err
			}
		}
		if err := read(results); err != nil {
			return err
		}
		return readCommit(results, nil)
	}()
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	return err
}

// WithTenantBatches is a tenant transaction in two round trips. first, behind BEGIN and
// WithTenant's setup, and readFirst decide whether to go on; an error there rolls back.
// last is what the transaction then changes, sent with its COMMIT, and readLast reads
// it: an error from it no longer undoes the change.
func (s *Store) WithTenantBatches(ctx context.Context, tenantID string,
	first func(*pgx.Batch), readFirst func(pgx.BatchResults) error,
	last func(*pgx.Batch), readLast func(pgx.BatchResults) error,
) error {
	pipelined, err := s.pipelinesTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if !pipelined {
		return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			opening, closing := &pgx.Batch{}, &pgx.Batch{}
			first(opening)
			if err := runTxBatch(ctx, tx, opening, readFirst); err != nil {
				return err
			}
			if last(closing); closing.Len() == 0 {
				return nil
			}
			return runTxBatch(ctx, tx, closing, readLast)
		})
	}
	admitted, err := s.admissionFor(ctx)
	if err != nil {
		return err
	}
	conn, err := s.acquireTenantConn(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	defer rollbackSession(conn)
	run := func(batch *pgx.Batch, read func(pgx.BatchResults) error) error {
		results := conn.SendBatch(ctx, batch)
		err := read(results)
		if closeErr := results.Close(); err == nil {
			err = closeErr
		}
		return err
	}
	opening := &pgx.Batch{}
	queueTenantSetup(opening, "begin", tenantID)
	first(opening)
	if err := run(opening, func(results pgx.BatchResults) error {
		for range tenantSetupStatements {
			if _, err := results.Exec(); err != nil {
				return fmt.Errorf("store: begin tenant transaction (fence, role, tenant): %w", err)
			}
		}
		return readFirst(results)
	}); err != nil {
		return err
	}
	closing := &pgx.Batch{}
	last(closing)
	changes := closing.Len() > 0
	queueCommit(closing, admitted)
	return run(closing, func(results pgx.BatchResults) error {
		if changes {
			if err := readLast(results); err != nil {
				return err
			}
		}
		return readCommit(results, admitted)
	})
}

// queueCommit queues COMMIT, behind the proof that the admission the transaction
// depends on still stands; readCommit reads what it queued.
func queueCommit(batch *pgx.Batch, admitted *keyStateAdmissionGrant) {
	if admitted != nil {
		batch.Queue(requireAdmissionSQL, admitted.witness)
	}
	batch.Queue("commit")
}

func readCommit(results pgx.BatchResults, admitted *keyStateAdmissionGrant) error {
	if admitted != nil {
		if _, err := results.Exec(); err != nil {
			return admissionProofError(err)
		}
	}
	committed, err := results.Exec()
	if err == nil && committed.String() == "ROLLBACK" {
		return pgx.ErrTxCommitRollback
	}
	return err
}

// execOnly completes a batch that begins a transaction with its one statement and
// COMMIT. PostgreSQL skips the commit when the statement fails; the session is then
// rolled back.
func execOnly(ctx context.Context, conn *pgxpool.Conn, admitted *keyStateAdmissionGrant, batch *pgx.Batch, setup int, sql string, args []any) (tag pgconn.CommandTag, setupErr, err error) {
	batch.Queue(sql, args...)
	queueCommit(batch, admitted)
	results := conn.SendBatch(ctx, batch)
	defer rollbackSession(conn)
	defer func() {
		if closeErr := results.Close(); setupErr == nil && err == nil {
			err = closeErr
		}
	}()
	for i := 0; i < setup; i++ {
		if _, setupErr = results.Exec(); setupErr != nil {
			return tag, setupErr, nil
		}
	}
	if tag, err = results.Exec(); err != nil {
		return tag, nil, err
	}
	return tag, nil, readCommit(results, admitted)
}

// WithSystemFirst is WithTenantFirst on the system pool, for the system work
// SystemPool documents (no tenant role or GUC; RLS does not apply): BEGIN and
// the first statement travel as one batch, and COMMIT follows only after fn
// returns nil.
func (s *Store) WithSystemFirst(ctx context.Context, sql string, args []any, fn func(first pgconn.CommandTag, err error, tx TxStatements) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	batch := &pgx.Batch{}
	batch.Queue("begin")
	batch.Queue(sql, args...)
	tag, stmtErr, beginErr := firstResult(conn.SendBatch(ctx, batch), 1)
	if beginErr != nil {
		rollbackSession(conn)
		return beginErr
	}
	return finishFirst(ctx, conn, nil, tag, stmtErr, fn)
}

// firstResult reads a batch's setup results, then its first statement's.
func firstResult(results pgx.BatchResults, setup int) (tag pgconn.CommandTag, stmtErr, setupErr error) {
	for i := 0; i < setup; i++ {
		if _, err := results.Exec(); err != nil {
			_ = results.Close()
			return tag, nil, err
		}
	}
	tag, stmtErr = results.Exec()
	if closeErr := results.Close(); stmtErr == nil {
		stmtErr = closeErr
	}
	return tag, stmtErr, nil
}

// finishFirst hands the first statement's result to fn, then commits as
// pgx's Tx.Commit does, or rolls back.
func finishFirst(ctx context.Context, conn *pgxpool.Conn, admitted *keyStateAdmissionGrant, tag pgconn.CommandTag, stmtErr error, fn func(pgconn.CommandTag, error, TxStatements) error) error {
	if err := fn(tag, stmtErr, conn); err != nil {
		rollbackSession(conn)
		return err
	}
	commit := "commit"
	if admitted != nil {
		if !admitted.active.Load() {
			rollbackSession(conn)
			return ErrKeyStateAdmissionUnavailable
		}
		commit = admittedCommitSQL(admitted.witness)
	}
	return commitSession(ctx, conn, commit)
}

// commitSession sends COMMIT on a session whose transaction a batch began, as
// pgx's Tx.Commit does: a session that cannot answer is closed, and a commit
// PostgreSQL turned into a rollback is an error.
func commitSession(ctx context.Context, conn *pgxpool.Conn, commit string) error {
	committed, err := conn.Exec(ctx, commit)
	if err != nil {
		if conn.Conn().PgConn().TxStatus() != 'I' {
			_ = conn.Conn().Close(ctx)
		}
		return admissionProofError(err)
	}
	if committed.String() == "ROLLBACK" {
		return pgx.ErrTxCommitRollback
	}
	return nil
}

// acquireTenantConn takes a pooled session inside the store's acquire window,
// as beginTenantTx does.
func (s *Store) acquireTenantConn(ctx context.Context) (*pgxpool.Conn, error) {
	pool := s.poolFor(ctx)
	acquireCtx := ctx
	if s.acquireTimeout > 0 {
		bounded, cancel := context.WithTimeoutCause(ctx, s.acquireTimeout, ErrDatastoreBusy)
		defer cancel()
		acquireCtx = bounded
	}
	conn, err := pool.Acquire(acquireCtx)
	if err != nil {
		if cause := context.Cause(acquireCtx); errors.Is(cause, ErrDatastoreBusy) && ctx.Err() == nil {
			return nil, fmt.Errorf("%w (acquire window %v)", ErrDatastoreBusy, s.acquireTimeout)
		}
		return nil, err
	}
	return conn, nil
}

// rollbackSession ends whatever transaction a failed batch or caller left
// open, on a context of its own so a canceled request still reaches
// PostgreSQL, as WithTenant's deferred rollback does. A session that cannot be
// rolled back is closed, which rolls it back, and the pool discards it on
// release.
func rollbackSession(conn *pgxpool.Conn) {
	if conn.Conn().IsClosed() || conn.Conn().PgConn().TxStatus() == 'I' {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.Exec(ctx, "rollback"); err != nil {
		_ = conn.Conn().Close(ctx)
	}
}
