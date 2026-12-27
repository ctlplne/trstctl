// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// WithPAMRecordingLock runs fn while holding a PostgreSQL advisory lock for one
// recording, so every replica's legal-hold change and retention delete of that
// recording take turns (C0526). The lock lives on its own pooled session and
// is released when fn returns; a session that cannot release it is closed.
func (s *Store) WithPAMRecordingLock(ctx context.Context, tenantID, sessionID string, fn func(context.Context) error) error {
	return s.withAdvisoryKey(ctx, "pam-recording\x1f"+tenantID+"\x1f"+sessionID, fn)
}

// WithCRLGenerationLock runs fn while holding a PostgreSQL advisory lock for one
// (tenant, CA), so replicas generate that CA's CRL one at a time and never
// allocate the same CRL number (C0468).
func (s *Store) WithCRLGenerationLock(ctx context.Context, tenantID, caID string, fn func(context.Context) error) error {
	key := "crl-generation\x1f" + tenantID + "\x1f" + caID
	if fence, _ := ctx.Value(identityIssuanceFenceKey{}).(*identityIssuanceFence); fence != nil {
		if fence.tenantID != tenantID {
			return errors.New("store: CRL generation does not match the issuing tenant")
		}
		return fence.withSession(ctx, s, func(conn *pgxpool.Conn) error {
			return withAdvisoryKeyOnSession(ctx, conn, key, fn)
		})
	}
	return s.withAdvisoryKey(ctx, key, fn)
}

// WithFactoryDeviceLock runs fn while holding a PostgreSQL advisory lock for one
// factory device, so first boots and renewals of that device take turns across
// replicas and a second one sees the first one's result (C0455).
func (s *Store) WithFactoryDeviceLock(ctx context.Context, tenantID, batchID, serial string, fn func(context.Context) error) error {
	return s.withAdvisoryKey(ctx, "factory-device\x1f"+tenantID+"\x1f"+batchID+"\x1f"+serial, fn)
}

// ErrRecordEditBusy says that other edits of the same record are being saved.
var ErrRecordEditBusy = errors.New("store: other edits of this record are being saved")

// How long an edit waits for its turn, and how often it asks.
const (
	recordEditWait  = 3 * time.Second
	recordEditPause = 50 * time.Millisecond
)

// WithRecordEditLock runs fn while nobody else edits the record, so that two edits from the
// same revision cannot both pass the comparison. Whoever waits holds no connection: edits of
// one busy record must not take the connections that the edit in progress needs.
func (s *Store) WithRecordEditLock(ctx context.Context, tenantID, record string, fn func(context.Context) error) error {
	key := "record-edit\x1f" + tenantID + "\x1f" + record
	for deadline := time.Now().Add(recordEditWait); ; {
		held, err := s.tryRecordEdit(ctx, key, fn)
		if held || err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return ErrRecordEditBusy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(recordEditPause):
		}
	}
}

func (s *Store) tryRecordEdit(ctx context.Context, key string, fn func(context.Context) error) (held bool, retErr error) {
	conn, err := s.lockSessionPool(ctx).Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("store: record edit connection: %w", err)
	}
	defer conn.Release()
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, key).Scan(&held); err != nil {
		// The grant may have happened before the error: drop the session.
		return false, errors.Join(fmt.Errorf("store: acquire record edit lock: %w", err), closeAdvisoryLockSession(conn))
	}
	if !held {
		return false, nil
	}
	defer func() { retErr = errors.Join(retErr, releaseAdvisoryKey(conn, key)) }()
	return true, fn(ctx)
}

func (s *Store) withAdvisoryKey(ctx context.Context, key string, fn func(context.Context) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: advisory lock connection: %w", err)
	}
	defer conn.Release()
	return withAdvisoryKeyOnSession(ctx, conn, key, fn)
}

func withAdvisoryKeyOnSession(ctx context.Context, conn *pgxpool.Conn, key string, fn func(context.Context) error) (retErr error) {
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, key); err != nil {
		// The grant may have happened before the error: drop the session.
		return errors.Join(fmt.Errorf("store: acquire advisory lock: %w", err), closeAdvisoryLockSession(conn))
	}
	defer func() { retErr = errors.Join(retErr, releaseAdvisoryKey(conn, key)) }()
	return fn(ctx)
}

func releaseAdvisoryKey(conn *pgxpool.Conn, key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var released bool
	err := conn.QueryRow(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, key).Scan(&released)
	if err != nil || !released {
		return errors.Join(errors.New("store: release advisory lock"), err, closeAdvisoryLockSession(conn))
	}
	return nil
}

func closeAdvisoryLockSession(conn *pgxpool.Conn) error {
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return conn.Conn().Close(closeCtx)
}
