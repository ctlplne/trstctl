// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"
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
	return s.withAdvisoryKey(ctx, "crl-generation\x1f"+tenantID+"\x1f"+caID, fn)
}

// WithFactoryDeviceLock runs fn while holding a PostgreSQL advisory lock for one
// factory device, so first boots and renewals of that device take turns across
// replicas and a second one sees the first one's result (C0455).
func (s *Store) WithFactoryDeviceLock(ctx context.Context, tenantID, batchID, serial string, fn func(context.Context) error) error {
	return s.withAdvisoryKey(ctx, "factory-device\x1f"+tenantID+"\x1f"+batchID+"\x1f"+serial, fn)
}

func (s *Store) withAdvisoryKey(ctx context.Context, key string, fn func(context.Context) error) (retErr error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: advisory lock connection: %w", err)
	}
	locked := false
	defer func() {
		if locked {
			uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			var released bool
			err := conn.QueryRow(uctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`,
				key).Scan(&released)
			cancel()
			if err != nil || !released {
				// Closing the session makes PostgreSQL drop the lock.
				raw := conn.Hijack()
				cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = raw.Close(cctx)
				ccancel()
				retErr = errors.Join(retErr, errors.New("store: release advisory lock"))
				return
			}
		}
		conn.Release()
	}()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, key); err != nil {
		// The grant may have happened before the error: drop the session.
		raw := conn.Hijack()
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = raw.Close(cctx)
		cancel()
		return fmt.Errorf("store: acquire advisory lock: %w", err)
	}
	locked = true
	return fn(ctx)
}
