// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RenewalWork says whether an identity has a renewal that has not ended, and how it stands.
type RenewalWork struct {
	Pending bool
	// Attempts is how often it was tried. Running is true while a worker or a host agent
	// holds it. Next is when it is tried again by itself if nobody holds it.
	Attempts int
	Running  bool
	Next     time.Time
}

// String is the sentence that says how the renewal stands.
func (w RenewalWork) String() string {
	tried := fmt.Sprintf("It was tried %d times", w.Attempts)
	if w.Attempts == 1 {
		tried = "It was tried once"
	}
	next := w.Next.UTC().Format(time.RFC3339)
	switch {
	case !w.Pending:
		return "No renewal is under way."
	case w.Running:
		return fmt.Sprintf("Attempt %d runs now.", max(w.Attempts, 1))
	case w.Attempts == 0:
		return "It has not started yet."
	default:
		return tried + " and is tried again by itself at " + next + "."
	}
}

// IdentityRenewalWork is the read-only operator preview check. Execution must repeat it under
// the identity row lock before accepting another renewal. A retry of a failed renewal ends the
// host job that failed (SupersedeFailedHostRenewalTx), so with retry such a job does not count.
func (s *Store) IdentityRenewalWork(ctx context.Context, tenantID, identityID string, retry bool, now time.Time) (RenewalWork, error) {
	var work RenewalWork
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		work, err = s.identityRenewalWorkTx(ctx, tx, tenantID, identityID, retry, now)
		return err
	})
	return work, err
}

// IdentityRenewalWorkTx follows the outbox across CA-to-agent handoff.
// An unsuccessful attempt can leave the identity renewal_failed while the same
// job remains pending or processing. Only terminal jobs release this guard.
// These two destinations carry public identity routing metadata in JSON; other
// outbox payloads may be sealed or use another encoding and are never parsed.
func (s *Store) IdentityRenewalWorkTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, now time.Time) (RenewalWork, error) {
	return s.identityRenewalWorkTx(ctx, tx, tenantID, identityID, false, now)
}

func (s *Store) identityRenewalWorkTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, retry bool, now time.Time) (RenewalWork, error) {
	work := RenewalWork{Pending: true}
	err := tx.QueryRow(ctx, `SELECT greatest(attempts, claim_attempts),
		       status = 'processing' OR (claimed_by_agent_id IS NOT NULL AND claim_expires_at > $3),
		       CASE WHEN destination = 'endpoint.renew' THEN agent_next_attempt_at ELSE next_attempt_at END
		  FROM outbox
		 WHERE tenant_id = $1 AND status IN ('pending', 'processing')
		   AND CASE WHEN destination IN ('ca.renew', 'endpoint.renew')
		       THEN convert_from(payload, 'UTF8')::jsonb->>'identity_id' = $2 ELSE false END
		   AND NOT ($4 AND destination = 'endpoint.renew' AND `+failedHostRenewalSQL("$3")+`)
		 ORDER BY id DESC LIMIT 1`, tenantID, identityID, now.UTC(), retry).Scan(&work.Attempts, &work.Running, &work.Next)
	if errors.Is(err, pgx.ErrNoRows) {
		return RenewalWork{}, nil
	}
	if err != nil {
		return RenewalWork{}, err
	}
	return work, nil
}
