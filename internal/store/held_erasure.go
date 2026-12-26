// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// HeldTenantErasure is one customer's erasure that the read model could not
// apply yet. Everybody else's events go on; this one is tried again.
type HeldTenantErasure struct {
	TenantID string
	EventID  string
	Sequence uint64
	Step     string
	Attempts int
	HeldAt   time.Time
}

// HoldTenantErasure records that an erasure waits, or counts one more attempt.
func (s *Store) HoldTenantErasure(ctx context.Context, tenantID, eventID string, seq uint64, step string) error {
	if tenantID == "" || eventID == "" || seq == 0 || seq > math.MaxInt64 {
		return errors.New("store: held erasure coordinate is incomplete")
	}
	return s.WithTenantProjection(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO projection_held_erasures (tenant_id, event_id, event_sequence, step)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET event_id = EXCLUDED.event_id, event_sequence = EXCLUDED.event_sequence,
				step = EXCLUDED.step, attempts = projection_held_erasures.attempts + 1, last_attempt_at = now()`,
			tenantID, eventID, int64(seq), step) // #nosec G115 -- range checked above (CWE-190)
		if err != nil {
			return fmt.Errorf("store: hold tenant erasure: %w", err)
		}
		return nil
	})
}

// TenantErasureHeld returns the tenant's waiting erasure, if it has one.
func (s *Store) TenantErasureHeld(ctx context.Context, tenantID string) (HeldTenantErasure, bool, error) {
	var held HeldTenantErasure
	var found bool
	err := s.WithTenantProjection(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		held, err = scanHeldErasure(tx.QueryRow(ctx, `SELECT tenant_id::text, event_id, event_sequence, step, attempts, held_at
			FROM projection_held_erasures WHERE tenant_id = $1`, tenantID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return held, found, err
}

// HeldTenantErasures lists every waiting erasure, oldest first.
func (s *Store) HeldTenantErasures(ctx context.Context) ([]HeldTenantErasure, error) {
	//trstctl:system-query — cross-tenant by design: the projection worker retries the waiting erasure of every customer.
	rows, err := s.poolFor(ctx).Query(ctx, `SELECT tenant_id::text, event_id, event_sequence, step, attempts, held_at
		FROM projection_held_erasures ORDER BY event_sequence`)
	if err != nil {
		return nil, fmt.Errorf("store: list held erasures: %w", err)
	}
	defer rows.Close()
	var out []HeldTenantErasure
	for rows.Next() {
		held, err := scanHeldErasure(rows)
		if err != nil {
			return nil, fmt.Errorf("store: read held erasure: %w", err)
		}
		out = append(out, held)
	}
	return out, rows.Err()
}

func scanHeldErasure(row pgx.Row) (HeldTenantErasure, error) {
	var held HeldTenantErasure
	var seq int64
	if err := row.Scan(&held.TenantID, &held.EventID, &seq, &held.Step, &held.Attempts, &held.HeldAt); err != nil {
		return HeldTenantErasure{}, err
	}
	held.Sequence = uint64(seq) // #nosec G115 -- the column is checked positive (CWE-190)
	return held, nil
}
