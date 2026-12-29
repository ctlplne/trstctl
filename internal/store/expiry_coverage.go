// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ExpiryCoverage is an instruction for warnings about unassigned
// certificates. It never supplies an owner for lifecycle admission.
type ExpiryCoverage struct {
	ResponderID string `json:"responder_id"`
	Revision    string `json:"revision"`
}

type ExpiryCoverageChanged struct {
	ResponderID string `json:"responder_id"`
	ActorRef    string `json:"actor_ref"`
}

func (s *Store) ExpiryCoverage(ctx context.Context, tenant string) (ExpiryCoverage, error) {
	var out ExpiryCoverage
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT coalesce(responder_id::text,''), revision::text
    FROM expiry_interim_responders WHERE tenant_id=$1`, tenant).Scan(&out.ResponderID, &out.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return out, err
}

// ApplyExpiryCoverageTx keeps the clearing event as a tombstone. Replaying
// an earlier event must never re-enable an old response link.
func (s *Store) ApplyExpiryCoverageTx(ctx context.Context, tx pgx.Tx, tenant, eventID string, sequence uint64, d ExpiryCoverageChanged) error {
	if d.ActorRef == "" || eventID == "" || sequence == 0 {
		return errors.New("store: missing interim responder change evidence")
	}
	_, err := tx.Exec(ctx, `INSERT INTO expiry_interim_responders (tenant_id,responder_id,revision,last_event_sequence)
 VALUES ($1,nullif($2,'')::uuid,$3,$4)
 ON CONFLICT (tenant_id) DO UPDATE SET responder_id=excluded.responder_id,revision=excluded.revision,last_event_sequence=excluded.last_event_sequence
 WHERE expiry_interim_responders.tenant_id=$1 AND expiry_interim_responders.last_event_sequence < excluded.last_event_sequence`, tenant, d.ResponderID, eventID, sequence)
	return err
}
