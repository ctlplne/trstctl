// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The states of a saved ordered rollout.
const (
	OrderedRolloutActive = "active"
	OrderedRolloutEnded  = "ended"
)

// OrderedRollout is the saved order of one certificate. Plan is the JSON of the
// order as it was approved.
type OrderedRollout struct {
	ID, IdentityID, Name, Status, CreatedBy, HeldWhy string
	Revision                                         int
	Plan                                             json.RawMessage
	CreatedAt, UpdatedAt                             time.Time
}

// OrderedRolloutRun is one renewal that goes through an order.
type OrderedRolloutRun struct {
	ID, RolloutID, IdentityID, Step, Status string
	Sequence                                int
	Plan, State                             json.RawMessage
	StartedAt, ChangedAt                    time.Time
	EndedAt                                 *time.Time
	Cleaned                                 bool
}

// OrderedRolloutUnit is what one unit of a run holds or serves.
type OrderedRolloutUnit struct {
	RunID         string    `json:"run_id"`
	DestinationID string    `json:"destination_id"`
	UnitID        string    `json:"unit_id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind,omitempty"`
	Version       string    `json:"version,omitempty"`
	Phase         string    `json:"phase"`
	State         string    `json:"state"`
	Active        []string  `json:"active,omitempty"`
	Why           string    `json:"why,omitempty"`
	Next          string    `json:"next,omitempty"`
	SeenAt        time.Time `json:"seen_at"`
}

// OrderedRolloutKeyCopy records one sealed copy of a private key, by its digests.
type OrderedRolloutKeyCopy struct {
	RunID         string    `json:"run_id"`
	DestinationID string    `json:"destination_id"`
	RolloutID     string    `json:"rollout_id"`
	AgentID       string    `json:"agent_id"`
	Fingerprint   string    `json:"fingerprint"`
	OfferSHA256   string    `json:"offer_sha256"`
	SealedSHA256  string    `json:"sealed_sha256"`
	MadeAt        time.Time `json:"made_at"`
}

const orderedRolloutColumns = `id, identity_id::text, name, revision, status, plan, created_by, held_why, created_at, updated_at`

func scanOrderedRollout(row pgx.Row) (OrderedRollout, error) {
	var r OrderedRollout
	err := row.Scan(&r.ID, &r.IdentityID, &r.Name, &r.Revision, &r.Status, &r.Plan, &r.CreatedBy, &r.HeldWhy, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ApplyOrderedRolloutSavedTx writes a saved or changed order. A certificate has
// one order that is not ended. The command refuses a second one; if one is in the
// record all the same, the first stays and the read model goes on.
func (s *Store) ApplyOrderedRolloutSavedTx(ctx context.Context, tx pgx.Tx, tenantID string, r OrderedRollout, sequence uint64) error {
	if err := lockUpsertArbiterTx(ctx, tx, "ordered_rollouts", tenantID, r.IdentityID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO ordered_rollouts
		(tenant_id, id, identity_id, name, revision, status, plan, created_by, created_at, updated_at, event_sequence)
		SELECT $1::uuid, $2::text, $3::uuid, $4::text, $5::integer, 'active', $6::jsonb, $7::text, $8::timestamptz, $8::timestamptz, $9::bigint
		 WHERE NOT EXISTS (SELECT 1 FROM ordered_rollouts AS other
		       WHERE other.tenant_id = $1 AND other.identity_id = $3::uuid AND other.id <> $2 AND other.status <> 'ended')
		ON CONFLICT (tenant_id, id) DO UPDATE SET name = $4, revision = $5, plan = $6, updated_at = $8, event_sequence = $9
		WHERE ordered_rollouts.event_sequence < $9`,
		tenantID, r.ID, r.IdentityID, r.Name, r.Revision, []byte(r.Plan), r.CreatedBy, r.UpdatedAt, int64(sequence)) // #nosec G115 -- event sequence fits int64 (CWE-190)
	return err
}

// ApplyOrderedRolloutHeldTx holds automatic runs, or lets them again when why is empty.
func (s *Store) ApplyOrderedRolloutHeldTx(ctx context.Context, tx pgx.Tx, tenantID, id, why string, at time.Time, sequence uint64) error {
	_, err := tx.Exec(ctx, `UPDATE ordered_rollouts SET held_why = $3, updated_at = $4, event_sequence = $5
		WHERE tenant_id = $1 AND id = $2 AND event_sequence < $5`,
		tenantID, id, why, at, int64(sequence)) // #nosec G115 -- event sequence fits int64 (CWE-190)
	return err
}

// ApplyOrderedRolloutEndedTx ends an order.
func (s *Store) ApplyOrderedRolloutEndedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time, sequence uint64) error {
	_, err := tx.Exec(ctx, `UPDATE ordered_rollouts SET status = 'ended', updated_at = $3, event_sequence = $4
		WHERE tenant_id = $1 AND id = $2 AND event_sequence < $4`,
		tenantID, id, at, int64(sequence)) // #nosec G115 -- event sequence fits int64 (CWE-190)
	return err
}

// ApplyOrderedRolloutRunTx writes a run as it is after a change, and its units.
// An order has one open run; as above, a second one does not stop the read model.
func (s *Store) ApplyOrderedRolloutRunTx(ctx context.Context, tx pgx.Tx, tenantID string, run OrderedRolloutRun,
	units []OrderedRolloutUnit, sequence uint64) error {
	if err := lockUpsertArbiterTx(ctx, tx, "ordered_rollout_runs", tenantID, run.RolloutID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO ordered_rollout_runs
		(tenant_id, id, rollout_id, identity_id, step, status, sequence, plan, state, started_at, changed_at, ended_at, event_sequence, cleaned)
		SELECT $1::uuid, $2::text, $3::text, $4::uuid, $5::text, $6::text, $7::integer, $8::jsonb, $9::jsonb, $10::timestamptz,
		       $11::timestamptz, $12::timestamptz, $13::bigint, $14::boolean
		 WHERE $12::timestamptz IS NOT NULL OR NOT EXISTS (SELECT 1 FROM ordered_rollout_runs AS other
		       WHERE other.tenant_id = $1 AND other.rollout_id = $3 AND other.id <> $2 AND other.ended_at IS NULL)
		ON CONFLICT (tenant_id, id) DO UPDATE SET step = $5, status = $6, sequence = $7, state = $9,
		  changed_at = $11, ended_at = $12, event_sequence = $13, cleaned = $14
		WHERE ordered_rollout_runs.sequence < $7`,
		tenantID, run.ID, run.RolloutID, run.IdentityID, run.Step, run.Status, run.Sequence, []byte(run.Plan), []byte(run.State),
		run.StartedAt, run.ChangedAt, run.EndedAt, int64(sequence), run.Cleaned) // #nosec G115 -- event sequence fits int64 (CWE-190)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	for _, u := range units {
		active, err := json.Marshal(append([]string{}, u.Active...))
		if err != nil {
			return err
		}
		// A unit that could not be asked, or only answered that it is working, names no
		// certificate: what it was last seen to hold stays.
		if _, err := tx.Exec(ctx, `INSERT INTO ordered_rollout_units AS held
			(tenant_id, run_id, destination_id, unit_id, name, kind, version, phase, state, active, why, next, seen_at, event_sequence, since)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14,
			  (SELECT coalesce(jsonb_object_agg(f, to_jsonb($13::timestamptz)), '{}'::jsonb) FROM jsonb_array_elements_text($10::jsonb) AS f))
			ON CONFLICT (tenant_id, run_id, destination_id, unit_id) DO UPDATE SET name = $5, kind = $6, version = $7,
			  phase = $8, state = $9, why = $11, next = $12, event_sequence = $14,
			  active = CASE WHEN $10::jsonb = '[]'::jsonb AND $9 <> 'done' THEN held.active ELSE $10::jsonb END,
			  seen_at = CASE WHEN $10::jsonb = '[]'::jsonb AND $9 <> 'done' THEN held.seen_at ELSE $13 END,
			  since = CASE WHEN $10::jsonb = '[]'::jsonb AND $9 <> 'done' THEN held.since ELSE
			    (SELECT coalesce(jsonb_object_agg(f, coalesce(held.since -> f, to_jsonb($13::timestamptz))), '{}'::jsonb)
			       FROM jsonb_array_elements_text($10::jsonb) AS f) END`,
			tenantID, run.ID, u.DestinationID, u.UnitID, u.Name, u.Kind, u.Version, u.Phase, u.State, active,
			u.Why, u.Next, u.SeenAt, int64(sequence)); err != nil { // #nosec G115 -- event sequence fits int64 (CWE-190)
			return err
		}
	}
	return nil
}

// OrderedRolloutRunStateTx reads the state of a run that a later record builds on.
func (s *Store) OrderedRolloutRunStateTx(ctx context.Context, tx pgx.Tx, tenantID, id string) (json.RawMessage, error) {
	var state json.RawMessage
	err := tx.QueryRow(ctx, `SELECT state FROM ordered_rollout_runs WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&state)
	return state, err
}

// ApplyOrderedRolloutKeyCopyTx records one copy of a key.
func (s *Store) ApplyOrderedRolloutKeyCopyTx(ctx context.Context, tx pgx.Tx, tenantID string, c OrderedRolloutKeyCopy, sequence uint64) error {
	_, err := tx.Exec(ctx, `INSERT INTO ordered_rollout_key_copies
		(tenant_id, run_id, destination_id, rollout_id, agent_id, fingerprint, offer_sha256, sealed_sha256, made_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (tenant_id, run_id, destination_id) DO UPDATE SET agent_id = $5, fingerprint = $6, offer_sha256 = $7,
		  sealed_sha256 = $8, made_at = $9, event_sequence = $10`,
		tenantID, c.RunID, c.DestinationID, c.RolloutID, c.AgentID, c.Fingerprint, c.OfferSHA256, c.SealedSHA256, c.MadeAt, int64(sequence)) // #nosec G115 -- event sequence fits int64 (CWE-190)
	return err
}

// PutOrderedRolloutSealedCopy keeps the bytes of one copy until its destination
// used them. sealed is already sealed with the organization's key.
func (s *Store) PutOrderedRolloutSealedCopy(ctx context.Context, tenantID, runID, destinationID string, sealed []byte) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO ordered_rollout_sealed_copies (tenant_id, run_id, destination_id, sealed)
			VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, run_id, destination_id) DO UPDATE SET sealed = $4`,
			tenantID, runID, destinationID, sealed)
		return err
	})
}

// OrderedRolloutSealedCopy returns the kept bytes of one copy, or an error that IsNotFound recognizes.
func (s *Store) OrderedRolloutSealedCopy(ctx context.Context, tenantID, runID, destinationID string) ([]byte, error) {
	var out []byte
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT sealed FROM ordered_rollout_sealed_copies
			WHERE tenant_id = $1 AND run_id = $2 AND destination_id = $3`, tenantID, runID, destinationID).Scan(&out)
	})
	return out, err
}

// DeleteOrderedRolloutSealedCopies deletes the kept bytes of a run, of one
// destination or, with an empty one, of all.
func (s *Store) DeleteOrderedRolloutSealedCopies(ctx context.Context, tenantID, runID, destinationID string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM ordered_rollout_sealed_copies
			WHERE tenant_id = $1 AND run_id = $2 AND ($3 = '' OR destination_id = $3)`, tenantID, runID, destinationID)
		return err
	})
}

// GetOrderedRollout returns one order, or an error that IsNotFound recognizes.
func (s *Store) GetOrderedRollout(ctx context.Context, tenantID, id string) (OrderedRollout, error) {
	return s.oneOrderedRollout(ctx, tenantID, `SELECT `+orderedRolloutColumns+` FROM ordered_rollouts
		WHERE tenant_id = $1 AND id = $2`, id)
}

// OrderedRolloutForIdentity returns the order of a certificate that has not ended.
func (s *Store) OrderedRolloutForIdentity(ctx context.Context, tenantID, identityID string) (OrderedRollout, bool, error) {
	r, err := s.oneOrderedRollout(ctx, tenantID, `SELECT `+orderedRolloutColumns+` FROM ordered_rollouts
		WHERE tenant_id = $1 AND identity_id::text = $2 AND status <> 'ended'`, identityID)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrderedRollout{}, false, nil
	}
	return r, err == nil, err
}

func (s *Store) oneOrderedRollout(ctx context.Context, tenantID, query, arg string) (OrderedRollout, error) {
	var out OrderedRollout
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanOrderedRollout(tx.QueryRow(ctx, query, tenantID, arg))
		return err
	})
	return out, err
}

// ListOrderedRollouts returns the orders of a tenant, newest first.
func (s *Store) ListOrderedRollouts(ctx context.Context, tenantID string, limit int) ([]OrderedRollout, error) {
	var out []OrderedRollout
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+orderedRolloutColumns+` FROM ordered_rollouts
			WHERE tenant_id = $1 ORDER BY status = 'ended', created_at DESC, id LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OrderedRollout, error) { return scanOrderedRollout(row) })
		return err
	})
	return out, err
}

const orderedRolloutRunColumns = `id, rollout_id, identity_id::text, step, status, sequence, plan, state, started_at, changed_at, ended_at, cleaned`

func scanOrderedRolloutRun(row pgx.Row) (OrderedRolloutRun, error) {
	var r OrderedRolloutRun
	err := row.Scan(&r.ID, &r.RolloutID, &r.IdentityID, &r.Step, &r.Status, &r.Sequence, &r.Plan, &r.State,
		&r.StartedAt, &r.ChangedAt, &r.EndedAt, &r.Cleaned)
	return r, err
}

// GetOrderedRolloutRun returns one run, or an error that IsNotFound recognizes.
func (s *Store) GetOrderedRolloutRun(ctx context.Context, tenantID, id string) (OrderedRolloutRun, error) {
	var out OrderedRolloutRun
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanOrderedRolloutRun(tx.QueryRow(ctx, `SELECT `+orderedRolloutRunColumns+`
			FROM ordered_rollout_runs WHERE tenant_id = $1 AND id = $2`, tenantID, id))
		return err
	})
	return out, err
}

// ListOrderedRolloutRuns returns the runs of an order, newest first. With
// openOnly it returns those that the worker still has something to do for.
func (s *Store) ListOrderedRolloutRuns(ctx context.Context, tenantID, rolloutID string, openOnly bool, limit int) ([]OrderedRolloutRun, error) {
	var out []OrderedRolloutRun
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+orderedRolloutRunColumns+` FROM ordered_rollout_runs
			WHERE tenant_id = $1 AND ($2 = '' OR rollout_id = $2) AND (NOT $3 OR NOT cleaned)
			ORDER BY started_at DESC, id LIMIT $4`, tenantID, rolloutID, openOnly, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OrderedRolloutRun, error) { return scanOrderedRolloutRun(row) })
		return err
	})
	return out, err
}

// ListOrderedRolloutUnits returns the units of one run.
func (s *Store) ListOrderedRolloutUnits(ctx context.Context, tenantID, runID string) ([]OrderedRolloutUnit, error) {
	var out []OrderedRolloutUnit
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT run_id, destination_id, unit_id, name, kind, version, phase, state, active, why, next, seen_at
			FROM ordered_rollout_units WHERE tenant_id = $1 AND run_id = $2 ORDER BY destination_id, unit_id`, tenantID, runID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OrderedRolloutUnit, error) {
			var u OrderedRolloutUnit
			err := row.Scan(&u.RunID, &u.DestinationID, &u.UnitID, &u.Name, &u.Kind, &u.Version, &u.Phase, &u.State,
				&u.Active, &u.Why, &u.Next, &u.SeenAt)
			return u, err
		})
		return err
	})
	return out, err
}

// ListOrderedRolloutKeyCopies returns the copies of keys made for one run.
func (s *Store) ListOrderedRolloutKeyCopies(ctx context.Context, tenantID, runID string) ([]OrderedRolloutKeyCopy, error) {
	var out []OrderedRolloutKeyCopy
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT run_id, destination_id, rollout_id, agent_id, fingerprint, offer_sha256, sealed_sha256, made_at
			FROM ordered_rollout_key_copies WHERE tenant_id = $1 AND run_id = $2 ORDER BY destination_id`, tenantID, runID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OrderedRolloutKeyCopy, error) {
			var c OrderedRolloutKeyCopy
			err := row.Scan(&c.RunID, &c.DestinationID, &c.RolloutID, &c.AgentID, &c.Fingerprint, &c.OfferSHA256, &c.SealedSHA256, &c.MadeAt)
			return c, err
		})
		return err
	})
	return out, err
}

// OpenOrderedRolloutTenants lists the tenants that have a run to move forward.
func (s *Store) OpenOrderedRolloutTenants(ctx context.Context) ([]string, error) {
	var out []string
	//trstctl:system-query — cross-tenant by design: the worker finds which tenants have an open run, then reads each in its own tenant transaction.
	rows, err := s.SystemPool().Query(ctx, `SELECT DISTINCT tenant_id::text FROM ordered_rollout_runs WHERE NOT cleaned`)
	if err != nil {
		return nil, err
	}
	out, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return out, err
}

// ParkAgentJob takes a queued agent job back from whoever holds it and offers it
// to nobody until ReleaseParkedAgentJob: a key home waits this way for the
// switch, for days, without using up attempts.
func (s *Store) ParkAgentJob(ctx context.Context, tenantID, idempotencyKey string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET claimed_by_agent_id = NULL, claim_expires_at = NULL,
			agent_next_attempt_at = 'infinity'
			WHERE tenant_id = $1 AND idempotency_key = $2 AND status = 'pending' AND claim_completed_at IS NULL`,
			tenantID, idempotencyKey)
		return err
	})
}

// ReleaseAgentJobClaim gives a claimed job back to the queue, to be offered
// again from notBefore.
func (s *Store) ReleaseAgentJobClaim(ctx context.Context, tenantID, idempotencyKey string, notBefore time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET claimed_by_agent_id = NULL, claim_expires_at = NULL, agent_next_attempt_at = $3
			WHERE tenant_id = $1 AND idempotency_key = $2 AND status = 'pending' AND claim_completed_at IS NULL`,
			tenantID, idempotencyKey, notBefore.UTC())
		return err
	})
}

// ReleaseParkedAgentJob offers a parked job again and says whether there is one
// that is still open.
func (s *Store) ReleaseParkedAgentJob(ctx context.Context, tenantID, idempotencyKey string) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE outbox SET agent_next_attempt_at = now()
			WHERE tenant_id = $1 AND idempotency_key = $2 AND status = 'pending' AND claim_completed_at IS NULL`,
			tenantID, idempotencyKey)
		found = err == nil && tag.RowsAffected() > 0
		return err
	})
	return found, err
}

// CancelRunJobs takes back every job of a run that nobody finished, and the
// job under held, the key home's renewal that was not installed.
func (s *Store) CancelRunJobs(ctx context.Context, tenantID, runID, held string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET status = $3, agent_recalled_at = coalesce(agent_recalled_at, now()),
			claimed_by_agent_id = NULL, claim_expires_at = NULL, last_error = 'ordered_rollout_run_over'
			WHERE tenant_id = $1 AND status = 'pending' AND claim_completed_at IS NULL
			  AND (idempotency_key = $4 OR (starts_with(idempotency_key, 'rollout:' || $2 || ':') AND idempotency_key NOT LIKE '%:forget:%'))`,
			tenantID, runID, OutboxStatusCancelled, held)
		return err
	})
}

// OrderedRolloutQueuedJob is what the queue says about one job of a run.
type OrderedRolloutQueuedJob struct {
	// Open says that the job still waits for its end; else Ended is how it closed.
	Open  bool
	Ended string
	// Held says that an agent holds it now, and Parked that it is offered to
	// nobody until somebody releases it.
	Held, Parked bool
}

// OrderedRolloutQueuedJobs looks up jobs on the queue by their keys. A key with
// no job is not in the result.
func (s *Store) OrderedRolloutQueuedJobs(ctx context.Context, tenantID string, keys []string, now time.Time) (map[string]OrderedRolloutQueuedJob, error) {
	out := map[string]OrderedRolloutQueuedJob{}
	if len(keys) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT idempotency_key, status, claim_completed_at IS NOT NULL,
			coalesce(claimed_by_agent_id IS NOT NULL AND claim_expires_at >= $3, false),
			agent_next_attempt_at = 'infinity'
			FROM outbox WHERE tenant_id = $1 AND idempotency_key = ANY($2::text[])`, tenantID, keys, now.UTC())
		if err != nil {
			return err
		}
		var key, status string
		var completed, held, parked bool
		_, err = pgx.ForEachRow(rows, []any{&key, &status, &completed, &held, &parked}, func() error {
			job := OrderedRolloutQueuedJob{Open: status == "pending" && !completed, Held: held, Parked: parked}
			if !job.Open {
				job.Ended = status
			}
			out[key] = job
			return nil
		})
		return err
	})
	return out, err
}

// CancelOrderedRolloutJob takes one job of a run off the queue: it must not be
// carried out any more, also when what stopped it goes away.
func (s *Store) CancelOrderedRolloutJob(ctx context.Context, tenantID, key string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET status = $3, agent_recalled_at = coalesce(agent_recalled_at, now()),
			claimed_by_agent_id = NULL, claim_expires_at = NULL, last_error = 'ordered_rollout_job_recalled'
			WHERE tenant_id = $1 AND idempotency_key = $2 AND status = 'pending' AND claim_completed_at IS NULL`,
			tenantID, key, OutboxStatusCancelled)
		return err
	})
}
