// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// CertificateHolder is one place that holds a certificate: a unit of a destination,
// such as one firewall or one server.
type CertificateHolder struct {
	Fingerprint   string
	DestinationID string
	Destination   string
	UnitID        string
	Unit          string
	Kind          string
	// Beside says that the unit holds another certificate at the same place too.
	Beside bool
	// Since is when the unit was first seen holding it, SeenAt when it was last seen.
	Since, SeenAt time.Time
}

// CertificateKeyCopyPlace is a destination that a copy of a certificate's private key
// was sent to.
type CertificateKeyCopyPlace struct {
	Fingerprint   string
	RunID         string
	DestinationID string
	Destination   string
	AgentID       string
	MadeAt        time.Time
}

// certificatesHeldSQL is a WITH clause that ends in held: what every unit holds now, for
// the tenant $1. A unit of an ordered rollout says it itself. A destination that was only
// delivered to holds what the last delivery or rollback that was confirmed there put in
// place. A later confirmed delivery of another certificate overrules what a unit said before.
const certificatesHeldSQL = `WITH delivered AS (
	SELECT DISTINCT ON (r.identity_id, coalesce(r.bound_target_id::text, t.id::text))
	       r.fingerprint, coalesce(r.bound_target_id::text, t.id::text) AS destination_id, r.updated_at
	  FROM connector_delivery_receipts r
	  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.name = r.target
	 WHERE r.tenant_id = $1 AND r.identity_id IS NOT NULL AND r.fingerprint <> '' AND ` + confirmedServeSQL + `
	 ORDER BY r.identity_id, coalesce(r.bound_target_id::text, t.id::text),
	          coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC
), newest AS (
	SELECT DISTINCT ON (destination_id) destination_id, fingerprint, updated_at FROM delivered
	 WHERE destination_id IS NOT NULL ORDER BY destination_id, updated_at DESC
), reported AS (
	SELECT DISTINCT ON (destination_id, unit_id) destination_id, unit_id, name, kind, active, seen_at
	  FROM ordered_rollout_units WHERE tenant_id = $1 AND active <> '[]'::jsonb
	 ORDER BY destination_id, unit_id, seen_at DESC, run_id
), first_seen AS (
	SELECT u.destination_id, u.unit_id, s.key AS fingerprint, min(s.value::timestamptz) AS since
	  FROM ordered_rollout_units u CROSS JOIN LATERAL jsonb_each_text(u.since) AS s
	 WHERE u.tenant_id = $1 GROUP BY 1, 2, 3
), unit_held AS (
	SELECT f.fingerprint, u.destination_id, u.unit_id, u.name AS unit, u.kind,
	       jsonb_array_length(u.active) > 1 AS beside, coalesce(s.since, u.seen_at) AS since, u.seen_at
	  FROM reported u CROSS JOIN LATERAL jsonb_array_elements_text(u.active) AS f(fingerprint)
	  LEFT JOIN first_seen s ON s.destination_id = u.destination_id AND s.unit_id = u.unit_id AND s.fingerprint = f.fingerprint
	  LEFT JOIN newest n ON n.destination_id = u.destination_id
	 WHERE n.fingerprint IS NULL OR n.fingerprint = f.fingerprint OR n.updated_at <= u.seen_at
), held AS (
	SELECT $1::uuid AS tenant_id, unit_held.* FROM unit_held
	UNION ALL
	SELECT DISTINCT $1::uuid, d.fingerprint, d.destination_id, d.destination_id, coalesce(t.name, ''), 'server',
	       false, d.updated_at, d.updated_at
	  FROM delivered d LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = d.destination_id
	 WHERE d.destination_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM unit_held u
	       WHERE u.destination_id = d.destination_id AND u.fingerprint = d.fingerprint)
)`

// maxCertificateHolders bounds the places read for one page of certificates.
const maxCertificateHolders = 1000

// CertificateHolders lists the places that hold the certificates with these fingerprints.
func (s *Store) CertificateHolders(ctx context.Context, tenantID string, fingerprints []string) ([]CertificateHolder, error) {
	var out []CertificateHolder
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, certificatesHeldSQL+`
			SELECT h.fingerprint, h.destination_id, coalesce(t.name, ''), h.unit_id, h.unit, h.kind, h.beside, h.since, h.seen_at
			  FROM held h LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = h.destination_id
			 WHERE h.tenant_id = $1 AND h.fingerprint = ANY($2::text[])
			 ORDER BY h.fingerprint, 3, h.destination_id, h.unit_id LIMIT $3`, tenantID, fingerprints, maxCertificateHolders)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificateHolder, error) {
			var h CertificateHolder
			err := row.Scan(&h.Fingerprint, &h.DestinationID, &h.Destination, &h.UnitID, &h.Unit, &h.Kind, &h.Beside, &h.Since, &h.SeenAt)
			return h, err
		})
		return err
	})
	return out, err
}

// heldByClause keeps the certificates that the destination in the parameter holds.
func heldByClause(position int) string {
	return ` AND fingerprint = ANY(ARRAY(` + certificatesHeldSQL + `
		SELECT fingerprint FROM held WHERE tenant_id = $1 AND destination_id = $` + strconv.Itoa(position) + `))`
}

// CertificateKeyCopies lists the destinations that a copy of the private key of each of
// these certificates was sent to. A copy that was sealed for a run that never asked its
// destination to use it went nowhere and is not listed.
func (s *Store) CertificateKeyCopies(ctx context.Context, tenantID string, fingerprints []string) ([]CertificateKeyCopyPlace, error) {
	var out []CertificateKeyCopyPlace
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.fingerprint, c.run_id, c.destination_id, coalesce(t.name, ''), c.agent_id, c.made_at
			  FROM ordered_rollout_key_copies c
			  JOIN ordered_rollout_runs r ON r.tenant_id = $1 AND r.id = c.run_id
			  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = c.destination_id
			 WHERE c.tenant_id = $1 AND c.fingerprint = ANY($2::text[])
			   AND (coalesce(r.state -> 'added' ? c.destination_id, false) OR coalesce(r.state -> 'switched' ? c.destination_id, false)
			     OR coalesce(r.state -> 'jobs' -> (c.destination_id || '/add') ? 'sent_at', false)
			     OR coalesce(r.state -> 'jobs' -> (c.destination_id || '/switch') ? 'sent_at', false))
			 ORDER BY c.fingerprint, c.made_at, c.destination_id LIMIT $3`, tenantID, fingerprints, maxCertificateHolders)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificateKeyCopyPlace, error) {
			var c CertificateKeyCopyPlace
			err := row.Scan(&c.Fingerprint, &c.RunID, &c.DestinationID, &c.Destination, &c.AgentID, &c.MadeAt)
			return c, err
		})
		return err
	})
	return out, err
}

// CertificateRolloutRun is a run of an ordered rollout that brought a certificate into
// service (as "new") or replaced it (as "old").
type CertificateRolloutRun struct {
	RunID, RolloutID, Rollout, As, Step, Status string
	StartedAt                                   time.Time
	EndedAt                                     *time.Time
}

// CertificateRolloutRuns lists the runs that a certificate is part of, newest first.
func (s *Store) CertificateRolloutRuns(ctx context.Context, tenantID, fingerprint string) ([]CertificateRolloutRun, error) {
	var out []CertificateRolloutRun
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT r.id, r.rollout_id, coalesce(o.name, ''),
			       CASE WHEN r.state -> 'new' ->> 'fingerprint' = $2 THEN 'new' ELSE 'old' END,
			       r.step, r.status, r.started_at, r.ended_at
			  FROM ordered_rollout_runs r LEFT JOIN ordered_rollouts o ON o.tenant_id = $1 AND o.id = r.rollout_id
			 WHERE r.tenant_id = $1 AND (r.state -> 'new' ->> 'fingerprint' = $2 OR r.state -> 'old' ->> 'fingerprint' = $2)
			 ORDER BY r.started_at DESC, r.id LIMIT 50`, tenantID, fingerprint)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertificateRolloutRun, error) {
			var r CertificateRolloutRun
			err := row.Scan(&r.RunID, &r.RolloutID, &r.Rollout, &r.As, &r.Step, &r.Status, &r.StartedAt, &r.EndedAt)
			return r, err
		})
		return err
	})
	return out, err
}

// OrderedRolloutRunKeyHome names the destination that made the key of a run.
func (s *Store) OrderedRolloutRunKeyHome(ctx context.Context, tenantID, runID string) (string, error) {
	var name string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(t.name, r.plan ->> 'key_home')
			  FROM ordered_rollout_runs r
			  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = r.plan ->> 'key_home'
			 WHERE r.tenant_id = $1 AND r.id = $2`, tenantID, runID).Scan(&name)
	})
	return name, err
}

// IdentityOwnersAtDestination lists who answers for the certificates that are bound to
// a deployment destination.
func (s *Store) IdentityOwnersAtDestination(ctx context.Context, tenantID, destinationID string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT owner_id::text FROM identities
			WHERE tenant_id = $1 AND owner_id IS NOT NULL AND attributes ->> 'deployment_target_id' = $2
			  AND status NOT IN ('revoked', 'retired', 'handed_over') ORDER BY 1 LIMIT 5`, tenantID, destinationID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}
