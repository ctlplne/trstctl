// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// HostFileChange is one installed file that differs from what its agent left there.
type HostFileChange struct {
	ID          string
	AgentID     string
	AgentName   string
	TargetID    string
	TargetName  string
	Connector   string
	Path        string
	Fingerprint string
	PrivateKey  bool
	Differences []string
	Mode        int
	WantMode    int
	CanRestore  bool
	DeliveredAt time.Time
	DetectedAt  time.Time
	ResolvedAt  *time.Time
	ReleasedAt  *time.Time
}

// HostFileChangeFilter narrows a list of changes. The zero value is every open one.
type HostFileChangeFilter struct {
	ID          string
	AgentID     string
	TargetID    string
	Fingerprint string
}

const hostFileChangeColumns = `c.id::text, c.agent_id::text, c.agent_name, c.target_id, coalesce(t.name, ''), c.connector, c.path,
	c.fingerprint, c.private_key, c.differences, c.mode, c.want_mode, c.can_restore, c.delivered_at, c.detected_at, c.resolved_at, c.released_at`

// MaxHostFileChanges bounds one list.
const MaxHostFileChanges = 500

// ListHostFileChanges reads the open changes of a tenant, newest first. A read by
// ID also returns a closed one.
func (s *Store) ListHostFileChanges(ctx context.Context, tenantID string, filter HostFileChangeFilter) ([]HostFileChange, error) {
	var out []HostFileChange
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+hostFileChangeColumns+`
			  FROM host_file_changes c
			  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = c.target_id
			 WHERE c.tenant_id = $1
			   AND (($2 <> '' AND c.id::text = $2) OR ($2 = '' AND c.resolved_at IS NULL AND c.released_at IS NULL))
			   AND ($3 = '' OR c.agent_id::text = $3)
			   AND ($4 = '' OR c.target_id = $4)
			   AND ($5 = '' OR lower(c.fingerprint) = lower($5))
			 ORDER BY c.detected_at DESC, c.path
			 LIMIT $6`, tenantID, filter.ID, filter.AgentID, filter.TargetID, filter.Fingerprint, MaxHostFileChanges)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanHostFileChange)
		return err
	})
	return out, err
}

func scanHostFileChange(row pgx.CollectableRow) (HostFileChange, error) {
	var c HostFileChange
	err := row.Scan(&c.ID, &c.AgentID, &c.AgentName, &c.TargetID, &c.TargetName, &c.Connector, &c.Path, &c.Fingerprint,
		&c.PrivateKey, &c.Differences, &c.Mode, &c.WantMode, &c.CanRestore, &c.DeliveredAt, &c.DetectedAt, &c.ResolvedAt, &c.ReleasedAt)
	return c, err
}

// AgentHostFileChanges reads every row of one agent that its next report may
// still speak about: the unresolved ones, handed over or not.
func (s *Store) AgentHostFileChanges(ctx context.Context, tenantID, agentID string) ([]HostFileChange, error) {
	var out []HostFileChange
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+hostFileChangeColumns+`
			  FROM host_file_changes c
			  LEFT JOIN deployment_targets t ON t.tenant_id = $1 AND t.id::text = c.target_id
			 WHERE c.tenant_id = $1 AND c.agent_id::text = $2 AND c.resolved_at IS NULL
			 ORDER BY c.path`, tenantID, agentID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanHostFileChange)
		return err
	})
	return out, err
}

// UpsertHostFileChangeTx opens a change, or brings an open one up to date. A change
// that was closed and is back opens again with a new time.
func (s *Store) UpsertHostFileChangeTx(ctx context.Context, tx pgx.Tx, tenantID string, c HostFileChange, sequence uint64) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO host_file_changes (tenant_id, id, agent_id, agent_name, target_id, connector, path, fingerprint,
		       private_key, differences, mode, want_mode, can_restore, delivered_at, detected_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT (tenant_id, id) DO UPDATE
		   SET differences = EXCLUDED.differences, mode = EXCLUDED.mode, want_mode = EXCLUDED.want_mode,
		       can_restore = EXCLUDED.can_restore, agent_name = EXCLUDED.agent_name,
		       detected_at = CASE WHEN host_file_changes.resolved_at IS NULL THEN host_file_changes.detected_at ELSE EXCLUDED.detected_at END,
		       resolved_at = NULL, event_sequence = EXCLUDED.event_sequence
		 WHERE host_file_changes.event_sequence < EXCLUDED.event_sequence`,
		tenantID, c.ID, c.AgentID, c.AgentName, c.TargetID, c.Connector, c.Path, c.Fingerprint,
		c.PrivateKey, c.Differences, c.Mode, c.WantMode, c.CanRestore, c.DeliveredAt, c.DetectedAt, int64(sequence)) // #nosec G115 -- JetStream sequence is bounded by PostgreSQL bigint (CWE-190)
	return err
}

// ResolveHostFileChangesTx closes the changes of one agent that its report no
// longer holds.
func (s *Store) ResolveHostFileChangesTx(ctx context.Context, tx pgx.Tx, tenantID, agentID string, still []string, at time.Time, sequence uint64) error {
	_, err := tx.Exec(ctx, `
		UPDATE host_file_changes SET resolved_at = $4, event_sequence = $5
		 WHERE tenant_id = $1 AND agent_id = $2 AND resolved_at IS NULL
		   AND event_sequence < $5 AND id::text <> ALL($3::text[])`,
		tenantID, agentID, still, at, int64(sequence)) // #nosec G115 -- JetStream sequence is bounded by PostgreSQL bigint (CWE-190)
	return err
}

// ReleaseHostFileChangeTx records that somebody else looks after the file now.
func (s *Store) ReleaseHostFileChangeTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE host_file_changes SET released_at = $3
		 WHERE tenant_id = $1 AND id = $2 AND released_at IS NULL`, tenantID, id, at)
	return err
}

// DeliveredThere says whether a delivery put a certificate on a destination, and
// names the identity of the latest one that says so ("" when none does).
func (s *Store) DeliveredThere(ctx context.Context, tenantID, targetID, fingerprint string) (identityID string, delivered bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT coalesce(r.identity_id::text, '')
			  FROM connector_delivery_receipts r
			  LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
			 WHERE r.tenant_id = $1 AND lower(r.fingerprint) = lower($2) AND `+deliveryReceiptTargetID+` = $3
			 ORDER BY r.identity_id IS NULL, r.updated_at DESC, r.id LIMIT 1`, tenantID, fingerprint, targetID).Scan(&identityID)
		if IsNotFound(err) {
			return nil
		}
		delivered = err == nil
		return err
	})
	return identityID, delivered, err
}
