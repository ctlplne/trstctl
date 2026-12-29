// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A copy that a sync wrote at a target is removed by the same queued delete as a scoped
// sync's key, under no sync.

// RemovalSawNothing and RemovalSawPrefix say what the preview of a removal read. Behind the
// prefix stands evidence under the server's own key (secretsync.ValueDigest), never the
// target's digest itself: a short secret could be guessed from that in the history.
const (
	RemovalSawNothing = "missing"
	RemovalSawPrefix  = "holds:"
)

// ApplySecretCopyRemovalTx records a requested removal and queues its delete.
func (s *Store) ApplySecretCopyRemovalTx(ctx context.Context, tx pgx.Tx, tenantID, tenantEpoch, id, target, remoteKey, seen string,
	at time.Time, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		TenantEpoch string `json:"tenant_epoch"`
		ID          string `json:"id"`
		Seen        string `json:"seen,omitempty"`
	}{tenantEpoch, id, seen})
	if err != nil {
		return err
	}
	outboxID, err := ensureSecretIntegrationOutboxTx(ctx, tx, tenantID, SecretScopedSyncDeleteDestination,
		"secret.scoped-sync:"+target, SecretScopedSyncDeleteOutboxKey(tenantEpoch, id), payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO secret_scoped_sync_deletes (tenant_id, id, sync_id, tenant_epoch, target, remote_key, state,
		                                        outbox_id, created_at, updated_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, 'queued', $7, $8, $8, $9)
		ON CONFLICT (tenant_id, id) DO NOTHING`,
		tenantID, id, uuid.Nil, tenantEpoch, target, remoteKey, outboxID, at.UTC(), seq)
	return err
}

// SyncedCopy is one key that trstctl wrote at a target and has not removed.
type SyncedCopy struct {
	Target        string
	RemoteKey     string
	SecretName    string
	SecretVersion int
	FirstAt       time.Time
	LastAt        time.Time
	// ManagedBy is the scoped sync that would write the key again, if any.
	ManagedBy string
	// Removal is the state of the newest removal asked for after the last write:
	// "", queued or failed. A removed copy is not listed.
	Removal   string
	RemovalID string
}

// ListSyncedCopies lists the copies of secrets at sync targets, by target and key. With a
// target and key it returns that one.
func (s *Store) ListSyncedCopies(ctx context.Context, tenantID, target, remoteKey string) ([]SyncedCopy, error) {
	var out []SyncedCopy
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH copies AS (
				SELECT target, remote_key,
				       (array_agg(secret_name ORDER BY delivered_at DESC))[1] AS secret_name,
				       (array_agg(secret_version ORDER BY delivered_at DESC))[1] AS secret_version,
				       min(delivered_at) AS first_at, max(delivered_at) AS last_at
				  FROM secret_sync_jobs
				 WHERE tenant_id = $1 AND status = 'delivered' AND ($2 = '' OR (target = $2 AND remote_key = $3))
				 GROUP BY target, remote_key)
			SELECT c.target, c.remote_key, c.secret_name, c.secret_version, c.first_at, c.last_at,
			       coalesce((SELECT d.name FROM secret_scoped_sync_keys k
			                  JOIN secret_scoped_syncs d ON d.tenant_id = k.tenant_id AND d.id = k.sync_id
			                 WHERE k.tenant_id = $1 AND d.target = c.target AND k.remote_key = c.remote_key
			                 ORDER BY d.name LIMIT 1), ''),
			       coalesce(r.state, ''), coalesce(r.id::text, '')
			  FROM copies c
			  LEFT JOIN LATERAL (
				SELECT state, id FROM secret_scoped_sync_deletes x
				 WHERE x.tenant_id = $1 AND x.target = c.target AND x.remote_key = c.remote_key AND x.created_at >= c.last_at
				 ORDER BY x.created_at DESC LIMIT 1) r ON true
			 WHERE coalesce(r.state, '') <> 'deleted'
			 ORDER BY c.target, c.remote_key`, tenantID, target, remoteKey)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c SyncedCopy
			if err := rows.Scan(&c.Target, &c.RemoteKey, &c.SecretName, &c.SecretVersion, &c.FirstAt, &c.LastAt,
				&c.ManagedBy, &c.Removal, &c.RemovalID); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// SecretSyncWrittenSince reports whether a sync has delivered to this key after at, or
// was asked to after at and may still do so.
func (s *Store) SecretSyncWrittenSince(ctx context.Context, tenantID, target, remoteKey string, at time.Time) (bool, error) {
	var written bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM secret_sync_jobs
			 WHERE tenant_id = $1 AND target = $2 AND remote_key = $3
			   AND (delivered_at > $4 OR (requested_at > $4 AND status = 'pending')))`,
			tenantID, target, remoteKey, at.UTC()).Scan(&written)
	})
	return written, err
}

// DeliveredCertificate is a certificate that a deployment target took last.
type DeliveredCertificate struct {
	Connector   string
	Target      string
	TargetID    string
	Fingerprint string
	FirstAt     time.Time
	LastAt      time.Time
}

// ListDeliveredCertificates lists, for the named connectors, what each target took last and
// since when trstctl writes there.
func (s *Store) ListDeliveredCertificates(ctx context.Context, tenantID string, connectors []string) ([]DeliveredCertificate, error) {
	var out []DeliveredCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT connector, target, coalesce((array_agg(bound_target_id::text ORDER BY updated_at DESC))[1], ''),
			       (array_agg(fingerprint ORDER BY updated_at DESC))[1], min(updated_at), max(updated_at)
			  FROM connector_delivery_receipts
			 WHERE tenant_id = $1 AND status = 'delivered' AND connector = ANY($2)
			 GROUP BY connector, target
			 ORDER BY connector, target`, tenantID, connectors)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DeliveredCertificate
			if err := rows.Scan(&c.Connector, &c.Target, &c.TargetID, &c.Fingerprint, &c.FirstAt, &c.LastAt); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// DeactivatedCloudKey is an access key that trstctl set inactive in a cloud account.
type DeactivatedCloudKey struct {
	Ref string
	At  time.Time
}

// ListDeactivatedCloudKeys lists the access keys that the provider confirmed inactive.
func (s *Store) ListDeactivatedCloudKeys(ctx context.Context, tenantID string) ([]DeactivatedCloudKey, error) {
	var out []DeactivatedCloudKey
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT ref, max((metadata #>> '{provider_actions,deactivate_key,updated_at}')::timestamptz)
			  FROM discovery_findings
			 WHERE tenant_id = $1 AND metadata #>> '{provider_actions,deactivate_key,status}' = 'confirmed'
			 GROUP BY ref ORDER BY ref`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k DeactivatedCloudKey
			if err := rows.Scan(&k.Ref, &k.At); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}
