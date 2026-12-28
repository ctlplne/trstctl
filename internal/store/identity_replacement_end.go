// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// UnfinishedReplacement is a replacement identity whose site no longer serves it: the
// host restored the certificate of the identity it replaces, or it was never installed
// and its delivery failed.
type UnfinishedReplacement struct {
	IdentityID, OriginalID, TargetID string
	// PauseReason is why renewal of the replacement is paused at the target, if it is.
	PauseReason string
	// Restored says that the host put the original certificate back. Otherwise the
	// replacement was never installed.
	Restored bool
	// Target and Fingerprint say where the restore was and which certificate it put back.
	Target, Fingerprint string
}

// ListUnfinishedReplacements reads the replacements of one tenant, or one of them when id
// is given, that no longer serve their site. A restore counts when the certificate it put
// back was never delivered by the replacement itself; a rollback to an earlier certificate
// of the replacement's own leaves the replacement in charge.
func (s *Store) ListUnfinishedReplacements(ctx context.Context, tenantID, id string) ([]UnfinishedReplacement, error) {
	var out []UnfinishedReplacement
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT i.id::text, original.id::text, coalesce(i.attributes->>'deployment_target_id', ''),
			       coalesce(i.attributes->'renewal_paused'->(i.attributes->>'deployment_target_id')->>'reason', ''),
			       last.destination = 'connector.rollback', last.target, last.fingerprint
			  FROM identities i
			  JOIN identities original ON original.tenant_id = $1
			   AND original.id::text = i.attributes->>'endpoint_replaces_identity_id'
			  JOIN LATERAL (SELECT r.destination, r.status, r.fingerprint, r.target FROM connector_delivery_receipts r
			        WHERE r.tenant_id = $1 AND r.identity_id = i.id
			          AND ((r.destination = 'connector.rollback' AND r.status = 'rolled_back')
			            OR (r.destination = 'connector.deploy' AND r.status IN ('delivered', 'verified', 'failed', 'verify_failed')))
			        ORDER BY coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC LIMIT 1) last ON true
			 WHERE i.tenant_id = $1 AND ($2 = '' OR i.id::text = $2)
			   AND i.attributes->>'endpoint_replaces_identity_id' IS NOT NULL
			   AND i.status IN ('issued', 'deployed', 'renewal_failed')
			   AND original.status IN ('issued', 'deployed', 'renewal_failed')
			   AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts own
			        WHERE own.tenant_id = $1 AND own.identity_id = i.id AND own.destination = 'connector.deploy'
			          AND own.status IN ('delivered', 'verified') AND own.reason <> 'agent_delivered_verification_failed'
			          AND (last.destination = 'connector.deploy' OR own.fingerprint = last.fingerprint))
			   AND (last.destination = 'connector.rollback' OR last.status IN ('failed', 'verify_failed'))
			 ORDER BY i.created_at, i.id`, tenantID, id)
		if err != nil {
			return err
		}
		var item UnfinishedReplacement
		_, err = pgx.ForEachRow(rows, []any{&item.IdentityID, &item.OriginalID, &item.TargetID, &item.PauseReason, &item.Restored, &item.Target, &item.Fingerprint}, func() error {
			out = append(out, item)
			return nil
		})
		return err
	})
	return out, err
}

// TenantsWithReplacements lists the tenants that have a replacement that could be in
// charge of a site. The caller reads each tenant's rows under its own isolation.
func (s *Store) TenantsWithReplacements(ctx context.Context) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader scheduler enumerates which tenants have replacements to settle, then re-enters tenant-scoped RLS for the rows themselves.
		`SELECT DISTINCT tenant_id::text FROM identities
		  WHERE attributes->>'endpoint_replaces_identity_id' IS NOT NULL AND status IN ('issued', 'deployed', 'renewal_failed')
		  ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ApplyIdentityReplacementEndedTx projects identity.replacement_ended. The replacement
// keeps its history and its certificate, no longer replaces anything and has no site, so
// nothing renews or delivers it. The record stays revocable.
func (s *Store) ApplyIdentityReplacementEndedTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, reason string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE identities
		SET status = 'issued',
		    attributes = (attributes - 'endpoint_replaces_identity_id' - 'deployment_target_id' - 'renewal_paused')
		      || jsonb_strip_nulls(jsonb_build_object(
		           'ended_replaces_identity_id', attributes->>'endpoint_replaces_identity_id',
		           'ended_deployment_target_id', attributes->>'deployment_target_id',
		           'replacement_ended_at', $3::timestamptz, 'replacement_ended_reason', $4::text))
		WHERE tenant_id = $1 AND id = $2 AND attributes->>'endpoint_replaces_identity_id' IS NOT NULL`,
		tenantID, identityID, at.UTC(), reason)
	return err
}

// EndedReplacementCount counts the replacements of an identity that were taken back. A
// review of another replacement carries the number, so that the same request made again
// after going back is a new one and not the ended one.
func (s *Store) EndedReplacementCount(ctx context.Context, tenantID, originalID string) (int, error) {
	var count int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM identities
			WHERE tenant_id = $1 AND attributes->>'ended_replaces_identity_id' = $2`, tenantID, originalID).Scan(&count)
	})
	return count, err
}
