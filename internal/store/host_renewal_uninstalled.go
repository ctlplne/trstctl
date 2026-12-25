// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// confirmedServeSQL selects the receipts, under the alias r, that prove a
// certificate was put in service: a delivery whose verification did not fail,
// or a completed rollback.
const confirmedServeSQL = `((r.destination = 'connector.deploy' AND r.status IN ('delivered', 'verified')
           AND r.reason <> 'agent_delivered_verification_failed'
           AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts failed
             WHERE failed.tenant_id = r.tenant_id AND failed.identity_id = r.identity_id
               AND failed.destination = 'connector.deploy' AND failed.status = 'verify_failed'
               AND failed.idempotency_key = r.idempotency_key || ':verified'))
         OR (r.destination = 'connector.rollback' AND r.status = 'rolled_back'))`

// supersededButServedSQL holds for an identity i and a superseded certificate c
// that i's endpoint still serves, because the renewal that superseded it ended
// before its host changed, whatever ended it: a refusal, a retry that replaced it,
// or an operator. The inventory records the new certificate when it is
// signed, so without this the scheduler would see no certificate due while the
// one in service runs out.
const supersededButServedSQL = `(i.status = 'renewal_failed' AND c.status = 'superseded'
         AND EXISTS (SELECT 1 FROM outbox job
               WHERE job.tenant_id = i.tenant_id AND job.destination = 'endpoint.renew' AND job.status IN ('failed', 'cancelled')
                 AND convert_from(job.payload, 'UTF8')::jsonb ->> 'identity_id' = i.id::text)
         AND c.fingerprint = (SELECT r.fingerprint FROM connector_delivery_receipts r
               WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id AND ` + confirmedServeSQL + `
               ORDER BY coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC LIMIT 1))`

// uninstalledRenewalLookback bounds how many of an identity's newest host renewal jobs are
// searched for a certificate that was signed and never installed. Jobs that ended before they
// reached the host may follow it in any number, and the certificate in service still ends.
const uninstalledRenewalLookback = 200

// UninstalledRenewal is an identity whose last host renewal ended before its
// host changed, although the new certificate was signed.
type UninstalledRenewal struct {
	Served Certificate // what the endpoint still serves
	Signed Certificate // the identity's active certificate, which no host has
}

// UninstalledRenewalForIdentity returns the certificate the identity's endpoint
// still serves and the one that replaced it in the inventory only. found is
// false when its newest host renewal did not end before its host changed, or no
// certificate was signed for the renewals that did.
func (s *Store) UninstalledRenewalForIdentity(ctx context.Context, tenantID, identityID string) (UninstalledRenewal, bool, error) {
	var out UninstalledRenewal
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		ended, err := unchangedHostRenewalsTx(ctx, tx, tenantID, identityID, 0)
		if err != nil {
			return err
		}
		if len(ended) == 0 {
			return pgx.ErrNoRows
		}
		legacySegments, refSegments := agentCSRJobsKeyArgs(tenantID, ended)
		if err := scanCertificate(tx.QueryRow(ctx,
			`SELECT `+certificateColumns+` FROM certificates
			  WHERE tenant_id = $1 AND status = 'active'
			    AND split_part(issuance_idempotency_key, ':', 1) = 'agentcsr'
			    AND (split_part(issuance_idempotency_key, ':', 2) = ANY($2::text[])
			      OR (split_part(issuance_idempotency_key, ':', 2) = 'v2'
			          AND split_part(issuance_idempotency_key, ':', 3) = ANY($3::text[])))
			  ORDER BY created_at DESC, id LIMIT 1`, tenantID, legacySegments, refSegments), &out.Signed); err != nil {
			return err
		}
		return scanCertificate(tx.QueryRow(ctx,
			`SELECT `+certificateColumns+` FROM certificates
			  WHERE tenant_id = $1 AND status = 'superseded'
			    AND fingerprint = (SELECT r.fingerprint FROM connector_delivery_receipts r
			      WHERE r.tenant_id = $1 AND r.identity_id = $2 AND `+confirmedServeSQL+`
			      ORDER BY coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC LIMIT 1)`,
			tenantID, identityID), &out.Served)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return UninstalledRenewal{}, false, nil
	}
	return out, err == nil, err
}

// unchangedHostRenewalsTx lists the identity's newest host renewal jobs, newest
// first, up to the first one that did not end before its host changed, and at
// most uninstalledRenewalLookback of them. A beforeJob above zero skips the jobs
// from that one on, so the job that is signing now does not end the walk.
func unchangedHostRenewalsTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, beforeJob int64) ([]int64, error) {
	rows, err := tx.Query(ctx,
		`SELECT id, (status = 'failed' AND COALESCE(last_error, '') = ANY($3::text[])) OR status = 'cancelled' FROM outbox
		  WHERE tenant_id = $1 AND destination = 'endpoint.renew'
		    AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2
		    AND ($5::bigint = 0 OR id < $5)
		  ORDER BY id DESC LIMIT $4`, tenantID, identityID,
		[]string{OutboxLastErrorHostKeyNotRetained, OutboxLastErrorHostSlotBusy, OutboxLastErrorHostCertificateExpired, OutboxLastErrorHostRefused},
		uninstalledRenewalLookback, beforeJob)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ended []int64
	for rows.Next() {
		var id int64
		var unchanged bool
		if err := rows.Scan(&id, &unchanged); err != nil {
			return nil, err
		}
		if !unchanged {
			break
		}
		ended = append(ended, id)
	}
	rows.Close()
	return ended, rows.Err()
}

// UnusedSignedCertificateIDs lists the identity's certificates that were signed for
// host renewal jobs older than beforeJob and never installed: the jobs ended before
// their host changed, the certificate is still active, and no receipt proves it was
// ever in service. The certificates in keep, such as the predecessor of the
// renewal that asks, are left out. The list is ordered, so the same history gives the
// same list.
func (s *Store) UnusedSignedCertificateIDs(ctx context.Context, tenantID, identityID string, beforeJob int64, keep []string) ([]string, error) {
	var ids []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		ended, err := unchangedHostRenewalsTx(ctx, tx, tenantID, identityID, beforeJob)
		if err != nil || len(ended) == 0 {
			return err
		}
		ids, err = unusedSignedCertificatesTx(ctx, tx, tenantID, ended, keep)
		return err
	})
	return ids, err
}

// UnusedSignedCertificateIDsOfClosedSite lists the same certificates for an identity
// that left service: no host may install anything for it any more, so every job counts,
// whatever state it ended in.
func (s *Store) UnusedSignedCertificateIDsOfClosedSite(ctx context.Context, tenantID, identityID string) ([]string, error) {
	var ids []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id FROM outbox
			  WHERE tenant_id = $1 AND destination = 'endpoint.renew'
			    AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2
			  ORDER BY id DESC LIMIT $3`, tenantID, identityID, uninstalledRenewalLookback)
		if err != nil {
			return err
		}
		jobs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil || len(jobs) == 0 {
			return err
		}
		ids, err = unusedSignedCertificatesTx(ctx, tx, tenantID, jobs, nil)
		return err
	})
	return ids, err
}

func unusedSignedCertificatesTx(ctx context.Context, tx pgx.Tx, tenantID string, jobs []int64, keep []string) ([]string, error) {
	legacySegments, refSegments := agentCSRJobsKeyArgs(tenantID, jobs)
	if keep == nil {
		keep = []string{}
	}
	rows, err := tx.Query(ctx,
		`SELECT c.id::text FROM certificates c
		  WHERE c.tenant_id = $1 AND c.status = 'active'
		    AND split_part(c.issuance_idempotency_key, ':', 1) = 'agentcsr'
		    AND (split_part(c.issuance_idempotency_key, ':', 2) = ANY($2::text[])
		      OR (split_part(c.issuance_idempotency_key, ':', 2) = 'v2'
		          AND split_part(c.issuance_idempotency_key, ':', 3) = ANY($3::text[])))
		    AND c.id::text <> ALL($4::text[])
		    AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts r
		      WHERE r.tenant_id = c.tenant_id AND r.fingerprint = c.fingerprint AND `+confirmedServeSQL+`)
		  ORDER BY c.created_at, c.id LIMIT $5`,
		tenantID, legacySegments, refSegments, keep, uninstalledRenewalLookback)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
