// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// UnfinishedRenewal is an identity that has been renewing although no queued work is
// left that could end it: its renewal used up its attempts, or somebody discarded it.
type UnfinishedRenewal struct {
	TenantID   string
	IdentityID string
}

// UnfinishedRenewals lists identities that entered renewing before a time and have no
// ca.renew or endpoint.renew job left. Nothing else moves such an identity on: the
// scheduler starts no renewal for it, and its certificate would run out unannounced.
func (s *Store) UnfinishedRenewals(ctx context.Context, before time.Time, limit int) ([]UnfinishedRenewal, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader's lifecycle sweep finds renewals that ended without a result; it reads identifiers only and acts on each under its tenant's own RLS context (AN-1 exemption).
		`SELECT i.tenant_id::text, i.id::text
		   FROM identities i
		  WHERE i.status = 'renewing'
		    -- An ordered rollout takes as long as its destinations and its overlap.
		    AND NOT EXISTS (SELECT 1 FROM ordered_rollout_runs run
		      WHERE run.tenant_id = i.tenant_id AND run.identity_id = i.id AND run.ended_at IS NULL)
		    AND NOT EXISTS (SELECT 1 FROM outbox job
		      WHERE job.tenant_id = i.tenant_id AND job.status IN ('pending', 'processing')
		        AND CASE WHEN job.destination IN ('ca.renew', 'endpoint.renew')
		            THEN convert_from(job.payload, 'UTF8')::jsonb->>'identity_id' = i.id::text ELSE false END)
		    AND (SELECT max(t.occurred_at) FROM identity_transitions t
		          WHERE t.tenant_id = i.tenant_id AND t.identity_id = i.id) < $1
		  ORDER BY 1, 2
		  LIMIT $2`, before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (UnfinishedRenewal, error) {
		var out UnfinishedRenewal
		err := row.Scan(&out.TenantID, &out.IdentityID)
		return out, err
	})
}

// RenewingIdentities lists identities in the renewing state, across tenants, that
// come after the given one; the zero value begins the list.
func (s *Store) RenewingIdentities(ctx context.Context, after UnfinishedRenewal, limit int) ([]UnfinishedRenewal, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader's lifecycle sweep finds renewals under way; it reads identifiers only and acts on each under its tenant's own RLS context (AN-1 exemption).
		`SELECT tenant_id::text, id::text FROM identities
		  WHERE status = 'renewing' AND (tenant_id::text, id::text) > ($1, $2) ORDER BY 1, 2 LIMIT $3`,
		after.TenantID, after.IdentityID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnfinishedRenewal
	for rows.Next() {
		var renewal UnfinishedRenewal
		if err := rows.Scan(&renewal.TenantID, &renewal.IdentityID); err != nil {
			return nil, err
		}
		out = append(out, renewal)
	}
	return out, rows.Err()
}

// RenewalFailures is what stands against starting another renewal of an identity now.
type RenewalFailures struct {
	Count int       // renewals that failed since the identity was last deployed
	Last  time.Time // when the last of them did; zero when none did
	// HeldByCA is set while the identity's external CA holds a request for its name
	// until somebody there decides. Another renewal would only file a second request.
	HeldByCA bool
}

// RenewalFailuresForIdentity returns the failed renewals since the identity was deployed.
func (s *Store) RenewalFailuresForIdentity(ctx context.Context, tenantID, identityID string) (RenewalFailures, error) {
	var out RenewalFailures
	var last *time.Time
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*), max(f.occurred_at),
			        EXISTS (SELECT 1 FROM external_ca_held_issues h
			          JOIN identities i ON i.tenant_id = h.tenant_id
			         WHERE h.tenant_id = $1 AND h.status = 'held' AND i.id = $2
			           AND h.authority_id = i.attributes->>'issuing_authority_id' AND i.name = ANY(h.dns_names))
			   FROM identity_transitions f
			  WHERE f.tenant_id = $1 AND f.identity_id = $2 AND f.to_state = 'renewal_failed'
			    AND f.seq > coalesce((SELECT max(d.seq) FROM identity_transitions d
			          WHERE d.tenant_id = $1 AND d.identity_id = $2 AND d.to_state = 'deployed'), 0)`,
			tenantID, identityID).Scan(&out.Count, &last, &out.HeldByCA)
	})
	if last != nil {
		out.Last = *last
	}
	return out, err
}

// NextShortRenewalDue returns when the first managed certificate that lives for at most
// maxLife enters its last third, if that happens within the given time. A longer one can
// wait for the scheduler's next regular check.
func (s *Store) NextShortRenewalDue(ctx context.Context, now time.Time, within, maxLife time.Duration) (time.Time, bool, error) {
	var due *time.Time
	err := s.SystemPool().QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: the leader's scheduler asks for one point in time, when the next short-lived certificate of any tenant is due; no tenant, identity or certificate leaves the query (AN-1 exemption).
		`SELECT min(short.due)
		   FROM tenants t
		   CROSS JOIN LATERAL (
		     SELECT c.not_after - (c.not_after - c.not_before) / 3 AS due
		       FROM certificates c
		      WHERE c.tenant_id = t.tenant_id AND c.status = 'active'
		        AND c.not_after > $1 AND c.not_after <= $2
		        AND c.not_before IS NOT NULL AND c.not_after - c.not_before <= make_interval(secs => $3)
		        AND EXISTS (SELECT 1 FROM identities i
		          WHERE i.tenant_id = c.tenant_id AND i.kind = 'x509_certificate'
		            AND (i.status IN ('deployed', 'renewal_failed')
		              OR (i.status = 'issued' AND c.fingerprint = `+unconfirmedFingerprintSQL+`))
		            AND i.owner_id = c.owner_id AND i.name = ANY(c.sans))
		   ) short
		  WHERE short.due > $1 AND short.due <= $4`,
		now, now.Add(within+maxLife/3), maxLife.Seconds(), now.Add(within)).Scan(&due)
	if err != nil || due == nil {
		return time.Time{}, false, err
	}
	return *due, true, nil
}

// HostSignatures says when certificates were signed for an identity's host renewals.
type HostSignatures struct {
	// Times holds every signature since the identity was last deployed or within the window
	// before now, whichever reaches back further, oldest first.
	Times []time.Time
	// SinceDeployed counts those after the identity was last deployed.
	SinceDeployed int
}

// HostRenewalSignatures returns when a CA signed a certificate for a key that a host made
// for this identity, whether or not the host installed it.
func (s *Store) HostRenewalSignatures(ctx context.Context, tenantID, identityID string, now time.Time, window time.Duration) (HostSignatures, error) {
	var out HostSignatures
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`WITH last AS (SELECT COALESCE((SELECT max(d.occurred_at) FROM identity_transitions d
			                     WHERE d.tenant_id = $1 AND d.identity_id = $2 AND d.to_state = 'deployed'), 'epoch'::timestamptz) AS deployed)
			 SELECT c.created_at, c.created_at > last.deployed
			   FROM identities i CROSS JOIN last
			   JOIN certificates c ON c.tenant_id = i.tenant_id AND c.owner_id = i.owner_id AND i.name = ANY(c.sans)
			  WHERE i.tenant_id = $1 AND i.id = $2
			    AND split_part(c.issuance_idempotency_key, ':', 1) = 'agentcsr'
			    AND c.created_at > LEAST($3::timestamptz - make_interval(secs => $4), last.deployed)
			  ORDER BY c.created_at`, tenantID, identityID, now, window.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var at time.Time
			var since bool
			if err := rows.Scan(&at, &since); err != nil {
				return err
			}
			out.Times = append(out.Times, at)
			if since {
				out.SinceDeployed++
			}
		}
		return rows.Err()
	})
	return out, err
}
