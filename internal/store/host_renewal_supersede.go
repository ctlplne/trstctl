// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
)

// OutboxLastErrorSupersededByRetry is the closed last_error class of a host
// renewal job, and of the certificate authority request it left waiting, that
// a renewal retry ended (A36 heal).
const OutboxLastErrorSupersededByRetry = "superseded_by_retry"

// The closed last_error classes of a host renewal job that ended before it
// changed anything on its host, so the host still serves what it served.
const (
	OutboxLastErrorHostKeyNotRetained     = "host_key_not_retained"
	OutboxLastErrorHostSlotBusy           = "host_slot_busy"
	OutboxLastErrorHostCertificateExpired = "host_certificate_expired"
	// OutboxLastErrorHostRefused is a job the host refused for a reason that no repetition
	// repairs: a path outside the allowed roots, or no profile for file deploys.
	OutboxLastErrorHostRefused = "host_refused"
)

// HostRefusalAdvice says what to change after a host refused a renewal for a reason that no
// repetition repairs, or "" for any other text.
func HostRefusalAdvice(text string) string { return transport.HostRefusalAdvice(text) }

// unattendedHostRenewalRestarts is how many renewals the scheduler may start in
// a row for an identity whose last ones all ended before they changed the host.
// One new job normally clears each cause; a host that keeps refusing them needs
// a person.
const unattendedHostRenewalRestarts = 3

// failedHostRenewalSQL holds for a host renewal job that already failed and that no agent holds
// at now, the SQL of a time.
func failedHostRenewalSQL(now string) string {
	return `(status = 'pending' AND delivered_at IS NULL AND claim_completed_at IS NULL
		    AND attempts >= 1 AND (claimed_by_agent_id IS NULL OR claim_expires_at <= ` + now + `))`
}

// SupersedeFailedHostRenewalTx ends, for a renewal retry, the identity's host
// renewal jobs that already failed and that no agent holds right now. Each is
// cancelled and recalled, so its claim, signing and result are refused from
// here on, and a certificate authority request it left waiting is withdrawn
// before it can mint a certificate nobody will install. The next job for the
// target says it has ended, which is the authority its agent needs to wipe the
// ended job's unsigned key. A job an agent is working on, and one never
// attempted, is left alone: the retry then waits for it. The caller holds the
// identity row lock. It returns the ended job IDs.
func (s *Store) SupersedeFailedHostRenewalTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, at time.Time) ([]int64, error) {
	at = at.UTC()
	rows, err := tx.Query(ctx,
		`SELECT id FROM outbox
		  WHERE tenant_id = $1 AND destination = 'endpoint.renew'
		    AND `+failedHostRenewalSQL("$3")+`
		    AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2
		  ORDER BY id
		    FOR UPDATE`, tenantID, identityID, at)
	if err != nil {
		return nil, err
	}
	var ended []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ended = append(ended, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ended) == 0 {
		return nil, err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE outbox
		    SET status = $3,
		        agent_recalled_at = COALESCE(agent_recalled_at, $4),
		        last_error = $5,
		        worker_id = NULL,
		        lease_until = NULL
		  WHERE tenant_id = $1 AND id = ANY($2::bigint[])
		    AND status = 'pending' AND delivered_at IS NULL AND claim_completed_at IS NULL`,
		tenantID, ended, OutboxStatusCancelled, at, OutboxLastErrorSupersededByRetry); err != nil {
		return nil, err
	}
	// The signing request of an agent CSR is keyed agentcsr:<job>:...; one
	// still waiting for a worker is withdrawn. One a worker holds is left to
	// finish: it may already be at the certificate authority.
	jobs, jobRefs := agentCSRJobsKeyArgs(tenantID, ended)
	if _, err := tx.Exec(ctx,
		`UPDATE outbox
		    SET status = $3, last_error = $4, worker_id = NULL, lease_until = NULL
		  WHERE tenant_id = $1 AND destination = 'external-ca.issue'
		    AND status = 'pending' AND delivered_at IS NULL
		    AND split_part(idempotency_key, ':', 1) = 'agentcsr'
		    AND (split_part(idempotency_key, ':', 2) = ANY($2::text[])
		      OR (split_part(idempotency_key, ':', 2) = 'v2'
		          AND split_part(idempotency_key, ':', 3) = ANY($5::text[])))`,
		tenantID, jobs, OutboxStatusCancelled, OutboxLastErrorSupersededByRetry, jobRefs); err != nil {
		return nil, err
	}
	return ended, nil
}

// HostRenewalRetiredJobsTx lists the host renewal jobs for the target whose
// identity has left service (revoked or retired) and that are no longer open,
// newest first, at most HostRenewalEndedJobsLimit. Their agent may wipe a
// pending record one of them left even when its certificate was signed: that
// certificate belongs to an identity no destination may serve again.
func (s *Store) HostRenewalRetiredJobsTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string) ([]int64, error) {
	rows, err := tx.Query(ctx,
		`SELECT o.id FROM outbox o
		   JOIN identities i ON i.tenant_id = o.tenant_id
		    AND i.id::text = convert_from(o.payload, 'UTF8')::jsonb ->> 'identity_id'
		  WHERE o.tenant_id = $1 AND o.destination = 'endpoint.renew'
		    AND convert_from(o.payload, 'UTF8')::jsonb ->> 'target_id' = $2
		    AND o.status IN ('delivered', 'failed', 'cancelled')
		    AND i.status IN ('revoked', 'retired')
		  ORDER BY o.id DESC LIMIT $3`,
		tenantID, targetID, HostRenewalEndedJobsLimit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// HostRenewalEndedJobsLimit bounds the ended jobs one renewal job names.
const HostRenewalEndedJobsLimit = 256

// HostRenewalEndedJobsTx lists the host renewal jobs for the target that have
// ended (completed, failed or cancelled) and are older than the oldest job
// still pending or processing, newest first, at most
// HostRenewalEndedJobsLimit. It stops below the oldest open job, so a key an
// open job holds is never released. A new job carries the list so its agent
// may wipe a key one of those jobs left unsigned, including a target stuck
// behind an older job before this check existed.
func (s *Store) HostRenewalEndedJobsTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string) ([]int64, error) {
	rows, err := tx.Query(ctx,
		`WITH target_jobs AS (
		   SELECT id, status FROM outbox
		    WHERE tenant_id = $1 AND destination = 'endpoint.renew'
		      AND convert_from(payload, 'UTF8')::jsonb ->> 'target_id' = $2)
		 SELECT id FROM target_jobs
		  WHERE status IN ('delivered', 'failed', 'cancelled')
		    AND id < COALESCE((SELECT MIN(id) FROM target_jobs WHERE status IN ('pending', 'processing')), 9223372036854775807)
		  ORDER BY id DESC LIMIT $3`,
		tenantID, targetID, HostRenewalEndedJobsLimit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}
