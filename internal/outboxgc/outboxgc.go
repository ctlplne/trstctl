// SPDX-License-Identifier: BUSL-1.1

// Package outboxgc is the outbox retention sweep (SPINE-003): a system
// (cross-tenant) maintenance subsystem that bounds the outbox table so a
// high-volume fleet's one-row-per-external-effect growth cannot accumulate without
// limit. The outbox (AN-6) records every outbound call (upstream CA, connector,
// webhook, notification); on success the dispatcher marks the row delivered, but a
// delivered row is finished work and only needs to live for a short audit /
// observability window. Without a sweep those rows accumulated forever, so the
// table, its indexes, and every backup grew without bound and eventually required a
// manual cleanup/VACUUM.
//
// Like the idempotency-key GC (internal/idemgc) and the audit retention worker
// (internal/audit), this is a system maintenance task that operates across all
// tenants by design, so it runs on the connection pool directly rather than under a
// tenant's row-level-security context — it reclaims every tenant's eligible rows in
// one pass and reads no tenant data into the application. It therefore lives outside
// the repository layer (internal/store and the //trstctl:repository-marked
// orchestrator), whose AN-1 tenant-filter rule governs per-tenant data access, not
// deliberate system-wide retention.
//
// AN-6 (at-least-once delivery) is preserved: only rows whose status is already
// 'delivered' AND whose delivered_at is older than the window are reclaimed. Pending
// and failed rows (the dispatcher's work queue and the dead-letter trail) are never
// touched, so no undelivered effect is ever dropped and stuck/failed entries stay
// visible for operators.
package outboxgc

import (
	"context"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// DefaultRetention is how long a delivered outbox row is kept before the sweep
// reclaims it. A delivered row is finished work, kept only for a short audit /
// observability window, so a day comfortably covers operational inspection while
// keeping the table — and its backups — bounded for a high-volume fleet. The
// authoritative record of the effect lives in the event log and the receiver's
// idempotency ledger, not in the outbox row. It is the documented default; the
// control plane may override the window where the sweep is wired in.
const DefaultRetention = 24 * time.Hour

// Sweeper reclaims delivered outbox rows past the retention window. It holds the
// store so it can run the cross-tenant maintenance query on the pool (bypassing
// RLS, like the idempotency-key GC and the outbox dispatcher).
type Sweeper struct {
	store     *store.Store
	retention time.Duration
}

// New returns a Sweeper over s with the given retention window; a non-positive
// window uses DefaultRetention.
func New(s *store.Store, retention time.Duration) *Sweeper {
	if retention <= 0 {
		retention = DefaultRetention
	}
	return &Sweeper{store: s, retention: retention}
}

// Retention is the configured window.
func (w *Sweeper) Retention() time.Duration { return w.retention }

// Sweep deletes delivered outbox rows whose delivered_at is older than the
// retention window, returning how many rows it reclaimed (SPINE-003). The
// delivered_at partial index (migration 0020) makes the delete touch only the
// eligible tail, so reclamation stays cheap as the table grows. Pending and failed
// rows are never matched (status <> 'delivered'), so at-least-once delivery (AN-6)
// and the visibility of stuck/failed entries are preserved. An event-derived
// secret-sync row is reclaimed only when its exact terminal job proves one safe
// receiver choice. Missing jobs and multi-start commands remain durable FIFO
// barriers: deleting either would let a later value pass an old generation that
// may still write remotely. Migration-derived rows also remain because their
// negative order cannot be reconstructed from retained AN-2 history. It is safe to
// call concurrently and is idempotent: a second call right after reclaims nothing.
// Agent claims additionally require a verified terminal receipt for every issued
// attempt. A later successful attempt does not establish that an earlier remote
// executor stopped; keep that unresolved evidence even after the retention age.
func (w *Sweeper) Sweep(ctx context.Context) (int64, error) {
	cutoff := time.Now().UTC().Add(-w.retention)
	tag, err := w.store.SystemPool().Exec(ctx,
		`DELETE FROM outbox AS queued
		  WHERE queued.status = 'delivered'
		    AND queued.delivered_at IS NOT NULL
		    AND queued.delivered_at < $1
		    AND queued.expiry_due_at IS NULL
		    AND (queued.destination<>'notification.expiry_owner' OR NOT EXISTS (
		        SELECT 1 FROM notification_responses d
		        WHERE d.tenant_id=queued.tenant_id AND d.notice_key=queued.idempotency_key
		          AND (d.state='accepted' OR (d.state='changed' AND d.next_key='' AND EXISTS (
		               SELECT 1 FROM certificates live
		               WHERE live.tenant_id=d.tenant_id AND live.id=d.certificate_id
		                 AND live.status='active' AND live.not_after>CURRENT_TIMESTAMP
		          )))
		    ))
		    AND (queued.expiry_contact_checked_at IS NULL OR NOT EXISTS (
		        SELECT 1 FROM certificates c
		        WHERE c.tenant_id=queued.tenant_id AND c.id=queued.expiry_certificate_id
		          AND c.status='active' AND c.not_after>CURRENT_TIMESTAMP
		    ))
		    AND cardinality(queued.receiver_pending_ids) = 0
		    AND `+store.AgentAttemptsResolvedSQL("queued")+`
		    AND (
		        queued.destination <> 'endpoint.renew'
		        OR queued.idempotency_key NOT LIKE 'host-renew:renew:%'
		        OR EXISTS (
		            SELECT 1 FROM lifecycle_rotation_runs AS rotation
		             WHERE rotation.tenant_id = queued.tenant_id
		               AND queued.idempotency_key = 'host-renew:renew:' || rotation.idempotency_key
		               AND rotation.status IN ('succeeded', 'failed')
		        )
		    )
		    AND (
		        left(queued.destination, 12) <> 'secret.sync.'
		        OR (
		            queued.secret_sync_order_from_event
		            AND queued.secret_sync_target_order > 0
		            AND EXISTS (
		                SELECT 1
		                  FROM secret_sync_jobs AS terminal_job
		                 WHERE terminal_job.tenant_id = queued.tenant_id
		                   AND terminal_job.outbox_id = queued.id
		                   AND terminal_job.target_order = queued.secret_sync_target_order
		                   AND terminal_job.terminal_event_from_event
		                   AND (
		                       (terminal_job.status = 'delivered'
		                           AND queued.secret_sync_receiver_effect_state = 'effect_possible'
		                           AND queued.secret_sync_receiver_io_starts = 1)
		                       OR
		                       (terminal_job.status = 'failed'
		                           AND queued.secret_sync_receiver_effect_state = 'failure_authorized'
		                           AND queued.secret_sync_receiver_io_starts BETWEEN 0 AND 1
		                           AND queued.secret_sync_failure_detail = terminal_job.last_error
		                           AND queued.secret_sync_failure_attempts = terminal_job.attempts)
		                   )
		            )
		        )
		    )`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("outboxgc: sweep: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Count returns the total number of outbox rows across all tenants. It backs the
// bound check (a test asserts the table stays bounded under the retention sweep) and
// operational introspection; like Sweep it is a system operation on the pool.
func (w *Sweeper) Count(ctx context.Context) (int64, error) {
	var n int64
	if err := w.store.SystemPool().QueryRow(ctx, "SELECT count(*) FROM outbox").Scan(&n); err != nil {
		return 0, fmt.Errorf("outboxgc: count: %w", err)
	}
	return n, nil
}
