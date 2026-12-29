// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// hostFirstIssuePrefix begins the idempotency key of the host job that makes and installs
// an identity's first certificate; the key of its accepted request follows.
const hostFirstIssuePrefix = "host-issue:issue:transition:"

// FailedHostInstall is a first installation that ended without a certificate at its
// destination: nothing more happens to it by itself.
type FailedHostInstall struct {
	// JobID is the failed host job, or 0 when a retry ended it and queued no new one.
	JobID int64
	// RequestKey is the key of the accepted issuance that the job carried out.
	RequestKey string
}

// FailedHostInstall reads the ended first installation of an identity, if it has one. A job
// that is still open, or waits for another try, is not one.
func (s *Store) FailedHostInstall(ctx context.Context, tenantID, identityID string) (FailedHostInstall, bool, error) {
	var out FailedHostInstall
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var key, status string
		err := tx.QueryRow(ctx, `SELECT o.id, o.idempotency_key, o.status FROM outbox o
			JOIN identities i ON i.tenant_id = o.tenant_id AND i.id = ($2::text)::uuid AND i.status = 'issued'
			WHERE o.tenant_id = $1 AND o.destination = 'endpoint.renew' AND starts_with(o.idempotency_key, $3)
			  AND CASE WHEN o.destination = 'endpoint.renew' THEN convert_from(o.payload, 'UTF8')::jsonb->>'identity_id' = $2 ELSE false END
			ORDER BY o.id DESC LIMIT 1`, tenantID, identityID, hostFirstIssuePrefix).Scan(&out.JobID, &key, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		rest := strings.TrimPrefix(key, hostFirstIssuePrefix)
		var ended bool
		out.RequestKey, _, ended = strings.Cut(rest, supersededKeyMark)
		switch {
		case status == "failed":
			found = true
		case ended:
			out.JobID, found = 0, true
		}
		return nil
	})
	return out, found, err
}

// supersededKeyMark ends the idempotency key of a host job that a retry replaced, so that
// the next job can take the key that names the accepted request.
const supersededKeyMark = ":superseded:"

// ApplyHostInstallRetryTx ends the failed host job of a first installation. It acts only on
// a job that is still failed, so a replay or a rebuild changes nothing.
func (s *Store) ApplyHostInstallRetryTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64, identityID string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE outbox
		SET status = $4, agent_recalled_at = COALESCE(agent_recalled_at, $8), last_error = $5,
		    worker_id = NULL, lease_until = NULL, idempotency_key = idempotency_key || $6 || id::text
		WHERE tenant_id = $1 AND id = $2 AND destination = 'endpoint.renew' AND status = 'failed'
		  AND starts_with(idempotency_key, $7)
		  AND CASE WHEN destination = 'endpoint.renew' THEN convert_from(payload, 'UTF8')::jsonb->>'identity_id' = $3 ELSE false END`,
		tenantID, jobID, identityID, OutboxStatusCancelled, OutboxLastErrorSupersededByRetry, supersededKeyMark, hostFirstIssuePrefix, at.UTC())
	return err
}
