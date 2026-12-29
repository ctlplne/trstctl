// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/servedstatus"
)

// RefusedInstallation is an identity whose newest delivery to its destination an
// agent reported as failed: the new certificate is not there.
type RefusedInstallation struct {
	IdentityID, Name, Destination string
	// Renewal says that an earlier certificate of the identity was installed
	// there and stays; false means that nothing has been installed yet.
	Renewal bool
	// Said is what the host said.
	Said string
	At   time.Time
	// NextAttempt is when a job that is still open is tried again by itself; zero when the
	// work has ended.
	NextAttempt time.Time
	// Ended says that nothing more happens by itself: a person has to ask for another try.
	Ended bool
	// Question says that the host holds the key of the certificate on the destination and
	// only nobody vouches for it: a person can say that it is theirs.
	Question bool
	// NotSigned says that the host is not the cause: the control plane gave it no
	// certificate. Said is then the control plane's account, and UnavailableCA names the
	// outside CA whose outage it was.
	NotSigned     bool
	UnavailableCA string
}

// HostSaid is what a person can act on in the detail of a failed agent delivery:
// the first line that the host added, or else the phrase of its report.
func HostSaid(detail string) string {
	const unknown = transport.AgentLog + " names the reason"
	_, reported, found := strings.Cut(detail, "; delivery is not confirmed: ")
	if !found || strings.HasPrefix(reported, "withheld:") {
		return unknown
	}
	phrase, lines := transport.SplitHostDetail(reported)
	if len(lines) > 0 {
		return strings.TrimRight(lines[0], ".")
	}
	return strings.TrimRight(phrase, ".")
}

// refusedInstallationsSQL takes the newest delivery of each identity to its bound
// destination and keeps those that failed on the agent. A later queued or
// delivered attempt replaces the failure, so the answer is about now.
func refusedInstallationsSQL(scope string) string {
	return `SELECT n.identity_id, n.name, n.target, n.detail, n.updated_at, n.job_status, n.next_attempt, n.job_id,
	  EXISTS (SELECT 1 FROM connector_delivery_receipts p
	           WHERE p.tenant_id = n.tenant_id AND p.identity_id = n.identity_id::uuid AND p.target = n.target
	             AND p.destination IN ('connector.deploy', 'endpoint.renew') AND p.status = ANY($3::text[]))
	FROM (SELECT DISTINCT ON (r.tenant_id, r.identity_id) r.tenant_id, r.identity_id::text AS identity_id, i.name, r.target, r.status, r.reason, r.detail, r.updated_at,
	             coalesce(job.status, '') AS job_status, coalesce(r.outbox_id, 0) AS job_id, job.agent_next_attempt_at AS next_attempt, coalesce(job.last_error, '') AS job_error
	        FROM connector_delivery_receipts r
	        JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
	        LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
	        CROSS JOIN LATERAL (SELECT ` + deliveryReceiptTargetID + ` AS target_id) binding
	       WHERE ` + scope + ` AND ($2::uuid[] IS NULL OR r.identity_id = ANY($2::uuid[]))
	         AND r.destination IN ('connector.deploy', 'endpoint.renew')
	         AND r.idempotency_key NOT LIKE '%:failed-attempt:%'
	         AND i.status NOT IN ('revoked', 'retired', 'handed_over')
	         AND (nullif(i.attributes->>'deployment_target_id', '') IS NULL OR i.attributes->>'deployment_target_id' = binding.target_id)
	       ORDER BY r.tenant_id, r.identity_id, coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC) n
	WHERE n.status = $4 AND n.reason = $5 AND n.job_error <> $7
	ORDER BY n.updated_at, n.identity_id
	LIMIT $6`
}

// refusedInstallationsPage bounds one read.
const refusedInstallationsPage = 500

// RefusedInstallations reads the identities whose certificate an agent could not
// install, the longest waiting first. A nil ids reads all of them, up to a page.
func (s *Store) RefusedInstallations(ctx context.Context, tenantID string, ids []string) ([]RefusedInstallation, error) {
	if ids != nil && len(ids) == 0 {
		return nil, nil
	}
	var out []RefusedInstallation
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, refusedInstallationsSQL("r.tenant_id = $1"), tenantID, ids,
			[]string{servedstatus.ConnectorDelivered, servedstatus.ConnectorVerified, servedstatus.ConnectorVerifyFailed},
			servedstatus.ConnectorFailed, AgentFailureReported, refusedInstallationsPage, OutboxLastErrorSupersededByRetry)
		if err != nil {
			return err
		}
		defer rows.Close()
		var jobs []int64
		for rows.Next() {
			var r RefusedInstallation
			var detail, job string
			var next *time.Time
			var jobID int64
			if err := rows.Scan(&r.IdentityID, &r.Name, &r.Destination, &detail, &r.At, &job, &next, &jobID, &r.Renewal); err != nil {
				return err
			}
			r.Said = HostSaid(detail)
			r.Question = strings.HasPrefix(r.Said, transport.HeldKeyUnvouchedReason)
			// A job that waits for another try is pending; any other state has ended.
			if r.Ended = job != "pending" && job != "processing"; !r.Ended && next != nil {
				r.NextAttempt = *next
			}
			out, jobs = append(out, r), append(jobs, jobID)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		return sayNotSignedTx(ctx, tx, tenantID, jobs, out)
	})
	return out, err
}

// sayNotSignedTx replaces what a host said, where it only said that no certificate came,
// with why the control plane had none to give it.
func sayNotSignedTx(ctx context.Context, tx pgx.Tx, tenantID string, jobs []int64, refused []RefusedInstallation) error {
	for i := range refused {
		if !notSignedPhrase(refused[i].Said) {
			continue
		}
		cause, authority, err := hostRenewalFailureCauseTx(ctx, tx, tenantID, jobs[i])
		if err != nil {
			return err
		}
		if authority == "" {
			timeline, err := renewalTimelineTx(ctx, tx, tenantID, jobs[i], "A repair", false, time.Now())
			if err != nil {
				return err
			}
			cause += timeline
		}
		refused[i].NotSigned, refused[i].UnavailableCA = true, authority
		refused[i].Said = strings.TrimRight(cause, ".")
	}
	return nil
}

// countFailedInstallations counts the installations of RefusedInstallations over every
// organization, for the monitoring gauge.
func (s *Store) countFailedInstallations(ctx context.Context) (int64, error) {
	var count int64
	err := s.SystemPool().QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: one platform-wide count for monitoring; no tenant, identity or certificate leaves the query
		`SELECT count(*) FROM (`+refusedInstallationsSQL("$1::uuid IS NULL")+`) failed`,
		nil, nil, []string{servedstatus.ConnectorDelivered, servedstatus.ConnectorVerified, servedstatus.ConnectorVerifyFailed},
		servedstatus.ConnectorFailed, AgentFailureReported, 1<<30, OutboxLastErrorSupersededByRetry).Scan(&count)
	return count, err
}
