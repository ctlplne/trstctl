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
}

// HostSaid is what a person can act on in the detail of a failed agent delivery:
// the first line that the host added, or else the phrase of its report.
func HostSaid(detail string) string {
	const unknown = "the agent's log on the host names the reason"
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
const refusedInstallationsSQL = `SELECT n.identity_id, n.name, n.target, n.detail, n.updated_at,
	  EXISTS (SELECT 1 FROM connector_delivery_receipts p
	           WHERE p.tenant_id = $1 AND p.identity_id = n.identity_id::uuid AND p.target = n.target
	             AND p.destination IN ('connector.deploy', 'endpoint.renew') AND p.status = ANY($3::text[]))
	FROM (SELECT DISTINCT ON (r.identity_id) r.identity_id::text AS identity_id, i.name, r.target, r.status, r.reason, r.detail, r.updated_at
	        FROM connector_delivery_receipts r
	        JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
	        LEFT JOIN outbox job ON job.tenant_id = r.tenant_id AND job.id = r.outbox_id
	        CROSS JOIN LATERAL (SELECT ` + deliveryReceiptTargetID + ` AS target_id) binding
	       WHERE r.tenant_id = $1 AND ($2::uuid[] IS NULL OR r.identity_id = ANY($2::uuid[]))
	         AND r.destination IN ('connector.deploy', 'endpoint.renew')
	         AND r.idempotency_key NOT LIKE '%:failed-attempt:%'
	         AND i.status NOT IN ('revoked', 'retired', 'handed_over')
	         AND (nullif(i.attributes->>'deployment_target_id', '') IS NULL OR i.attributes->>'deployment_target_id' = binding.target_id)
	       ORDER BY r.identity_id, coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC) n
	WHERE n.status = $4 AND n.reason = $5
	ORDER BY n.updated_at, n.identity_id
	LIMIT $6`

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
		rows, err := tx.Query(ctx, refusedInstallationsSQL, tenantID, ids,
			[]string{servedstatus.ConnectorDelivered, servedstatus.ConnectorVerified, servedstatus.ConnectorVerifyFailed},
			servedstatus.ConnectorFailed, AgentFailureReported, refusedInstallationsPage)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RefusedInstallation
			var detail string
			if err := rows.Scan(&r.IdentityID, &r.Name, &r.Destination, &detail, &r.At, &r.Renewal); err != nil {
				return err
			}
			r.Said = HostSaid(detail)
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
