// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Supplemental readings belong to this application only. They are
// scheduled from the live review, never from a historical observation.
// The primary retains its existing endpoint ID for the inventory.
const applicationReadingPrefix = "application-backend/"

func IsApplicationReading(id string) bool {
	return strings.HasPrefix(id, applicationReadingPrefix)
}

// ReviewedDestination carries only the configured readback fields from a
// reviewed target revision. No connector configuration or key changes hands.
type ReviewedDestination struct {
	EndpointID, Address, Connector, ServerName, Fingerprint string
}

// ReviewedApplicationDestinations uses the last completed delivery on the
// identity's current route. Never take the expected leaf from what was seen
// on the wire. Read the route, the individually approved target revisions and
// the receipt in one snapshot. Prefer members with no reading or the oldest
// reading so a persistently broken listener cannot monopolize a batch.
func (s *Store) ReviewedApplicationDestinations(ctx context.Context, tenantID string) ([]ReviewedDestination, error) {
	var out []ReviewedDestination
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = reviewedDestinationsTx(ctx, tx, tenantID, "")
		return err
	})
	return out, err
}

// The scheduler and report admission must agree, even if a rollback
// completed without a local handshake. A host observation made after
// delivery wins. Superseded sweeps remain history and cannot raise alerts.
func reviewedDestinationsTx(ctx context.Context, tx pgx.Tx, tenantID, endpointID string) ([]ReviewedDestination, error) {
	var out []ReviewedDestination
	rows, err := tx.Query(ctx, `
			WITH reviewed AS (
				SELECT i.tenant_id, i.id, route.id AS primary_id, i.application_backend_review->'backends' AS members,
				       completed.fingerprint, completed.updated_at
				  FROM identities i
				  JOIN deployment_targets route ON route.tenant_id=i.tenant_id
				   AND route.id::text=i.attributes->>'deployment_target_id' AND route.enabled
				  JOIN LATERAL (
				        SELECT r.fingerprint, r.status, r.updated_at FROM connector_delivery_receipts r
				        LEFT JOIN outbox job ON job.tenant_id=r.tenant_id AND job.id=r.outbox_id
				         WHERE r.tenant_id=i.tenant_id AND r.identity_id=i.id
				           AND `+deliveryReceiptTargetID+`=route.id::text AND r.fingerprint<>''
				           AND ((r.destination IN ('connector.deploy','endpoint.renew') AND r.status IN ('delivered','verified'))
				             OR (r.destination='connector.rollback' AND r.status='rolled_back'))
				         ORDER BY r.updated_at DESC, r.id DESC LIMIT 1
				  ) completed ON true
				  JOIN certificates c ON c.tenant_id=i.tenant_id AND c.fingerprint=completed.fingerprint
				 WHERE i.tenant_id=$1 AND i.application_backend_review IS NOT NULL
				   AND i.status NOT IN ('retired','revoked')
				   AND (c.status='active' OR (completed.status='rolled_back' AND c.status='superseded'))
				   AND i.application_backend_review->'backends' @> jsonb_build_array(
				         jsonb_build_object('target_id', route.id::text, 'revision', route.revision_id))
			)
			SELECT reading.endpoint, btrim(d.config->>'verify_address'), d.type,
			       coalesce(d.config->>'verify_server_name',''), app.fingerprint
			  FROM reviewed app
			  CROSS JOIN LATERAL jsonb_array_elements(app.members) member
			  JOIN deployment_targets d ON d.tenant_id=app.tenant_id AND d.id=(member->>'target_id')::uuid
			   AND d.revision_id=member->>'revision' AND d.enabled
			  CROSS JOIN LATERAL (SELECT CASE WHEN app.primary_id=d.id THEN d.id::text
			                 ELSE $3::text || app.id::text || '/' || d.id::text END AS endpoint) reading
			  LEFT JOIN endpoint_verifications ev ON ev.tenant_id=app.tenant_id
			   AND ev.endpoint_id=reading.endpoint AND ev.vantage='relay'
			  LEFT JOIN endpoint_verifications host ON host.tenant_id=app.tenant_id
			   AND host.endpoint_id=d.id::text AND host.vantage='local'
			 WHERE app.tenant_id=$1 AND coalesce(btrim(d.config->>'verify_address'),'')<>''
			   AND ($4::text='' OR reading.endpoint=$4)
			   AND (host.endpoint_id IS NULL OR host.last_checked_at<app.updated_at
			     OR (host.expected_fingerprint=app.fingerprint AND host.address=btrim(d.config->>'verify_address')))
			   AND NOT EXISTS (
			     SELECT 1 FROM identities other WHERE other.tenant_id=app.tenant_id AND other.id<>app.id
			       AND other.status NOT IN ('retired','revoked')
			       AND (other.attributes->>'deployment_target_id'=d.id::text
			         OR other.application_backend_review->'backends' @> jsonb_build_array(
			              jsonb_build_object('target_id', d.id::text))))
			 ORDER BY ev.last_checked_at ASC NULLS FIRST, d.id
			 LIMIT $2`, tenantID, MaxApplicationBackends, applicationReadingPrefix, endpointID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d ReviewedDestination
		if err := rows.Scan(&d.EndpointID, &d.Address, &d.Connector, &d.ServerName, &d.Fingerprint); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
