// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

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
	EndpointID  string `json:"endpoint_id"`
	Address     string `json:"address"`
	Connector   string `json:"connector,omitempty"`
	ServerName  string `json:"server_name,omitempty"`
	Fingerprint string `json:"fingerprint"`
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
	set, err := readDestinationsTx(ctx, tx, tenantID, endpointID, "")
	return set.Endpoints, err
}

// A scoped readback freezes what the operator reviewed and which delivery
// prompted this check. The ordinary periodic sweep uses just the endpoints.
// Never send the internal outbox row number or the connector configuration.
type applicationReadback struct {
	IdentityID     string                `json:"-"`
	TargetID       string                `json:"-"`
	ReviewID       string                `json:"-"`
	ReceiptID      string                `json:"-"`
	Endpoints      []ReviewedDestination `json:"endpoints"`
	reviewSequence uint64
	commandID      *int64
}

// Filter by identity before the limit. A tenant with many other applications
// must not displace this review. Keep scoped batches in stable target order.
func readDestinationsTx(ctx context.Context, tx pgx.Tx, tenantID, endpointID, identityID string) (applicationReadback, error) {
	out := applicationReadback{IdentityID: identityID}
	rows, err := tx.Query(ctx, `
			WITH reviewed AS (
				SELECT i.tenant_id, i.id, route.id AS primary_id, i.application_backend_review->'backends' AS members,
				       completed.fingerprint, completed.updated_at, completed.id AS receipt_id, completed.outbox_id,
				       i.application_backend_review->>'review_id' AS review_id, i.application_backend_sequence
				  FROM identities i
				  JOIN deployment_targets route ON route.tenant_id=i.tenant_id
				   AND route.id::text=i.attributes->>'deployment_target_id' AND route.enabled
				  JOIN LATERAL (
				        SELECT r.fingerprint, r.status, r.updated_at, r.id, r.outbox_id FROM connector_delivery_receipts r
				        LEFT JOIN outbox job ON job.tenant_id=r.tenant_id AND job.id=r.outbox_id
				         WHERE r.tenant_id=i.tenant_id AND r.identity_id=i.id
				           AND `+deliveryReceiptTargetID+`=route.id::text AND r.fingerprint<>''
				           AND ((r.destination IN ('connector.deploy','endpoint.renew') AND r.status IN ('delivered','verified'))
				             OR (r.destination='connector.rollback' AND r.status='rolled_back'))
				         ORDER BY r.updated_at DESC, r.id DESC LIMIT 1
				  ) completed ON true
				  JOIN certificates c ON c.tenant_id=i.tenant_id AND c.fingerprint=completed.fingerprint
				 WHERE i.tenant_id=$1 AND i.application_backend_review IS NOT NULL
				   AND ($5::text='' OR i.id=nullif($5::text,'')::uuid)
				   AND i.status NOT IN ('retired','revoked')
				   AND (c.status='active' OR (completed.status='rolled_back' AND c.status='superseded'))
				   AND i.application_backend_review->'backends' @> jsonb_build_array(
				         jsonb_build_object('target_id', route.id::text, 'revision', route.revision_id))
			)
			SELECT reading.endpoint, btrim(d.config->>'verify_address'), d.type,
			       coalesce(d.config->>'verify_server_name',''), app.fingerprint,
			       app.primary_id::text, app.review_id, app.application_backend_sequence, app.receipt_id::text, app.outbox_id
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
			 ORDER BY CASE WHEN $5::text='' THEN ev.last_checked_at END ASC NULLS FIRST, d.id
			 LIMIT $2`, tenantID, MaxApplicationBackends, applicationReadingPrefix, endpointID, identityID)
	if err != nil {
		return applicationReadback{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var d ReviewedDestination
		if err := rows.Scan(&d.EndpointID, &d.Address, &d.Connector, &d.ServerName, &d.Fingerprint,
			&out.TargetID, &out.ReviewID, &out.reviewSequence, &out.ReceiptID, &out.commandID); err != nil {
			return applicationReadback{}, err
		}
		out.Endpoints = append(out.Endpoints, d)
	}
	return out, rows.Err()
}

const (
	applicationReadbackPrefix = "application-readback:"
	applicationReadbackBatch  = 50
)

// The receipt projection already holds the canonical (tenant, command) row
// lock. The delivery ID from that row survives a retry with a new receipt UUID.
// A verification receipt without a command is evidence, not a new deployment.
func queueDeliveryReadbackTx(ctx context.Context, tx pgx.Tx, r ConnectorDeliveryReceipt) error {
	if r.OutboxID == nil || r.IdentityID == nil || *r.IdentityID == "" || r.BoundTargetID == "" || r.Fingerprint == "" || r.EventSequence == 0 || effectsAlreadyQueued(ctx) {
		return nil
	}
	deployed := (r.Destination == "connector.deploy" || r.Destination == "endpoint.renew") && (r.Status == "delivered" || r.Status == "verified")
	restored := r.Destination == "connector.rollback" && r.Status == "rolled_back"
	if !deployed && !restored {
		return nil
	}
	set, err := readDestinationsTx(ctx, tx, r.TenantID, "", *r.IdentityID)
	if err != nil {
		return err
	}
	if len(set.Endpoints) == 0 || set.commandID == nil || *set.commandID != *r.OutboxID ||
		set.TargetID != r.BoundTargetID || set.reviewSequence >= r.EventSequence || set.Endpoints[0].Fingerprint != r.Fingerprint {
		return nil
	}
	return set.enqueueTx(ctx, tx, r.TenantID, r.UpdatedAt)
}

// Record both deadlines. The worker and the network relay claim independently.
// Signed observations use whole seconds. Leave one full second after the
// receipt so an immediate relay poll cannot produce a pre-delivery timestamp.
func (set applicationReadback) enqueueTx(ctx context.Context, tx pgx.Tx, tenantID string, at time.Time) error {
	// Keep the relay protocol unchanged. The control plane owns the
	// reviewed scope in its lane and the receipt plus page in the key.
	// Identity, target and receipt are UUIDs. Review IDs can contain colons.
	lane := applicationReadbackPrefix + set.IdentityID + ":" + set.TargetID + ":" + set.ReviewID
	due := at.UTC().Truncate(time.Second).Add(2 * time.Second)
	for start := 0; start < len(set.Endpoints); start += applicationReadbackBatch {
		batch := set
		batch.Endpoints = set.Endpoints[start:min(start+applicationReadbackBatch, len(set.Endpoints))]
		payload, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		key := applicationReadbackPrefix + set.ReceiptID + ":" + strconv.Itoa(start/applicationReadbackBatch)
		_, err = tx.Exec(ctx, `INSERT INTO outbox
		       (tenant_id, destination, effect_lane, idempotency_key, payload, required_agent_role, next_attempt_at, agent_next_attempt_at)
		 SELECT $1, 'endpoint.verify', $2, $3, $4, 'network', $5, $5
		  WHERE NOT EXISTS (SELECT 1 FROM outbox WHERE tenant_id=$1 AND idempotency_key=$3)`,
			tenantID, lane, key, payload, due)
		if err != nil {
			return fmt.Errorf("queue application readback: %w", err)
		}
	}
	return nil
}

// A relay may return hours later, or a lease may expire during a restart.
// Check the live review again before handing out any addresses. Do not
// silently drop a member or follow a replacement route in the old request.
func admitApplicationReadbackTx(ctx context.Context, tx pgx.Tx, job AgentJob, lane string, now time.Time) (bool, error) {
	if job.Destination != "endpoint.verify" || !strings.HasPrefix(job.IdempotencyKey, applicationReadbackPrefix) {
		return true, nil
	}
	var queued applicationReadback
	if err := json.Unmarshal(job.Payload, &queued); err != nil {
		return false, err
	}
	scope := strings.SplitN(strings.TrimPrefix(lane, applicationReadbackPrefix), ":", 3)
	receipt, page, _ := strings.Cut(strings.TrimPrefix(job.IdempotencyKey, applicationReadbackPrefix), ":")
	n, err := strconv.Atoi(page)
	if !strings.HasPrefix(lane, applicationReadbackPrefix) || len(scope) != 3 || !isUUIDText(scope[0]) || !isUUIDText(scope[1]) || scope[2] == "" ||
		!isUUIDText(receipt) || err != nil || n < 0 || n >= (MaxApplicationBackends+applicationReadbackBatch-1)/applicationReadbackBatch ||
		len(queued.Endpoints) == 0 || len(queued.Endpoints) > applicationReadbackBatch {
		return false, fmt.Errorf("incomplete application readback")
	}
	queued.IdentityID, queued.TargetID, queued.ReviewID, queued.ReceiptID = scope[0], scope[1], scope[2], receipt
	live, err := readDestinationsTx(ctx, tx, job.TenantID, "", queued.IdentityID)
	if err != nil {
		return false, err
	}
	same, err := sameReadbackDeliveryTx(ctx, tx, job.TenantID, queued, live)
	if err != nil {
		return false, err
	}
	start := n * applicationReadbackBatch
	if same && start < len(live.Endpoints) && slices.Equal(queued.Endpoints, live.Endpoints[start:min(start+applicationReadbackBatch, len(live.Endpoints))]) {
		return true, nil
	}
	_, err = tx.Exec(ctx, `UPDATE outbox SET status='cancelled',last_error='application_review_superseded',
	       agent_recalled_at=$3, claimed_by_agent_id=NULL, claim_expires_at=NULL
	 WHERE tenant_id=$1 AND id=$2 AND status='pending' AND destination='endpoint.verify'`, job.TenantID, job.ID, now)
	return false, err
}

// A connector can publish two facts for one command, the delivery and
// its local verification. Only the delivery references the outbox job.
// A different delivery of the same leaf must still invalidate the request.
func sameReadbackDeliveryTx(ctx context.Context, tx pgx.Tx, tenantID string, queued, live applicationReadback) (bool, error) {
	if live.ReviewID != queued.ReviewID || live.TargetID != queued.TargetID {
		return false, nil
	}
	if live.ReceiptID == queued.ReceiptID {
		return true, nil
	}
	if live.commandID != nil {
		return false, nil
	}
	var paired bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
        SELECT 1 FROM connector_delivery_receipts d
          JOIN connector_delivery_receipts v ON v.tenant_id=d.tenant_id AND v.identity_id=d.identity_id
           AND v.bound_target_id=d.bound_target_id AND v.command_queued_at=d.command_queued_at
           AND v.destination=d.destination AND v.fingerprint=d.fingerprint
           AND v.idempotency_key=d.idempotency_key || ':verified'
         WHERE d.tenant_id=$1 AND d.id=$2 AND v.id=$3 AND d.identity_id=$4 AND d.bound_target_id=$5
           AND d.destination='connector.deploy' AND d.outbox_id IS NOT NULL AND d.status='delivered'
           AND d.idempotency_key<>'' AND v.outbox_id IS NULL AND v.status='verified')`,
		tenantID, queued.ReceiptID, live.ReceiptID, queued.IdentityID, queued.TargetID).Scan(&paired)
	return paired, err
}
