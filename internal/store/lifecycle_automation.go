// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// LifecycleAutomationInventory is the bounded, public-metadata-only read model
// behind the lifecycle automation plan. The issuance key remains server-internal:
// it proves a first issuance receipt for the same scheduler decision and is never
// serialized to the console. Certificate DER and outbox payloads are excluded.
type LifecycleAutomationInventory struct {
	IdentityID                string
	IdentityName              string
	IdentityStatus            string
	OwnerID                   string
	OwnerName                 string
	CertificateID             string
	CertificateStart          *time.Time
	CertificateEnd            *time.Time
	CertificateValidityAnchor *time.Time
	CertificateCreatedAt      time.Time
	CertificateIssuanceKey    string
	CertificateFingerprint    string
	CertificateExternalCAID   string
	// CertificateStatus is "revoked" when the endpoint still serves a certificate that
	// was revoked, for RevocationReason; its replacement is due at once.
	CertificateStatus string
	RevocationReason  string
	LatestRunID       string
	LatestRunStatus   string
	RollbackRef       string
	PendingRenewal    bool
	// Attributes are the identity's own; an operator's rollback hold is one of them.
	Attributes json.RawMessage
	// Monitored and RenewalFailed count the tenant's whole inventory, of which a page
	// holds the first rows. They are the same in each row.
	Monitored     int
	RenewalFailed int
	// DeliveryUnverified means an identity has an issued certificate and a
	// failed connector delivery for it, but no successful served-certificate
	// receipt. The plan may show this row; the scheduler must not renew it.
	DeliveryUnverified bool
	TargetID           string
	PredecessorID      string
	// DeployedStatus is the status of the receipt that selected the served
	// certificate: verified (read back from the endpoint), delivered,
	// rolled_back, or empty when an identity with no delivery history matched
	// by owner and SAN.
	DeployedStatus string
}

// LifecycleAutomationOutboxSummary reports only aggregate command state for the
// lifecycle destinations. No outbox payload crosses this read boundary.
type LifecycleAutomationOutboxSummary struct {
	Pending    int
	Processing int
	Failed     int
}

// ListLifecycleAutomationInventory returns at most limit renewable X.509
// identities and their newest immutable rotation evidence for one tenant. Every
// table reference is explicitly tenant-bound in addition to RLS (AN-1).
// Certificate selection matches LatestDeployedCertificateFingerprintForIdentity:
// prefer exact successful delivery or restore evidence, with owner/SAN fallback only for
// legacy identities that have no such receipt. The bounded list stays one query.
func (s *Store) ListLifecycleAutomationInventory(ctx context.Context, tenantID string, limit int) ([]LifecycleAutomationInventory, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	return s.listLifecycleAutomationInventory(ctx, tenantID, "", automationInventoryByExpirySQL, limit)
}

const automationInventoryByExpirySQL = ` ORDER BY cert.not_after ASC NULLS LAST, i.id LIMIT $2`

// LifecycleAutomationInventoryForIdentity returns the inventory's row of one identity,
// wherever it stands in the order. It is empty for an identity that is not renewable.
func (s *Store) LifecycleAutomationInventoryForIdentity(ctx context.Context, tenantID, identityID string) ([]LifecycleAutomationInventory, error) {
	return s.listLifecycleAutomationInventory(ctx, tenantID,
		` AND c.owner_id = (SELECT owner_id FROM identities WHERE tenant_id = $1 AND id = $2::uuid)`, ` AND i.id = $2::uuid`, identityID)
}

// LifecycleAutomationInventoryAfter returns the inventory in the order of the identities'
// IDs, at most limit rows, from the first identity behind afterID. An empty afterID starts
// at the beginning.
func (s *Store) LifecycleAutomationInventoryAfter(ctx context.Context, tenantID, afterID string, limit int) ([]LifecycleAutomationInventory, error) {
	if afterID == "" {
		afterID = "00000000-0000-0000-0000-000000000000"
	}
	return s.listLifecycleAutomationInventory(ctx, tenantID, "", ` AND i.id > $2::uuid ORDER BY i.id LIMIT $3`, afterID, limit)
}

// LifecycleAutomationReportLimit bounds the inventory a report reads in one
// pass: the validity-readiness report needs every renewable identity, not the
// automation plan's first page.
const LifecycleAutomationReportLimit = 5000

// ListLifecycleAutomationInventoryForReport is ListLifecycleAutomationInventory
// for reports, bounded by LifecycleAutomationReportLimit instead of a page.
func (s *Store) ListLifecycleAutomationInventoryForReport(ctx context.Context, tenantID string) ([]LifecycleAutomationInventory, error) {
	return s.listLifecycleAutomationInventory(ctx, tenantID, "", automationInventoryByExpirySQL, LifecycleAutomationReportLimit)
}

// automationInventoryNamedSQL and automationInventorySQL are the inventory's statement. A
// condition on c fits between them. A condition on i, the order and the limit fit after
// the second. $1 is the tenant.
const automationInventoryNamedSQL = `WITH named AS MATERIALIZED (
  SELECT DISTINCT ON (c.owner_id, san) c.owner_id, san, c.fingerprint
    FROM certificates AS c CROSS JOIN LATERAL unnest(c.sans) AS san
   WHERE c.tenant_id = $1 AND c.status = 'active' AND (c.source = 'issued' OR c.issuance_idempotency_key <> '')
     AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'`

const automationInventorySQL = `
   ORDER BY c.owner_id, san, c.not_after DESC NULLS LAST, c.created_at DESC, c.id
), renewing AS MATERIALIZED (
  SELECT CASE WHEN job.destination IN ('ca.renew', 'endpoint.renew')
         THEN convert_from(job.payload, 'UTF8')::jsonb->>'identity_id' END AS identity_id
    FROM outbox AS job
   WHERE job.tenant_id = $1 AND job.status IN ('pending', 'processing') AND job.destination IN ('ca.renew', 'endpoint.renew')
)
SELECT i.id::text, i.name, i.status, i.owner_id::text, o.name,
       cert.id::text, cert.not_before, cert.not_after, cert.validity_anchor,
       cert.created_at, cert.issuance_idempotency_key,
       cert.fingerprint, cert.issuing_external_ca_id, cert.status, coalesce(cert.revocation_reason, ''),
       coalesce(run.id::text, ''), coalesce(run.status, ''), coalesce(run.rollback_ref, ''),
       coalesce(i.attributes->>'deployment_target_id', ''),
       coalesce(i.attributes->>'endpoint_replaces_identity_id', ''),
       unverified.fingerprint IS NOT NULL,
       i.id::text IN (SELECT renewing.identity_id FROM renewing WHERE renewing.identity_id IS NOT NULL),
       coalesce(deployed.status, ''), i.attributes,
       count(*) OVER (), count(*) FILTER (WHERE i.status = 'renewal_failed') OVER ()
  FROM identities AS i
  JOIN owners AS o
    ON o.tenant_id = $1 AND o.tenant_id = i.tenant_id AND o.id = i.owner_id
  LEFT JOIN LATERAL (
       SELECT receipt.fingerprint, receipt.updated_at, receipt.status,
              coalesce(receipt.latest_event_sequence, 0) AS sequence
         FROM connector_delivery_receipts receipt
         JOIN certificates served
           ON served.tenant_id = $1 AND served.tenant_id = receipt.tenant_id
          AND served.fingerprint = receipt.fingerprint
          AND (served.source = 'issued' OR served.issuance_idempotency_key <> '')
        WHERE receipt.tenant_id = $1 AND receipt.tenant_id = i.tenant_id
          AND receipt.identity_id = i.id
          AND ((receipt.destination = 'connector.deploy' AND receipt.status IN ('delivered', 'verified')
            -- A revoked certificate stays the one to replace; see replacedWhenRevokedSQL.
            AND (served.status = 'active' OR (served.status = 'revoked'
              AND coalesce(served.revocation_reason, '') NOT IN ('cessationOfOperation', 'certificateHold')))
            AND receipt.reason <> 'agent_delivered_verification_failed'
            AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts failed
              WHERE failed.tenant_id = $1 AND failed.tenant_id = receipt.tenant_id
                AND failed.identity_id = receipt.identity_id
                AND failed.destination = 'connector.deploy' AND failed.status = 'verify_failed'
                AND failed.idempotency_key = receipt.idempotency_key || ':verified'))
            OR (receipt.destination = 'connector.rollback' AND receipt.status = 'rolled_back' AND served.status IN ('active', 'superseded')))
        ORDER BY coalesce(receipt.latest_event_sequence, 0) DESC, receipt.updated_at DESC, receipt.id DESC LIMIT 1
  ) AS deployed ON true
  LEFT JOIN LATERAL (
       SELECT receipt.fingerprint
         FROM connector_delivery_receipts receipt
         JOIN certificates candidate
           ON candidate.tenant_id = $1 AND candidate.tenant_id = receipt.tenant_id
          AND candidate.fingerprint = receipt.fingerprint
          AND (candidate.source = 'issued' OR candidate.issuance_idempotency_key <> '') AND candidate.status = 'active'
          -- The receipt already identifies the exact identity and leaf.
          -- Reassigning the responder cannot clear the verification hold.
        WHERE receipt.tenant_id = $1 AND receipt.tenant_id = i.tenant_id
          AND receipt.identity_id = i.id
          AND receipt.destination = 'connector.deploy'
          AND receipt.status IN ('failed', 'verify_failed')
          AND (deployed.updated_at IS NULL
            OR (coalesce(receipt.latest_event_sequence, 0) > 0 AND deployed.sequence > 0
              AND receipt.latest_event_sequence > deployed.sequence)
            OR (coalesce(receipt.latest_event_sequence, 0) > 0 AND deployed.sequence = 0)
            OR (coalesce(receipt.latest_event_sequence, 0) = 0 AND deployed.sequence = 0
              AND receipt.updated_at >= deployed.updated_at))
        ORDER BY coalesce(receipt.latest_event_sequence, 0) DESC, receipt.updated_at DESC, receipt.id DESC LIMIT 1
  ) AS unverified ON true
  -- The certificate that the receipts name, or for an identity without any receipt the
  -- newest one with its owner and name. Two joins by equality: one condition with an OR
  -- would read every certificate of the tenant for every identity.
  LEFT JOIN named ON deployed.fingerprint IS NULL AND unverified.fingerprint IS NULL
       AND named.owner_id = i.owner_id AND named.san = i.name
       AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts prior
         WHERE prior.tenant_id = $1 AND prior.tenant_id = i.tenant_id AND prior.identity_id = i.id)
  JOIN certificates AS cert
    ON cert.tenant_id = $1 AND cert.tenant_id = i.tenant_id
   AND cert.fingerprint = coalesce(deployed.fingerprint, unverified.fingerprint, named.fingerprint)
   AND (cert.source = 'issued' OR cert.issuance_idempotency_key <> '')
   AND cert.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
   AND (cert.status IN ('active', 'superseded') OR (cert.status = 'revoked' AND cert.fingerprint = deployed.fingerprint))
  LEFT JOIN LATERAL (
       SELECT r.id, r.status, r.rollback_ref
         FROM lifecycle_rotation_runs AS r
        WHERE r.tenant_id = $1
          AND r.tenant_id = i.tenant_id
          AND r.identity_id = i.id
        ORDER BY r.updated_at DESC, r.id DESC
        LIMIT 1
  ) AS run ON true
 WHERE i.tenant_id = $1
   AND i.kind = 'x509_certificate'
   AND (i.status IN ('deployed', 'renewing', 'renewal_failed')
     -- Installed and not confirmed: it has a next renewal like any site in service.
     OR (i.status = 'issued' AND ` + unconfirmedFingerprintSQL + ` IS NOT NULL))
   AND NOT EXISTS (SELECT 1 FROM identities replacement
     WHERE replacement.tenant_id = $1 AND replacement.tenant_id = i.tenant_id
       AND replacement.attributes->>'endpoint_replaces_identity_id' = i.id::text
       AND replacement.status IN ('issued', 'deployed', 'renewing', 'renewal_failed'))`

func (s *Store) listLifecycleAutomationInventory(ctx context.Context, tenantID, namedIf, tail string, args ...any) ([]LifecycleAutomationInventory, error) {
	var out []LifecycleAutomationInventory
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, automationInventoryNamedSQL+namedIf+automationInventorySQL+tail, append([]any{tenantID}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item LifecycleAutomationInventory
			if err := rows.Scan(
				&item.IdentityID, &item.IdentityName, &item.IdentityStatus,
				&item.OwnerID, &item.OwnerName, &item.CertificateID,
				&item.CertificateStart, &item.CertificateEnd, &item.CertificateValidityAnchor,
				&item.CertificateCreatedAt, &item.CertificateIssuanceKey,
				&item.CertificateFingerprint, &item.CertificateExternalCAID, &item.CertificateStatus, &item.RevocationReason,
				&item.LatestRunID, &item.LatestRunStatus, &item.RollbackRef,
				&item.TargetID, &item.PredecessorID, &item.DeliveryUnverified,
				&item.PendingRenewal, &item.DeployedStatus, &item.Attributes, &item.Monitored, &item.RenewalFailed,
			); err != nil {
				return err
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

// GetLifecycleAutomationOutboxSummary counts only lifecycle destinations for one
// tenant. It never selects payload, last_error, or idempotency material.
func (s *Store) GetLifecycleAutomationOutboxSummary(ctx context.Context, tenantID string) (LifecycleAutomationOutboxSummary, error) {
	var summary LifecycleAutomationOutboxSummary
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// A failed command counts only while it still needs a person: an expiry notice
		// whose certificate has been replaced, and a renewal of an identity that is no
		// longer in renewal_failed, are resolved.
		return tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE o.status = 'pending'),
			       count(*) FILTER (WHERE o.status = 'processing'),
			       count(*) FILTER (WHERE o.status = 'failed' AND NOT CASE
			           WHEN o.destination IN ('notification.expiry', 'notification.expiry_owner') THEN `+certificateSupersededSQL+`
			           WHEN o.destination IN ('ca.renew', 'endpoint.renew') THEN EXISTS (SELECT 1 FROM identities i
			                WHERE i.tenant_id = o.tenant_id AND i.status <> 'renewal_failed'
			                  AND i.id::text = convert_from(o.payload, 'UTF8')::jsonb->>'identity_id')
			           ELSE false END)
			  FROM outbox o
			 WHERE o.tenant_id = $1
			   AND o.destination = ANY($2::text[])`, tenantID,
			[]string{"ca.renew", "endpoint.renew", "connector.deploy", "notification.expiry", "notification.expiry_owner"}).Scan(
			&summary.Pending, &summary.Processing, &summary.Failed)
	})
	return summary, err
}

// OpenRenewals returns the identities of a tenant that have a renewal queued or running.
func (s *Store) OpenRenewals(ctx context.Context, tenantID string) (map[string]bool, error) {
	return s.textSet(ctx, tenantID, `SELECT DISTINCT convert_from(payload, 'UTF8')::jsonb->>'identity_id' FROM outbox
		 WHERE tenant_id = $1 AND status IN ('pending', 'processing') AND destination IN ('ca.renew', 'endpoint.renew')`)
}

// SharedTargets returns the destinations of a tenant that more than one active identity
// may write to. Only for these is ConflictingTargetBindings worth asking.
func (s *Store) SharedTargets(ctx context.Context, tenantID string) (map[string]bool, error) {
	return s.textSet(ctx, tenantID, `SELECT attributes->>'deployment_target_id' FROM identities
		 WHERE tenant_id = $1 AND kind IN ('x509_certificate', 'x509') AND status IN ('issued', 'deployed', 'renewing', 'renewal_failed')
		   AND attributes->>'deployment_target_id' <> ''
		 GROUP BY 1 HAVING count(*) > 1`)
}

// DestinationAgents returns, by destination, the enrolled agent that a destination names for
// its work. A destination that names none is left out.
func (s *Store) DestinationAgents(ctx context.Context, tenantID string, targetIDs []string) (map[string]Agent, error) {
	out := map[string]Agent{}
	if len(targetIDs) == 0 {
		return out, nil
	}
	err := s.tenantQuery(ctx, tenantID, `SELECT target.id::text, agent.id::text, agent.name, agent.status, agent.last_seen_at, agent.offboarded_at
		  FROM deployment_targets AS target
		  JOIN agents AS agent ON agent.tenant_id = $1 AND agent.tenant_id = target.tenant_id
		   AND agent.id::text = target.config->>'required_agent_id'
		 WHERE target.tenant_id = $1 AND target.id::text = ANY($2::text[])`,
		[]any{tenantID, targetIDs}, func(rows pgx.Rows) error {
			var targetID string
			agent := Agent{TenantID: tenantID}
			_, err := pgx.ForEachRow(rows, []any{&targetID, &agent.ID, &agent.Name, &agent.Status, &agent.LastSeenAt, &agent.OffboardedAt}, func() error {
				out[targetID] = agent
				return nil
			})
			return err
		})
	return out, err
}

// RenewingSite is an identity with a certificate that is queued or being installed, and the agent
// that its destination names to carry it out.
type RenewingSite struct {
	IdentityID, Name string
	// Renewal is false for a certificate that the destination waits for the first time.
	Renewal      bool
	Connector    string
	TargetConfig []byte
	Agent        Agent
}

// RenewingSites returns, among the given identities or among all of the tenant's when none are
// given, those whose renewal waits on a named agent. It reads at most maxCertificatePage of them.
func (s *Store) RenewingSites(ctx context.Context, tenantID string, identityIDs []string) ([]RenewingSite, error) {
	if identityIDs != nil && len(identityIDs) == 0 {
		return nil, nil
	}
	var out []RenewingSite
	err := s.tenantQuery(ctx, tenantID, `SELECT i.id::text, i.name, i.status NOT IN ('requested', 'issuing', 'issued'), target.type,
		       coalesce(target.config::text, ''), agent.id::text, agent.name, agent.status, agent.last_seen_at, agent.offboarded_at
		  FROM identities AS i
		  JOIN deployment_targets AS target ON target.tenant_id = $1 AND target.tenant_id = i.tenant_id
		   AND target.id::text = i.attributes->>'deployment_target_id'
		  JOIN agents AS agent ON agent.tenant_id = $1 AND agent.tenant_id = target.tenant_id
		   AND agent.id::text = target.config->>'required_agent_id'
		 WHERE i.tenant_id = $1 AND ($2::text[] IS NULL OR i.id::text = ANY($2::text[]))
		   AND i.status NOT IN ('revoked', 'retired', 'handed_over')
		   AND (i.status = 'renewing' OR i.id::text IN (SELECT CASE WHEN job.destination IN ('ca.renew', 'endpoint.renew', 'connector.deploy')
		                 THEN convert_from(job.payload, 'UTF8')::jsonb->>'identity_id' END FROM outbox AS job
		         WHERE job.tenant_id = $1 AND job.status IN ('pending', 'processing')
		           AND job.destination IN ('ca.renew', 'endpoint.renew', 'connector.deploy')))
		 ORDER BY i.name, i.id LIMIT $3`,
		[]any{tenantID, identityIDs, maxCertificatePage}, func(rows pgx.Rows) error {
			var site RenewingSite
			site.Agent.TenantID = tenantID
			var config string
			_, err := pgx.ForEachRow(rows, []any{&site.IdentityID, &site.Name, &site.Renewal, &site.Connector, &config,
				&site.Agent.ID, &site.Agent.Name, &site.Agent.Status, &site.Agent.LastSeenAt, &site.Agent.OffboardedAt}, func() error {
				site.TargetConfig = []byte(config)
				out = append(out, site)
				return nil
			})
			return err
		})
	return out, err
}

// textSet collects a query's only column. It leaves NULL out.
func (s *Store) textSet(ctx context.Context, tenantID, query string) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, tenantID)
		if err != nil {
			return err
		}
		var value *string
		_, err = pgx.ForEachRow(rows, []any{&value}, func() error {
			if value != nil {
				out[*value] = true
			}
			return nil
		})
		return err
	})
	return out, err
}
