// SPDX-License-Identifier: BUSL-1.1

package store

// The lifecycle sweep asks every minute which certificates are due and whose they are. A
// certificate belongs to an identity by its owner and name, or because the identity's
// endpoint was proved to serve it. Written as one join with an OR, that compares every
// certificate with every identity: PostgreSQL can use neither a hash nor an index for it,
// and a fleet of ten thousand endpoints ran into the statement timeout, so that nothing
// renewed. renewalPairsSQL finds the pairs of each kind by themselves, by equality.

// dueForRenewalSQL holds for a certificate c that the scheduler has to look at: its fixed
// window or its last third has begun, or its external CA's window has opened. The server
// decides with the exact rules.
func dueForRenewalSQL(fixed, ari string) string {
	return `(c.status = 'revoked' OR c.not_after < ` + fixed + `
		      OR (c.not_before IS NOT NULL AND c.not_after - ((c.not_after - c.not_before) / 3.0) <= ` + ari + `)
		      -- An ordered rollout starts earlier, for its overlap; the server decides by how much.
		      OR (c.tenant_id = ANY(ARRAY(SELECT ordered.tenant_id FROM ordered_rollouts ordered WHERE ordered.status = 'active'))
		        AND c.not_before IS NOT NULL
		        AND c.not_after - LEAST((c.not_after - c.not_before) * 2 / 3, interval '33 days') <= ` + ari + `)
		      OR EXISTS (SELECT 1 FROM acme_upstream_ari upstream
		           WHERE upstream.tenant_id = c.tenant_id AND upstream.certificate_id = c.id AND upstream.authority_id = c.issuing_external_ca_id
		             AND upstream.fingerprint = c.fingerprint AND upstream.window_start <= ` + ari + `))`
}

// provedServingSQL selects the receipts, as served, that tie a certificate to an identity.
const provedServingSQL = `(served.identity_id IS NOT NULL
		      AND ((served.destination = 'connector.rollback' AND served.status = 'rolled_back')
		        OR (served.destination = 'connector.deploy' AND served.status = 'verified')))`

// renewalPairsSQL is a WITH clause that ends in pair (tenant_id, identity_id,
// certificate_id): every certificate that may be due, with each identity it belongs to.
// tenant is the parameter of one tenant, or empty for all of them.
func renewalPairsSQL(tenant, fixed, ari string) string {
	of := func(alias string) string {
		if tenant == "" {
			return ""
		}
		return alias + ".tenant_id = " + tenant + " AND "
	}
	return `WITH due AS MATERIALIZED (
		    SELECT c.id, c.tenant_id, c.owner_id, c.sans, c.fingerprint FROM certificates c
		     WHERE ` + of("c") + `c.status IN ('active', 'revoked') AND c.not_after IS NOT NULL AND ` + dueForRenewalSQL(fixed, ari) + `
		  ), pair AS (
		    SELECT i.tenant_id, i.id AS identity_id, due.id AS certificate_id
		      FROM due CROSS JOIN LATERAL unnest(due.sans) AS san
		      JOIN identities i ON i.tenant_id = due.tenant_id AND i.owner_id = due.owner_id AND i.name = san
		    UNION
		    SELECT served.tenant_id, served.identity_id, due.id
		      FROM due JOIN connector_delivery_receipts served ON served.tenant_id = due.tenant_id AND served.fingerprint = due.fingerprint
		     WHERE ` + provedServingSQL + `
		    UNION -- installed and not confirmed: it is renewed on time all the same
		    SELECT r.tenant_id, r.identity_id, due.id
		      FROM due JOIN connector_delivery_receipts r ON r.tenant_id = due.tenant_id AND r.fingerprint = due.fingerprint
		     WHERE r.identity_id IS NOT NULL AND ` + unconfirmedReceiptSQL + `
		    UNION -- issued and waiting for its target: it is renewed on time all the same
		    SELECT r.tenant_id, r.identity_id, due.id
		      FROM due JOIN connector_delivery_receipts r ON r.tenant_id = due.tenant_id AND r.fingerprint = due.fingerprint
		     WHERE r.identity_id IS NOT NULL AND ` + waitingDeliverySQL("r") + `
		    UNION -- a rollback put a superseded certificate back in service
		    SELECT served.tenant_id, served.identity_id, c.id
		      FROM connector_delivery_receipts served JOIN certificates c ON c.tenant_id = served.tenant_id AND c.fingerprint = served.fingerprint
		     WHERE ` + of("served") + `c.status = 'superseded' AND served.identity_id IS NOT NULL
		       AND served.destination = 'connector.rollback' AND served.status = 'rolled_back'
		    UNION -- a failed renewal left one there
		    SELECT i.tenant_id, i.id, c.id
		      FROM identities i JOIN certificates c ON c.tenant_id = i.tenant_id AND c.fingerprint = ` + lastServedFingerprintSQL + `
		     WHERE ` + of("i") + `i.status = 'renewal_failed' AND c.status = 'superseded'
		       AND ((c.owner_id = i.owner_id AND i.name = ANY(c.sans)) OR EXISTS (SELECT 1 FROM connector_delivery_receipts served
		         WHERE served.tenant_id = i.tenant_id AND served.identity_id = i.id AND served.fingerprint = c.fingerprint AND ` + provedServingSQL + `))
		  )`
}

// renewalPairHoldsSQL holds for an identity i and a certificate c of a pair when the
// certificate is the one to renew for that identity.
func renewalPairHoldsSQL(fixed, ari string) string {
	return `i.kind = 'x509_certificate'
			    AND (i.status IN ('deployed', 'renewal_failed')
			      OR (i.status = 'issued' AND (c.fingerprint = ` + unconfirmedFingerprintSQL + `
			        OR EXISTS (SELECT 1 FROM connector_delivery_receipts r -- never delivered and still owed
			           WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id AND r.fingerprint = c.fingerprint AND ` + waitingDeliverySQL("r") + `))))
			    AND (c.source = 'issued' OR c.issuance_idempotency_key <> '')
			    AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
			    AND (c.status = 'active' OR (c.status = 'superseded' AND EXISTS (
			      SELECT 1 FROM connector_delivery_receipts restored
			       WHERE restored.tenant_id = i.tenant_id
			         AND restored.identity_id = i.id AND restored.fingerprint = c.fingerprint
			         AND restored.destination = 'connector.rollback' AND restored.status = 'rolled_back'
			    )) OR ` + supersededButServedSQL + ` OR ` + revokedButServedSQL + `)
			    AND c.not_after IS NOT NULL
			    AND ` + dueForRenewalSQL(fixed, ari)
}
