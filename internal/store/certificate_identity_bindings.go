// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// CertificateIdentityBindings resolves a bounded inventory page from retained
// issuance and successful delivery evidence. Names, owners, SANs and mutable
// identity attributes are not binding evidence. Multiple identities are returned
// explicitly; a caller must not arbitrarily choose one for a lifecycle mutation.
func (s *Store) CertificateIdentityBindings(ctx context.Context, tenantID string, certificateIDs []string) (map[string][]string, error) {
	result := make(map[string][]string)
	if len(certificateIDs) == 0 {
		return result, nil
	}
	if len(certificateIDs) > maxCertificatePage {
		return nil, fmt.Errorf("store: certificate binding page exceeds %d records", maxCertificatePage)
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return readCertificateBindings(ctx, tx, tenantID, certificateIDs, result)
	})
	return result, err
}

// CertificateIdentityBindingsTx uses the revocation transaction's snapshot and
// connection. A batch must not wait for a second pool slot while holding locks.
func (s *Store) CertificateIdentityBindingsTx(ctx context.Context, tx pgx.Tx, tenantID string, certificateIDs []string) (map[string][]string, error) {
	if len(certificateIDs) > maxCertificatePage {
		return nil, fmt.Errorf("store: certificate binding page exceeds %d records", maxCertificatePage)
	}
	result := make(map[string][]string)
	err := readCertificateBindings(ctx, tx, tenantID, certificateIDs, result)
	return result, err
}

func readCertificateBindings(ctx context.Context, tx pgx.Tx, tenantID string, certificateIDs []string, result map[string][]string) error {
	// A reference-shaped key names its job by the tenant's keyed
	// reference; the SQL below joins on the job's raw ID, so hand it the
	// jobs these certificates' keys name.
	keyRows, err := tx.Query(ctx, `SELECT COALESCE(issuance_idempotency_key, '') FROM certificates
            WHERE tenant_id=$1 AND id=ANY($2::uuid[]) AND issuance_idempotency_key LIKE 'agentcsr:v2:%'`, tenantID, certificateIDs)
	if err != nil {
		return err
	}
	keys, err := pgx.CollectRows(keyRows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if err := agentCSRRefsForKeysTx(ctx, tx, tenantID, keys); err != nil {
		return err
	}
	return visitCertificateBindings(ctx, tx, `id=ANY($2::uuid[])`, pointBindingIdentitySQL, func(cert, identity string) error {
		result[cert] = append(result[cert], identity)
		return nil
	}, tenantID, certificateIDs)
}

// WalkInventoryCertificateBindings streams the tenant's retained issuance and
// delivery evidence in certificate order. Only reference-shaped host CSR keys
// need application-side decoding. Partition at every thousandth such key so
// each transaction-local reference map stays bounded and ordinary certificates
// can share one join over the evidence tables.
func (s *Store) WalkInventoryCertificateBindings(ctx context.Context, tenantID string, visit func(certificateID, identityID string) error) error {
	return s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return walkInventoryCertificateBindingsTx(ctx, tx, tenantID, false, visit)
	})
}

func walkInventoryCertificateBindingsTx(ctx context.Context, tx pgx.Tx, tenantID string, bulkIdentities bool, visit func(string, string) error) error {
	const maxRefs = 1000
	after := ZeroUUID
	for {
		rows, err := tx.Query(ctx, `SELECT id::text, issuance_idempotency_key FROM certificates
                WHERE tenant_id=$1 AND id>$2 AND issuance_idempotency_key LIKE 'agentcsr:v2:%'
                ORDER BY certificates.id LIMIT $3`, tenantID, after, maxRefs)
		if err != nil {
			return err
		}
		var last string
		keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			var key string
			err := row.Scan(&last, &key)
			return key, err
		})
		if err != nil {
			return err
		}
		if err := agentCSRRefsForKeysTx(ctx, tx, tenantID, keys); err != nil {
			return err
		}
		// A partial reference page covers the rest of the inventory,
		// including certificates after the last host CSR.
		var through *string
		if len(keys) == maxRefs {
			through = &last
		}
		// A host-CSR range covers only part of the inventory. Reuse the
		// point lookup for every such range to avoid rereading all identities.
		identitySQL := pointBindingIdentitySQL
		if bulkIdentities && after == ZeroUUID && through == nil {
			identitySQL = bulkBindingIdentitySQL
		}
		if err := visitCertificateBindings(ctx, tx, `id>$2::uuid AND ($3::uuid IS NULL OR id<=$3::uuid)`, identitySQL, visit, tenantID, after, through); err != nil {
			return err
		}
		if through == nil {
			return nil
		}
		after = last
	}
}

// Both selections are fixed SQL predicates. The tenant, requested IDs and
// range endpoints are bound parameters. Every caller uses the same evidence
// and canonical identity-text joins. Compute the receiver lane and key once per
// selected certificate so PostgreSQL can seek each matching job and transition
// by its indexed key, even before a new installation has table statistics.
func visitCertificateBindings(ctx context.Context, tx pgx.Tx, selection, identitySQL string, visit func(string, string) error, args ...any) error {
	rows, err := tx.Query(ctx, certificateBindingsSQL(selection, identitySQL), args...)
	if err != nil {
		return err
	}
	var cert, identity string
	_, err = pgx.ForEachRow(rows, []any{&cert, &identity}, func() error {
		return visit(cert, identity)
	})
	return err
}

// certificateBindingsSQL reads the certificate and the identity of every binding of the
// selected certificates of tenant $1.
func certificateBindingsSQL(selection, identitySQL string) string {
	return `WITH selected AS MATERIALIZED (
            SELECT id, fingerprint, issuance_idempotency_key,
                   CASE WHEN starts_with(issuance_idempotency_key,'issue:') THEN 'ca.issue'
                        WHEN starts_with(issuance_idempotency_key,'renew:') THEN 'ca.renew' END AS ca_destination,
                   substr(issuance_idempotency_key, length('issue:')+1) AS ca_key,
                   CASE WHEN starts_with(issuance_idempotency_key,'issue:transition:') THEN 'identity.issued'
                        WHEN starts_with(issuance_idempotency_key,'renew:transition:') THEN 'identity.renewing' END AS transition_type,
                   substr(issuance_idempotency_key, length('issue:transition:')+1) AS transition_key
            FROM certificates
            WHERE tenant_id=$1 AND ` + selection + `), matching_jobs AS MATERIALIZED (
			SELECT c.id AS certificate_id, j.payload FROM selected c
			JOIN outbox j ON j.tenant_id=$1 AND j.destination IN ('ca.issue','ca.renew')
			 AND j.destination=c.ca_destination AND j.idempotency_key=c.ca_key
			UNION ALL
			SELECT c.id, j.payload FROM selected c
			JOIN outbox j ON j.tenant_id=$1 AND j.destination='endpoint.renew'
			 AND j.required_agent_role='host'
			 AND ` + agentCSRKeyJoinSQL("c.issuance_idempotency_key", "j.id::text") + `
			UNION ALL
			SELECT c.id, j.payload FROM selected c
			JOIN outbox j ON j.tenant_id=$1 AND j.destination='endpoint.renew'
			 AND j.required_agent_role='host_led'
			 AND ` + agentCSRKeyJoinSQL("c.issuance_idempotency_key", "j.id::text") + `
		), bindings AS MATERIALIZED (
			SELECT c.id AS certificate_id, t.identity_id::text FROM selected c
			JOIN identity_transitions t ON t.tenant_id=$1 AND t.idempotency_key <> ''
			 AND t.event_type IN ('identity.issued','identity.renewing')
			 AND t.event_type=c.transition_type AND t.idempotency_key=c.transition_key
			UNION ALL
			SELECT c.id, r.identity_id::text FROM selected c
			JOIN connector_delivery_receipts r ON r.tenant_id=$1 AND r.fingerprint=c.fingerprint
			WHERE r.identity_id IS NOT NULL AND (
			 (r.destination='connector.deploy' AND r.status IN ('delivered','verified'))
			 OR (r.destination='connector.rollback' AND r.status='rolled_back'))
			UNION ALL
			SELECT j.certificate_id, convert_from(j.payload,'UTF8')::jsonb->>'identity_id' FROM matching_jobs j
		), ` + identitySQL
}

// The bounded path validates each distinct reference through the identity primary
// key. Keep the kind and canonical spelling checks outside that lookup so a cold
// import cannot turn a single probe into a scan of every X.509 identity. The evidence
// is made distinct before the guard of the cast runs: a regular expression with counts
// is dear in PostgreSQL, and most certificates are bound by more than one record.
const pointBindingIdentitySQL = `exact_references AS MATERIALIZED (
			SELECT certificate_id, identity_id,
				CASE WHEN identity_id COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
				     THEN identity_id::uuid END AS reference
			FROM (SELECT DISTINCT certificate_id, identity_id FROM bindings) AS evidence
		)
		SELECT b.certificate_id, i.id::text FROM exact_references b
		CROSS JOIN LATERAL (
			SELECT id, kind FROM identities WHERE tenant_id=$1 AND id=b.reference OFFSET 0
		) i
		WHERE i.kind IN ('x509_certificate','x509') AND i.id::text=b.identity_id
		ORDER BY b.certificate_id, i.id::text`

// A dense inventory can read the tenant-visible X.509 identities once. Compare
// the untrusted reference byte for byte with PostgreSQL’s canonical UUID text.
// Deduplicate evidence in this same collation and retain the original output order.
const bulkBindingIdentitySQL = `eligible AS MATERIALIZED (
			SELECT id::text AS identity_id FROM identities
			WHERE tenant_id=$1 AND kind IN ('x509_certificate','x509')
		), exact_bindings AS (
			SELECT DISTINCT certificate_id, identity_id COLLATE "C" AS identity_id FROM bindings
		)
		SELECT b.certificate_id, i.identity_id FROM exact_bindings b
		JOIN eligible i ON i.identity_id COLLATE "C"=b.identity_id
		ORDER BY b.certificate_id, i.identity_id`
