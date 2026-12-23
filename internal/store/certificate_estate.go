// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// CertificateEstate counts every certificate of a tenant the way the console's charts show
// them. The console used to count the rows of one page, so above twenty certificates its
// numbers were those of twenty.
type CertificateEstate struct {
	// KeyAlgorithms counts the active certificates, the most common algorithm first.
	KeyAlgorithms []NamedCount
	// RecordedByDay covers the last 30 days and ExpiringByDay the next 90, both in UTC.
	// Days without a certificate are left out.
	RecordedByDay []NamedCount
	ExpiringByDay []NamedCount
	Renewal       CertificateRenewalCounts
}

// NamedCount is one bar of a chart.
type NamedCount struct {
	Name  string
	Count int
}

// CertificateRenewalCounts splits the active certificates by who replaces them. Those that
// are meant to expire are in neither count.
type CertificateRenewalCounts struct {
	// Automatic ones are served for a managed identity, or their own client renews them.
	Automatic int
	Manual    int
	// ManualExpiring47d expire within the longest lifetime that public TLS will allow.
	ManualExpiring47d int
}

// ClientRenewedIssuance are the issuance-key prefixes of certificates that their own client
// renews: a protocol client, cert-manager, or an attested workload.
var ClientRenewedIssuance = []string{"protocol-issue:", "k8s-auto:", "attested-issue:", "broker-issue:"}

// CertificateEstate counts a tenant's certificates for the charts of the console.
func (s *Store) CertificateEstate(ctx context.Context, tenantID string, now time.Time) (CertificateEstate, error) {
	const day = 24 * time.Hour
	now = now.UTC()
	var estate CertificateEstate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, chart := range []struct {
			out   *[]NamedCount
			query string
			args  []any
		}{
			{&estate.KeyAlgorithms, `SELECT coalesce(nullif(btrim(key_algorithm), ''), 'unknown'), count(*)
				  FROM certificates WHERE tenant_id = $1 AND status = 'active'
				 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20`, []any{tenantID}},
			{&estate.RecordedByDay, `SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), count(*)
				  FROM certificates WHERE tenant_id = $1 AND created_at >= $2 AND created_at <= $3
				 GROUP BY 1 ORDER BY 1`, []any{tenantID, now.Add(-30 * day), now}},
			{&estate.ExpiringByDay, `SELECT to_char(not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD'), count(*)
				  FROM certificates WHERE tenant_id = $1 AND status = 'active' AND issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
				   AND not_after >= $2 AND not_after < $3
				 GROUP BY 1 ORDER BY 1`, []any{tenantID, now, now.Add(90 * day)}},
		} {
			rows, err := tx.Query(ctx, chart.query, chart.args...)
			if err != nil {
				return err
			}
			if *chart.out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[NamedCount]); err != nil {
				return err
			}
		}
		clients := make([]string, 0, len(ClientRenewedIssuance))
		for _, prefix := range ClientRenewedIssuance {
			clients = append(clients, prefix+"%")
		}
		return tx.QueryRow(ctx, `
			WITH managed AS MATERIALIZED (
			  SELECT id, owner_id, name FROM identities
			   WHERE tenant_id = $1 AND kind = 'x509_certificate' AND status IN ('deployed', 'renewing', 'renewal_failed')
			), served AS MATERIALIZED (
			  SELECT receipt.fingerprint FROM connector_delivery_receipts receipt JOIN managed ON managed.id = receipt.identity_id
			   WHERE receipt.tenant_id = $1 AND receipt.destination = 'connector.deploy' AND receipt.status IN ('delivered', 'verified')
			  UNION
			  SELECT c.fingerprint FROM certificates c CROSS JOIN LATERAL unnest(c.sans) AS san
			    JOIN managed ON managed.owner_id = c.owner_id AND managed.name = san
			   WHERE c.tenant_id = $1 AND c.status = 'active' AND c.source = 'issued'
			), active AS (
			  SELECT c.not_after, c.issuance_idempotency_key LIKE ANY($2::text[]) OR c.fingerprint IN (SELECT fingerprint FROM served) AS automatic
			    FROM certificates c
			   WHERE c.tenant_id = $1 AND c.status = 'active' AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
			)
			SELECT count(*) FILTER (WHERE automatic), count(*) FILTER (WHERE NOT automatic),
			       count(*) FILTER (WHERE NOT automatic AND not_after >= $3 AND not_after < $4)
			  FROM active`, tenantID, clients, now, now.Add(47*day)).
			Scan(&estate.Renewal.Automatic, &estate.Renewal.Manual, &estate.Renewal.ManualExpiring47d)
	})
	return estate, err
}
