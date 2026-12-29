// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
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
	// ExpiringBy15Days counts the active certificates that expire in each of the next six
	// windows of 15 days, from now on.
	ExpiringBy15Days []int
	// WithoutOwner are the active certificates that nobody is responsible for.
	WithoutOwner int
	Renewal      CertificateRenewalCounts
}

// NamedCount is one bar of a chart.
type NamedCount struct {
	Name  string
	Count int
}

// CertificateRenewalCounts splits the active certificates by who replaces them. Those that
// are meant to expire are in neither count.
type CertificateRenewalCounts struct {
	// Automatic ones are served for a managed identity: trstctl renews them.
	Automatic int
	// ClientRenewed ones came through a protocol such as EST, SCEP, CMP or ACME, or from a
	// cluster. trstctl does not renew them; the device or client asks again, if it does.
	ClientRenewed int
	Manual        int
	// ManualExpiring47d expire within the longest lifetime that public TLS will allow.
	ManualExpiring47d int
	// NeedsAction are the certificates that a person has to look at; see
	// certificateNeedsActionSQL.
	NeedsAction int
}

// certificateScope is what the renewal rules below are asked about: every certificate of
// the tenant, or only those whose ids are parameter ids. A page of the inventory must not
// cost what the estate costs, and must not follow another rule either.
type certificateScope struct{ ids int }

// estateWide asks about every certificate of the tenant.
var estateWide = certificateScope{}

// andSQL limits certificate alias to the scope.
func (s certificateScope) andSQL(alias string) string {
	if s == estateWide {
		return ""
	}
	return fmt.Sprintf(" AND %s.id = ANY($%d::uuid[])", alias, s.ids)
}

// managedServedSQL lists, as served, the certificates of tenant $1 that managed identities
// have in service, and whether the last renewal of one failed.
func managedServedSQL(scope certificateScope) string {
	// For the estate the identities are read once. For a page each one is looked up from
	// the few receipts and names that ask for it.
	managed, receipts := "MATERIALIZED", ""
	if scope != estateWide {
		managed = "NOT MATERIALIZED"
		receipts = " AND receipt.fingerprint IN (SELECT asked.fingerprint FROM certificates asked WHERE asked.tenant_id = $1" + scope.andSQL("asked") + ")"
	}
	return `managed AS ` + managed + ` (
	  SELECT id, owner_id, name, status = 'renewal_failed' AS failed FROM identities
	   WHERE tenant_id = $1 AND kind = 'x509_certificate' AND status IN ('deployed', 'renewing', 'renewal_failed')
	), served AS MATERIALIZED (
	  SELECT fingerprint, bool_or(failed) AS failed FROM (
	    SELECT receipt.fingerprint, managed.failed FROM connector_delivery_receipts receipt JOIN managed ON managed.id = receipt.identity_id
	     WHERE receipt.tenant_id = $1 AND receipt.destination = 'connector.deploy' AND receipt.status IN ('delivered', 'verified')` + receipts + `
	    UNION ALL
	    SELECT c.fingerprint, managed.failed FROM certificates c CROSS JOIN LATERAL unnest(c.sans) AS san
	      JOIN managed ON managed.owner_id = c.owner_id AND managed.name = san
	     WHERE c.tenant_id = $1 AND c.status = 'active' AND c.source = 'issued'` + scope.andSQL("c") + `) found
	   GROUP BY fingerprint
	)`
}

// certificateNeedsActionSQL holds for an active certificate c, joined to served and late
// (certificateRenewalJoinSQL), that a person has to look at. One that was taken back after a
// restore and that nobody owns is such: nothing renews it. One that its own client
// renews is such when its client has not renewed it, see clientRenewalSQL. Any other has
// expired, its renewal failed, or nothing renews it and it ends within 30 days. A certificate that
// trstctl issued with a shorter life than 90 days leaves a person its last third, so one that was
// just issued for 30 days is no work yet. One that a person imported or that a scan found has no
// issuance of ours to measure, so its warning starts 30 days before its end, whatever its life. One whose end nobody recorded has no date to act by. now is the
// position of the time among the parameters.
func certificateNeedsActionSQL(now int) string {
	return fmt.Sprintf(`((c.taken_back_at IS NOT NULL AND c.owner_id IS NULL) OR coalesce(CASE WHEN %[2]s AND %[3]s THEN late.id IS NOT NULL
	  ELSE c.not_after < $%[1]d::timestamptz OR coalesce(served.failed, false)
	       OR (served.fingerprint IS NULL AND c.not_after < $%[1]d::timestamptz
	           + CASE WHEN %[3]s AND c.issuance_idempotency_key <> '' THEN least(interval '30 days', (c.not_after - %[4]s) / 3) ELSE interval '30 days' END) END, false))`,
		now, clientRenewedSQL, certificateMeasured("c"), certificateBegan("c"))
}

// needsActionWithSQL are the expressions that certificateNeedsActionSQL reads, for the
// certificates of tenant $1 in scope.
func needsActionWithSQL(now int, scope certificateScope) string {
	return managedServedSQL(scope) + ", " + clientRenewalSQL(now, "2592000", scope)
}

// needsActionClause keeps the certificates that a person has to look at. now is the position
// of the time among the parameters.
func needsActionClause(now int) string {
	const from = ` SELECT c.id FROM certificates c ` + certificateRenewalJoinSQL + ` WHERE c.tenant_id = $1 AND c.status = 'active' AND `
	return ` AND id IN (WITH ` + needsActionWithSQL(now, estateWide) + from + lastingSQL("c") + ` AND ` + certificateNeedsActionSQL(now) + `)`
}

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
				  FROM certificates WHERE tenant_id = $1 AND status = 'active' AND ` + lastingSQL("certificates") + `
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
		return tx.QueryRow(ctx, `
			WITH `+needsActionWithSQL(2, estateWide)+`, active AS (
			  SELECT c.not_after, c.owner_id, served.fingerprint IS NOT NULL AS automatic,
			         `+clientRenewedSQL+` AS client,
			         `+certificateNeedsActionSQL(2)+` AS needs_action
			    FROM certificates c `+certificateRenewalJoinSQL+`
			   WHERE c.tenant_id = $1 AND c.status = 'active' AND `+lastingSQL("c")+`
			)
			SELECT count(*) FILTER (WHERE automatic), count(*) FILTER (WHERE client),
			       count(*) FILTER (WHERE NOT automatic AND NOT client),
			       count(*) FILTER (WHERE NOT automatic AND NOT client AND not_after >= $2 AND not_after < $3),
			       count(*) FILTER (WHERE needs_action), count(*) FILTER (WHERE owner_id IS NULL),
			       (SELECT array_agg((SELECT count(*) FROM active soon
			                 WHERE soon.not_after >= $2::timestamptz + n * interval '15 days' AND soon.not_after < $2::timestamptz + (n + 1) * interval '15 days') ORDER BY n)
			          FROM generate_series(0, 5) n)
			  FROM active`, tenantID, now, now.Add(47*day)).
			Scan(&estate.Renewal.Automatic, &estate.Renewal.ClientRenewed, &estate.Renewal.Manual, &estate.Renewal.ManualExpiring47d, &estate.Renewal.NeedsAction,
				&estate.WithoutOwner, &estate.ExpiringBy15Days)
	})
	return estate, err
}
