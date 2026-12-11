// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Each sighting points at the finding that owns the public fingerprint. The
// finding can move to a later run without changing this run's membership.
func recordCAAccountOrderTx(ctx context.Context, tx pgx.Tx, f DiscoveryFinding) error {
	var meta struct {
		CertificateID string `json:"provider_certificate_id"`
	}
	resource, err := url.Parse(f.Ref)
	if err != nil || resource.Scheme != "https" || resource.Host == "" || json.Unmarshal(f.Metadata, &meta) != nil {
		return nil
	}
	prefix := "/services/v2/order/certificate/"
	if f.Provenance == "cloud:sectigo-scm:"+f.Ref {
		prefix = "/api/ssl/v3/collect/"
	}
	id, ok := strings.CutPrefix(resource.Path, prefix)
	orderID, err := strconv.ParseInt(id, 10, 64)
	if !ok || err != nil || orderID <= 0 {
		return nil
	}
	certID, err := strconv.ParseInt(meta.CertificateID, 10, 64)
	if err != nil || certID <= 0 {
		return nil
	}
	_, err = tx.Exec(ctx, `INSERT INTO ca_account_order_observations
		(tenant_id, run_id, order_id, certificate_id, finding_id)
		SELECT f.tenant_id, r.id, $3, $4, f.id FROM discovery_findings f
		JOIN discovery_runs r ON r.tenant_id = f.tenant_id AND r.source_id = f.source_id AND r.id = $2
		WHERE f.tenant_id = $1 AND f.id = $5 AND f.source_id = $6 AND f.ref = $7 AND f.fingerprint = $8
		ON CONFLICT DO NOTHING`, f.TenantID, f.RunID, orderID, certID, f.ID, f.SourceID, f.Ref, f.Fingerprint)
	return err
}

type CAAccountOrderChange struct {
	OrderID             string `json:"order_id"`
	Status              string `json:"status"`
	PreviousCertificate string `json:"previous_certificate_id,omitempty"`
	CurrentCertificate  string `json:"current_certificate_id,omitempty"`
	PreviousFingerprint string `json:"previous_fingerprint,omitempty"`
	CurrentFingerprint  string `json:"current_fingerprint,omitempty"`
}

type CAAccountComparison struct {
	Status        string                 `json:"status"`
	PreviousRunID string                 `json:"previous_run_id,omitempty"`
	Items         []CAAccountOrderChange `json:"items"`
	NextAfter     string                 `json:"next_after,omitempty"`
}

const completeCAAccountRuns = `SELECT r.id, r.source_id, r.started_at, r.completed_at, r.discovered
			FROM discovery_runs r JOIN discovery_sources s ON s.tenant_id = r.tenant_id AND s.id = r.source_id
			WHERE r.tenant_id = $1 AND s.kind = 'cloud_certificate'
			  AND r.status = 'succeeded' AND NOT r.dry_run AND r.execution = 'control_plane'
			  AND r.started_at >= s.updated_at AND r.completed_at >= r.started_at
			  AND r.failed = 0 AND r.rejected = 0 AND r.blocked = 0 AND r.targets = 1
			  AND r.target_results IN ('[{"kind":"cloud_provider","target":"digicert-certcentral","status":"succeeded"}]'::jsonb,
			                          '[{"kind":"cloud_provider","target":"sectigo-scm","status":"succeeded"}]'::jsonb)`

// CompareCAAccountRun compares two non-overlapping complete reads from the
// same source declaration. Disappearance means only that the account no
// longer reported an issued order. It never changes a certificate's lifecycle.
func (s *Store) CompareCAAccountRun(ctx context.Context, tenantID, runID string, after int64) (CAAccountComparison, error) {
	out := CAAccountComparison{Status: "unavailable", Items: []CAAccountOrderChange{}}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// One statement gives the caller a single PostgreSQL snapshot. If a
		// projection is incomplete or has two versions for a single order,
		// withhold the comparison. Never turn missing evidence into a removal.
		const q = `WITH eligible AS NOT MATERIALIZED (` + completeCAAccountRuns + `
		), cur AS (SELECT * FROM eligible WHERE id = $2),
		prev AS (
			SELECT e.* FROM eligible e JOIN cur c ON e.source_id = c.source_id
			WHERE e.id <> c.id AND e.completed_at <= c.started_at
			ORDER BY e.completed_at DESC, e.id DESC LIMIT 1
		), members AS (
			SELECT o.run_id, o.order_id, o.certificate_id, f.fingerprint
			FROM ca_account_order_observations o JOIN discovery_findings f ON f.tenant_id = o.tenant_id AND f.id = o.finding_id
			WHERE o.tenant_id = $1 AND o.run_id IN (SELECT id FROM cur UNION ALL SELECT id FROM prev)
		), current_orders AS (SELECT m.* FROM members m JOIN cur ON m.run_id = cur.id),
		prior_orders AS (SELECT m.* FROM members m JOIN prev ON m.run_id = prev.id),
		state AS (
			SELECT CASE WHEN c.discovered <> (SELECT count(*) FROM current_orders)
				OR c.discovered <> (SELECT count(DISTINCT order_id) FROM current_orders)
				OR p.discovered <> (SELECT count(*) FROM prior_orders)
				OR p.discovered <> (SELECT count(DISTINCT order_id) FROM prior_orders) THEN 'unavailable'
				WHEN p.id IS NULL THEN 'baseline' ELSE 'compared' END AS status, p.id AS previous
			FROM cur c LEFT JOIN prev p ON true
		)
		SELECT s.status, COALESCE(s.previous::text,''), COALESCE(d.order_id::text,''),
		       COALESCE(d.previous_id::text,''), COALESCE(d.current_id::text,''), COALESCE(d.previous_fp,''), COALESCE(d.current_fp,'')
		FROM state s LEFT JOIN LATERAL (
			SELECT COALESCE(c.order_id,p.order_id) AS order_id, p.certificate_id AS previous_id,
			       c.certificate_id AS current_id, p.fingerprint AS previous_fp, c.fingerprint AS current_fp
			FROM current_orders c FULL OUTER JOIN prior_orders p USING (order_id)
			WHERE s.status <> 'unavailable' AND COALESCE(c.order_id,p.order_id) > $3
			ORDER BY COALESCE(c.order_id,p.order_id) LIMIT 101
		) d ON true ORDER BY d.order_id`
		rows, err := tx.Query(ctx, q, tenantID, runID, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item CAAccountOrderChange
			if err := rows.Scan(&out.Status, &out.PreviousRunID, &item.OrderID, &item.PreviousCertificate, &item.CurrentCertificate, &item.PreviousFingerprint, &item.CurrentFingerprint); err != nil {
				return err
			}
			if item.OrderID == "" {
				continue
			}
			if len(out.Items) == 100 {
				out.NextAfter = out.Items[99].OrderID
				continue
			}
			switch {
			case out.Status == "baseline":
				item.Status = "observed"
			case item.PreviousCertificate == "":
				item.Status = "newly_reported"
			case item.CurrentCertificate == "":
				item.Status = "no_longer_reported"
			case item.PreviousCertificate != item.CurrentCertificate || item.PreviousFingerprint != item.CurrentFingerprint:
				item.Status = "replaced"
			default:
				item.Status = "unchanged"
			}
			out.Items = append(out.Items, item)
		}
		return rows.Err()
	})
	return out, err
}

// SwitchingAccountOrder binds one handoff to the account read and the owner
// the operator selected. Reading an order grants no authority to issue.
type SwitchingAccountOrder struct {
	RunID       string `json:"run_id"`
	OrderID     string `json:"order_id"`
	Fingerprint string `json:"fingerprint"`
	OwnerID     string `json:"owner_id"`
}

// CurrentCAAccountOrder checks the reviewed and most recent read in the same
// database snapshot. A later reissue, removal, partial read or source edit
// requires the operator to refresh the order before taking over renewal.
func (s *Store) CurrentCAAccountOrder(ctx context.Context, tenantID string, order SwitchingAccountOrder) (bool, error) {
	orderNumber, err := strconv.ParseInt(order.OrderID, 10, 64)
	if err != nil || orderNumber <= 0 {
		return false, nil
	}
	var current bool
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		const q = `WITH eligible AS NOT MATERIALIZED (` + completeCAAccountRuns + `),
		reviewed AS (SELECT id,source_id FROM eligible WHERE id=$2),
		latest AS (SELECT r.id FROM discovery_runs r JOIN reviewed v ON v.source_id=r.source_id
			WHERE r.tenant_id=$1 AND NOT r.dry_run ORDER BY r.created_at DESC,r.id DESC LIMIT 1),
		checked AS (
			SELECT e.id, e.discovered, COUNT(o.finding_id) AS entries,
				COUNT(DISTINCT o.order_id) AS distinct_orders,
				MAX(o.certificate_id) FILTER (WHERE o.order_id=$3 AND f.fingerprint=$4 AND f.managed_identity_id IS NULL
					AND f.triage_status IN ('unmanaged','investigating')) AS certificate_id
			FROM eligible e LEFT JOIN ca_account_order_observations o ON o.tenant_id=$1 AND o.run_id=e.id
			LEFT JOIN discovery_findings f ON f.tenant_id=o.tenant_id AND f.id=o.finding_id
			WHERE e.id IN (SELECT id FROM reviewed UNION SELECT id FROM latest)
			GROUP BY e.id,e.discovered)
		SELECT EXISTS(SELECT 1 FROM checked a JOIN reviewed v ON v.id=a.id
			JOIN checked b ON b.id=(SELECT id FROM latest) AND b.certificate_id=a.certificate_id
			WHERE a.entries=a.discovered AND a.distinct_orders=a.entries AND b.entries=b.discovered AND b.distinct_orders=b.entries)`
		return tx.QueryRow(ctx, q, tenantID, order.RunID, orderNumber, order.Fingerprint).Scan(&current)
	})
	return current, err
}
