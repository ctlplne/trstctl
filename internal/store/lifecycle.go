// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// This file holds the certificate-lifecycle repository methods (F6, S4.5): the
// alert bookkeeping plus the scans that drive renewal and expiry alerting. The
// mutating methods take the caller's transaction so the state change and its
// outbox entry (AN-6) commit atomically. All queries are tenant-scoped (AN-1).
//
// Certificate status transitions (successor recorded, predecessor superseded,
// revoked) are NOT written here as direct read-table UPDATEs — that was the
// CORRECT-002 defect, where the emitted events had no projector case and the
// status was lost on a Rebuild(). Those transitions are now event-sourced through
// the orchestrator (RecordSuccessorCertificate / SupersedeCertificate /
// RevokeCertificate) and applied by the projector — the sole read-model writer
// (AN-2) — so they are reconstructable from the log. The alert stamp commits
// with the original team outbox entry. The expiry event restores the stamp
// when rebuilding an inventory, even after normal outbox retention.

// RestoreCertificateAlertTx never stamps a different leaf or overwrites a
// live delivery time. Historical events can refer to inventory since removed.
func (s *Store) RestoreCertificateAlertTx(ctx context.Context, tx pgx.Tx, tenant, id, serial string, notAfter, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE certificates SET alerted_at=$5
 WHERE tenant_id=$1 AND id=$2 AND serial=$3 AND not_after=$4 AND alerted_at IS NULL`,
		tenant, id, serial, notAfter, at)
	return err
}

// MarkCertificateAlertedTx stamps alerted_at, on the caller's tx, so an expiry
// alert is emitted to the notification surface at most once per certificate.
func (s *Store) MarkCertificateAlertedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE certificates SET alerted_at = $3 WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, at)
	return err
}

// ListExpiringActiveCertificates returns renewable active certificates whose
// not_after is before the cutoff, oldest expiry first. A certificate that is meant
// to end (endingIssuance) is never renewal work.
func (s *Store) ListExpiringActiveCertificates(ctx context.Context, tenantID string, before time.Time) ([]Certificate, error) {
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+certificateColumns+`
			   FROM certificates
			  WHERE tenant_id = $1 AND status = 'active' AND source <> 'ca-signed'
			    AND `+lastingSQL("certificates")+`
			    AND not_after IS NOT NULL AND not_after < $2
			  ORDER BY not_after`,
			tenantID, before)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Certificate
			if err := scanCertificate(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// servedEndpointSQL holds for an identity i whose endpoint counts for expiry alerts.
const servedEndpointSQL = `(i.kind = 'x509_certificate' AND i.status NOT IN ('revoked', 'retired', 'handed_over') AND i.status <> 'requested'
	AND i.attributes->>'replacement_ended_at' IS NULL)`

// handedOverSQL is a subquery with the identities of tenant $1 whose site serves the
// certificate of the identity that replaced them. The old record stays until a person revokes
// it, and nothing about its certificate concerns the site any more. The subquery names no
// outer row, so the successors are read once for all sites.
const handedOverSQL = `(SELECT successor.attributes->>'endpoint_replaces_identity_id' FROM identities successor
	 WHERE successor.tenant_id = $1 AND successor.attributes->>'endpoint_replaces_identity_id' IS NOT NULL
	   AND successor.status IN ('deployed', 'renewing', 'renewal_failed'))`

const notHandedOverSQL = `i.id::text NOT IN ` + handedOverSQL

// expiryAlertSQL holds for a certificate c whose end somebody should hear about: the one
// in service. That is not always the newest. A renewal that was signed and not installed,
// a delivery that failed or a rollback leaves the old certificate on its endpoint, while
// the inventory calls it superseded and shows the new one as active. So a superseded
// certificate counts while an endpoint was last proved to serve it. An active one always
// does, unless it replaces, directly or through others that were never installed either, a
// certificate that an endpoint still serves.
//
// It reads proved, the certificates that the tenant's endpoints were last proved to serve,
// once: per certificate, row-level security keeps the name index out of use.
//
// One that its own client renews, and that no endpoint of trstctl's serves, is a different
// case: it is the client's job, and the warning is for the client that stopped, see
// clientRenewalSQL. So the list that uses this reads managedServedSQL and clientRenewalSQL too.
var expiryAlertSQL = `(` + lastingSQL("c") + ` AND c.alerted_at IS NULL AND CASE c.status
		    WHEN 'superseded' THEN c.fingerprint IN (SELECT fingerprint FROM proved)
		    WHEN 'active' THEN c.fingerprint IN (SELECT fingerprint FROM proved) OR NOT EXISTS (
		      WITH RECURSIVE replaced (replaces_id, fingerprint, step) AS (
		        SELECT p.replaces_id, p.fingerprint, 1 FROM certificates p WHERE p.tenant_id = c.tenant_id AND p.id = c.replaces_id
		        UNION ALL
		        SELECT p.replaces_id, p.fingerprint, r.step + 1 FROM replaced r
		          JOIN certificates p ON p.tenant_id = c.tenant_id AND p.id = r.replaces_id WHERE r.step < 50)
		      SELECT 1 FROM replaced WHERE fingerprint IN (SELECT fingerprint FROM proved))
		    ELSE false END)
		  AND NOT (` + foundByScanOnlySQL + ` AND ` + replacedAtItsPlaceSQL + `)
		  AND CASE WHEN c.fingerprint NOT IN (SELECT fingerprint FROM served UNION ALL SELECT fingerprint FROM proved) AND (` + asksAgainSQL("c") + ` OR c.fingerprint IN (SELECT fingerprint FROM provenance)) AND ` + certificateMeasured("c") + `
		    THEN c.id IN (SELECT id FROM late) ELSE true END`

// ListAlertableCertificates returns the certificates that end within the window
// (now, before) and have not yet been alerted, see expiryAlertSQL. Already-expired certs
// (not_after < now) are excluded: alerts fire before expiry. before - now is the lead that
// a certificate of a client that stopped renewing is measured against.
func (s *Store) ListAlertableCertificates(ctx context.Context, tenantID string, now, before time.Time) ([]Certificate, error) {
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`WITH every AS MATERIALIZED (
			   SELECT `+lastServedFingerprintSQL+` AS fingerprint FROM identities i WHERE i.tenant_id = $1 AND `+servedEndpointSQL+` AND `+notHandedOverSQL+`),
			 proved AS MATERIALIZED (SELECT fingerprint FROM every WHERE fingerprint IS NOT NULL),
			 handed_over AS MATERIALIZED (
			   SELECT r.fingerprint FROM connector_delivery_receipts r
			    WHERE r.tenant_id = $1 AND r.destination = 'connector.deploy' AND r.fingerprint <> '' AND r.identity_id::text = ANY (ARRAY`+handedOverSQL+`)),
			 `+managedServedSQL(estateWide)+`, `+clientRenewalSQL(2, "$4::float8", estateWide)+`
			 SELECT `+certificateColumns+`
			   FROM certificates c
			  WHERE c.tenant_id = $1 AND c.not_after >= $2 AND c.not_after < $3 AND `+expiryAlertSQL+`
			    AND (c.fingerprint NOT IN (SELECT fingerprint FROM handed_over) OR c.fingerprint IN (SELECT fingerprint FROM proved))
			  ORDER BY c.not_after`,
			tenantID, now, before, before.Sub(now).Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Certificate
			if err := scanCertificate(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// TenantsWithAlertableCertificates returns tenant ids that currently have at least
// one new warning, a pending contact, a transferred acceptance or a due timer.
// It is a system enumerator only:
// each tenant's actual certificate rows are then loaded by ListAlertableCertificates
// under that tenant's RLS context.
func (s *Store) TenantsWithAlertableCertificates(ctx context.Context, now, before time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader scheduler enumerates which tenants have expiry-alert work, then re-enters tenant-scoped RLS for the rows themselves.
		// An active certificate is taken as it is; the tenant's own query looks closer. That
		// includes one that its client renews: whether the client stopped needs the tenant's
		// other certificates, so the tenant is looked at while one is in the window.
		`SELECT DISTINCT c.tenant_id::text
		   FROM certificates c
		  WHERE c.not_after >= $1 AND c.not_after < $2 AND c.alerted_at IS NULL
		    AND `+lastingSQL("c")+`
		    AND (c.status = 'active' OR (c.status = 'superseded' AND EXISTS (
		      SELECT 1 FROM identities i
		       WHERE i.tenant_id = c.tenant_id AND `+servedEndpointSQL+`
		         AND lower(i.name) = ANY (ARRAY(SELECT lower(san) FROM unnest(c.sans) AS san))
		         AND c.fingerprint = `+lastServedFingerprintSQL+`)))
            UNION
            SELECT o.tenant_id::text FROM outbox o
             WHERE o.expiry_due_at IS NOT NULL AND o.status<>'processing'
               AND (o.expiry_due_at<=$1 OR `+expiryTransferredSQL+`)
            UNION
            SELECT d.tenant_id::text`+resolvedExpiryFrom+`
            UNION
            SELECT d.tenant_id::text`+expiryTransferFrom+` WHERE `+expiryTransferFilter+`
            UNION
            SELECT o.tenant_id::text`+pendingExpiryContactSQL+`
          ORDER BY 1`, now, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tenants []string
	for rows.Next() {
		var tenantID string
		if err := rows.Scan(&tenantID); err != nil {
			return nil, err
		}
		tenants = append(tenants, tenantID)
	}
	return tenants, rows.Err()
}

// CertificateAlertContext returns the responsible owner plus active approver
// principals for an expiry alert. It is read-only and tenant-scoped: the scheduler
// uses it to enrich notification payloads, while the alert enqueue and alerted_at
// stamp still happen atomically in AlertExpiring.
type CertificateAlertContext struct {
	Owner     *Owner
	Approvers []TenantMember
}

// CertificateOwnerIDViaClaim resolves the owner to alert for a certificate that
// carries no owner of its own: a certificate discovery observed and an operator
// then claimed into a managed identity is owned by that identity's current owner
// (DP2-020). Empty when no claim links it.
func (s *Store) CertificateOwnerIDViaClaim(ctx context.Context, tenantID, fingerprint string) (string, error) {
	if fingerprint == "" {
		return "", nil
	}
	var ownerID string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT i.owner_id::text
			   FROM discovery_findings AS f
			   JOIN identities AS i ON i.tenant_id = f.tenant_id AND i.id = f.managed_identity_id
			  WHERE f.tenant_id = $1 AND f.fingerprint = $2 AND f.managed_identity_id IS NOT NULL
			  ORDER BY f.discovered_at DESC
			  LIMIT 1`, tenantID, fingerprint).Scan(&ownerID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: certificate owner via claim: %w", err)
	}
	return ownerID, nil
}

// CertificateAlertContextForOwner loads alert-routing context for a certificate
// owner. Missing owners do not suppress alerting: an orphaned certificate still
// produces an expiry alert, just without owner contact fields.
func (s *Store) CertificateAlertContextForOwner(ctx context.Context, tenantID, ownerID string) (CertificateAlertContext, error) {
	out := CertificateAlertContext{}
	// A group warning without an owner does not authorize publishing the
	// operator directory. Interim contacts are resolved privately at dispatch.
	if ownerID == "" {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {

		var (
			owner Owner
			kind  string
		)
		err := tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, kind, name, email, created_at
				   FROM owners WHERE tenant_id = $1 AND id = $2`,
			tenantID, ownerID).Scan(&owner.ID, &owner.TenantID, &kind, &owner.Name, &owner.Email, &owner.CreatedAt)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		if err == nil {
			owner.Kind = OwnerKind(kind)
			out.Owner = &owner
		}
		if out.Owner == nil {
			return nil
		}

		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, subject, display_name, email, roles, source, status,
			        created_at, updated_at, offboarded_at, offboarded_by, offboard_reason
			   FROM tenant_members
			  WHERE tenant_id = $1
			    AND status <> 'offboarded'
			    AND roles && $2::text[]
			  ORDER BY subject LIMIT 10000`,
			tenantID, []string{"admin", "operator", "approver", "cert-approver", "cert_approver", "certificate-approver", "certificate_approver"})
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m TenantMember
			if err := rows.Scan(&m.TenantID, &m.Subject, &m.DisplayName, &m.Email, &m.Roles, &m.Source, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.OffboardedAt, &m.OffboardedBy, &m.OffboardReason); err != nil {
				return err
			}
			out.Approvers = append(out.Approvers, m)
		}
		return rows.Err()
	})
	return out, err
}
