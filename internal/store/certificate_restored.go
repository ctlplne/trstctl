// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// restoredAnothersSQL holds when the rollback of identity $2 restored a certificate $3 that the
// identity never delivered itself: that of the identity it replaces, or one that its host found
// in place. Going back to an earlier certificate of its own renewal keeps the renewal's record.
const restoredAnothersSQL = `NOT EXISTS (SELECT 1 FROM connector_delivery_receipts own
	 WHERE own.tenant_id = $1 AND own.identity_id = $2::uuid AND own.destination = 'connector.deploy'
	   AND own.status IN ('delivered', 'verified') AND own.fingerprint = $3)`

// RestoredFoundSite is a destination whose host put back a certificate that trstctl did not
// issue, one that only a scan or the host itself had named. The renewal inventory does not
// list it, and its files are the destination's.
type RestoredFoundSite struct {
	IdentityID, IdentityName, OwnerID, TargetID, Fingerprint string
}

// ListRestoredFoundSites returns the tenant's destinations that serve such a certificate again.
func (s *Store) ListRestoredFoundSites(ctx context.Context, tenantID string) ([]RestoredFoundSite, error) {
	var out []RestoredFoundSite
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.id::text, i.name, i.owner_id::text, i.attributes->>'deployment_target_id', c.fingerprint
			  FROM identities i
			  JOIN certificates c ON c.tenant_id = i.tenant_id AND c.fingerprint = `+lastServedFingerprintSQL+`
			 WHERE i.tenant_id = $1 AND i.id = ANY (ARRAY(SELECT identity_id FROM connector_delivery_receipts
			           WHERE tenant_id = $1 AND destination = 'connector.rollback' AND status = 'rolled_back'))
			   AND i.status IN ('deployed', 'renewal_failed') AND i.attributes->>'deployment_target_id' IS NOT NULL
			   AND c.status = 'active' AND c.source <> 'issued' AND c.issuance_idempotency_key = ''
			 ORDER BY i.id`, tenantID)
		if err != nil {
			return err
		}
		var row RestoredFoundSite
		_, err = pgx.ForEachRow(rows, []any{&row.IdentityID, &row.IdentityName, &row.OwnerID, &row.TargetID, &row.Fingerprint}, func() error {
			out = append(out, row)
			return nil
		})
		return err
	})
	return out, err
}

// CertificatesInService says what a rollback or a repeated installation changed about which
// certificates are in service: Restored is in service again, and Superseded are not.
type CertificatesInService struct {
	Restored   string
	Superseded []string
}

// Empty says that the inventory says it already.
func (c CertificatesInService) Empty() bool { return c.Restored == "" && len(c.Superseded) == 0 }

// lastServedByIdentitySQL is the certificate that the endpoint of identity $2 was last proved to serve.
const lastServedByIdentitySQL = `(SELECT ` + lastServedFingerprintSQL + ` FROM identities i WHERE i.tenant_id = $1 AND i.id = $2::uuid)`

// CertificatesRestoredByRollbackTx reads what a completed rollback of identity changed, when
// it took a replacement back: restored is the fingerprint its host put back at target. Nothing
// changes when the endpoint has been given another certificate since. A revoked certificate
// stays revoked, and a certificate also delivered to another destination is still in use there.
func (s *Store) CertificatesRestoredByRollbackTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, target, restored string) (CertificatesInService, error) {
	var out CertificatesInService
	var applies, replaced bool
	if err := tx.QueryRow(ctx, `SELECT coalesce(`+restoredAnothersSQL+` AND $3 = `+lastServedByIdentitySQL+`, false),
		  EXISTS (SELECT 1 FROM certificates WHERE tenant_id = $1 AND fingerprint = $3 AND status IN ('superseded', '`+CertificateNotFound+`'))`,
		tenantID, identityID, restored).Scan(&applies, &replaced); err != nil || !applies {
		return out, err
	}
	if replaced {
		out.Restored = restored
	}
	// A receipt names its destination by name or by configured route; see targetDeliveryProofSQL.
	rows, err := tx.Query(ctx, `WITH here AS MATERIALIZED (
		    SELECT t.id FROM deployment_targets t WHERE t.tenant_id = $1 AND $3 IN (t.name,
		      coalesce(nullif(btrim(t.config->>'target'), ''), nullif(btrim(t.config->>'route'), ''),
		               nullif(btrim(t.config->>'deployment_route'), ''), nullif(btrim(t.config->>'object'), ''),
		               nullif(btrim(t.config->>'virtual_service'), ''), t.name))
		  ), delivered AS MATERIALIZED (
		    SELECT fingerprint, identity_id, status, (target = $3 OR coalesce(bound_target_id IN (SELECT id FROM here), false)) AS this_one
		      FROM connector_delivery_receipts WHERE tenant_id = $1 AND destination = 'connector.deploy'
		  )
		SELECT fingerprint FROM certificates
		  WHERE tenant_id = $1 AND status = 'active' AND fingerprint <> $4
		    AND fingerprint = ANY (ARRAY(SELECT fingerprint FROM delivered WHERE identity_id = $2::uuid AND this_one
		         EXCEPT SELECT fingerprint FROM delivered WHERE NOT this_one AND status IN ('delivered', 'verified')))
		  ORDER BY fingerprint`, tenantID, identityID, target, restored)
	if err != nil {
		return out, err
	}
	out.Superseded, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return out, err
}

// CertificatesRestoredByRedeliveryTx reads what a confirmed installation of a certificate
// that a rollback had taken back changed: it is in service again, and the certificate that
// the rollback had put back is not.
func (s *Store) CertificatesRestoredByRedeliveryTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, delivered string) (CertificatesInService, error) {
	var out CertificatesInService
	rows, err := tx.Query(ctx, `SELECT restored.fingerprint FROM connector_delivery_receipts back
		  JOIN certificates restored ON restored.tenant_id = back.tenant_id AND restored.fingerprint = back.fingerprint
		  JOIN certificates again ON again.tenant_id = back.tenant_id AND again.fingerprint = $3
		   AND again.status = 'superseded' AND again.created_at > restored.created_at
		 WHERE back.tenant_id = $1 AND back.identity_id = $2::uuid
		   AND back.destination = 'connector.rollback' AND back.status = 'rolled_back'
		   AND $3 = `+lastServedByIdentitySQL+`
		   AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts own
		        WHERE own.tenant_id = $1 AND own.identity_id = $2::uuid AND own.destination = 'connector.deploy'
		          AND own.status IN ('delivered', 'verified') AND own.fingerprint = back.fingerprint)`, tenantID, identityID, delivered)
	if err != nil {
		return out, err
	}
	restored, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(restored) == 0 {
		return out, err
	}
	out.Restored, out.Superseded = delivered, restored
	return out, nil
}

// CertificateKeptInServiceTx says that the certificate with this fingerprint, marked as
// replaced, is still the one in service. It is empty when the inventory already agrees.
func (s *Store) CertificateKeptInServiceTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string) (CertificatesInService, error) {
	var out CertificatesInService
	err := tx.QueryRow(ctx, `SELECT fingerprint FROM certificates WHERE tenant_id = $1 AND fingerprint = lower($2) AND status = 'superseded'`,
		tenantID, fingerprint).Scan(&out.Restored)
	if IsNotFound(err) {
		return CertificatesInService{}, nil
	}
	return out, err
}

// ApplyCertificateInServiceAgainTx projects certificate.in_service_again. It changes what the
// event names and nothing else. A revoked certificate stays revoked.
func (s *Store) ApplyCertificateInServiceAgainTx(ctx context.Context, tx pgx.Tx, tenantID, restored string, superseded []string, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE certificates
		    SET status = 'active', renewed_at = NULL, replaced_at_address = '', replaced_at = NULL, replaced_by_fingerprint = ''
		  WHERE tenant_id = $1 AND fingerprint = $2 AND status IN ('superseded', '`+CertificateNotFound+`')`,
		tenantID, restored); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE certificates SET status = 'superseded', renewed_at = $3
		  WHERE tenant_id = $1 AND status = 'active' AND fingerprint = ANY($2::text[])`, tenantID, superseded, at)
	return err
}
