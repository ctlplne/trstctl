// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// replacedWhenRevokedSQL holds for a revoked certificate c whose endpoint still needs
// one. Two reasons say that it does not: the service has ended (cessationOfOperation), or
// the same certificate may come back (certificateHold).
const replacedWhenRevokedSQL = `(c.status = 'revoked' AND coalesce(c.revocation_reason, '') NOT IN ('cessationOfOperation', 'certificateHold'))`

// lastServedFingerprintSQL is the certificate that the endpoint of an identity i was last
// proved to serve, whatever has happened to that certificate since.
const lastServedFingerprintSQL = `(SELECT r.fingerprint FROM connector_delivery_receipts r
               WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id AND ` + confirmedServeSQL + `
               ORDER BY coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC LIMIT 1)`

// revokedButServedSQL holds for an identity i and a revoked certificate c that i's
// endpoint still serves. Revoking a certificate does not touch the endpoint: until it is
// replaced, every client that checks refuses the service, and the others trust a
// certificate that somebody withdrew. So its replacement is due at once.
const revokedButServedSQL = `(` + replacedWhenRevokedSQL + ` AND c.fingerprint = ` + lastServedFingerprintSQL + `)`

// RevokedButServedCertificate returns the revoked certificate that the identity's
// endpoint still serves and that has to be replaced.
func (s *Store) RevokedButServedCertificate(ctx context.Context, tenantID, identityID string) (Certificate, bool, error) {
	var out Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `SELECT c.id::text
			   FROM identities i
			   JOIN certificates c ON c.tenant_id = i.tenant_id
			  WHERE i.tenant_id = $1 AND i.id = $2 AND `+revokedButServedSQL+`
			  LIMIT 1`, tenantID, identityID).Scan(&id); err != nil {
			return err
		}
		return scanCertificate(tx.QueryRow(ctx, `SELECT `+certificateColumns+` FROM certificates
			  WHERE tenant_id = $1 AND id = $2`, tenantID, id), &out)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, false, nil
	}
	return out, err == nil, err
}

// HasRenewalPredecessor reports whether a renewal of the identity has a certificate to
// start from: the one in service, revoked or not, or else an active one that was issued
// for its owner and name.
func (s *Store) HasRenewalPredecessor(ctx context.Context, tenantID string, identity Identity) (bool, error) {
	if _, deployed, err := s.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, identity.ID); err != nil || deployed {
		return deployed, err
	}
	if _, revoked, err := s.RevokedButServedCertificate(ctx, tenantID, identity.ID); err != nil || revoked {
		return revoked, err
	}
	active, err := s.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
	return len(active) > 0, err
}

// ReplacedWhenRevoked reports whether a certificate revoked for this reason is replaced
// where it is still served; see replacedWhenRevokedSQL.
func ReplacedWhenRevoked(reason string) bool {
	return reason != string(crypto.RevocationReasonCessationOfOperation) && reason != string(crypto.RevocationReasonCertificateHold)
}

// IdentitiesServing names, for each of the certificates, the deployed identities whose
// endpoints were last proved to serve it.
func (s *Store) IdentitiesServing(ctx context.Context, tenantID string, certificateIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT c.id::text, i.name
			   FROM certificates c
			   JOIN connector_delivery_receipts d ON d.tenant_id = c.tenant_id AND d.fingerprint = c.fingerprint
			   JOIN identities i ON i.tenant_id = d.tenant_id AND i.id = d.identity_id
			  WHERE c.tenant_id = $1 AND c.id = ANY($2::uuid[])
			    AND i.status IN ('deployed', 'renewing', 'renewal_failed')
			    AND c.fingerprint = `+lastServedFingerprintSQL+`
			  ORDER BY 1, 2`, tenantID, certificateIDs)
		if err != nil {
			return err
		}
		var id, name string
		_, err = pgx.ForEachRow(rows, []any{&id, &name}, func() error {
			out[id] = append(out[id], name)
			return nil
		})
		return err
	})
	return out, err
}
