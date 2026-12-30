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

// latestRenewalServiceSQL binds the plan, scheduler and worker to the same
// confirmed service for identity i. Choose the receipt before deciding whether
// its certificate can be renewed. Otherwise a revocation can resurrect an older
// delivery or rollback.
const latestRenewalServiceSQL = `
       SELECT r.fingerprint, r.updated_at, r.status, served.status AS certificate_status,
              coalesce(r.latest_event_sequence, 0) AS sequence
         FROM connector_delivery_receipts r
         JOIN certificates served
           ON served.tenant_id = $1 AND served.tenant_id = r.tenant_id
          AND served.fingerprint = r.fingerprint
          AND (served.source = 'issued' OR served.issuance_idempotency_key <> '')
        WHERE r.tenant_id = $1 AND r.tenant_id = i.tenant_id
          AND r.identity_id = i.id AND ` + confirmedServeSQL + `
          -- A rollback cannot restore revoked material. A confirmed
          -- deployment can instead need replacement after revocation.
          AND (r.destination = 'connector.deploy' OR served.status IN ('active', 'superseded'))
        ORDER BY coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC LIMIT 1
`

// RenewalCertificateInService returns the confirmed predecessor, including a
// revoked deployment. A hold or cessation must stop renewal there, even when an
// older certificate remains active. A superseded deployment without a rollback
// belongs to the separate signed-but-uninstalled recovery path.
func (s *Store) RenewalCertificateInService(ctx context.Context, tenantID, identityID string) (Certificate, bool, error) {
	var out Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanCertificate(tx.QueryRow(ctx, `SELECT `+certificateColumns+` FROM certificates
			  WHERE tenant_id = $1 AND fingerprint = (
			    SELECT deployed.fingerprint
			      FROM identities i CROSS JOIN LATERAL (`+latestRenewalServiceSQL+`) AS deployed
			     WHERE i.tenant_id = $1 AND i.id = $2
			       AND (deployed.certificate_status IN ('active', 'revoked') OR deployed.status = 'rolled_back')
			  )`, tenantID, identityID), &out)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, false, nil
	}
	return out, err == nil, err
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
