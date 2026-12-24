// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OwnCertificate says why a certificate that a scan saw at an address is no stranger there.
type OwnCertificate struct {
	// IdentityID names the identity whose endpoint is checked at the address and was last
	// proved to serve the certificate: trstctl issued it and installed it there.
	IdentityID string
	// RenewedByClient holds for a certificate that a protocol client or a cluster enrolled for
	// at trstctl and renews itself. It belongs wherever that client serves it.
	RenewedByClient bool
}

// OwnCertificateAt looks a certificate up that a scan saw at an address. The same certificate at
// an address that trstctl does not install it to is not claimed: a copy that nobody renews
// stays visible. A revoked or ended certificate is no longer in order wherever it is served.
func (s *Store) OwnCertificateAt(ctx context.Context, tenantID, fingerprint, address string, now time.Time) (OwnCertificate, error) {
	var own OwnCertificate
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if fingerprint == "" || strings.TrimSpace(address) == "" {
		return own, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT (`+asksAgainSQL("c")+` OR EXISTS (SELECT 1 FROM kubernetes_certificate_provenance pr
		                                  WHERE pr.tenant_id = c.tenant_id AND pr.fingerprint = c.fingerprint)),
		       coalesce((SELECT i.id::text FROM connector_delivery_receipts d
		          JOIN identities i ON i.tenant_id = d.tenant_id AND i.id = d.identity_id
		          JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
		         WHERE d.tenant_id = c.tenant_id AND d.fingerprint = c.fingerprint AND `+servedEndpointSQL+`
		           AND lower(btrim(t.config->>'verify_address')) = lower(btrim($3)) AND c.fingerprint = `+lastServedFingerprintSQL+`
		         ORDER BY i.id LIMIT 1), '')
		  FROM certificates c
		 WHERE c.tenant_id = $1 AND c.fingerprint = $2 AND c.status <> 'revoked' AND (c.not_after IS NULL OR c.not_after > $4)`,
			tenantID, fingerprint, address, now.UTC()).Scan(&own.RenewedByClient, &own.IdentityID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return own, err
}

// certificatesRenewingSQL selects the fingerprints of the tenant's certificates that end within
// 30 days and that nobody has to act on: trstctl renews them for an endpoint in service, or
// their own client does, and neither is late. now is $2.
var certificatesRenewingSQL = `WITH ` + needsActionWithSQL(2) + certificatesEndingSoonSQL + `
	   AND ` + certificateMeasured("c") + ` AND NOT ` + certificateNeedsActionSQL(2) + `
	   AND (` + clientRenewedSQL + ` OR (served.fingerprint IS NOT NULL
	        AND $2::timestamptz < c.not_after - (c.not_after - ` + certificateBegan("c") + `) / 6))`

const certificatesEndingSoonSQL = ` SELECT c.fingerprint FROM certificates c ` + certificateRenewalJoinSQL + `
	 WHERE c.tenant_id = $1 AND c.status = 'active' AND c.not_after > $2::timestamptz AND c.not_after <= $2::timestamptz + interval '30 days'`

// CertificatesRenewingTx returns the fingerprints of certificatesRenewingSQL as a set. The time
// is the caller's, so that a replayed event reads the same.
func (s *Store) CertificatesRenewingTx(ctx context.Context, tx pgx.Tx, tenantID string, now time.Time) (map[string]bool, error) {
	rows, err := tx.Query(ctx, certificatesRenewingSQL, tenantID, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("store: certificates that renew by themselves: %w", err)
	}
	fingerprints, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("store: certificates that renew by themselves: %w", err)
	}
	out := make(map[string]bool, len(fingerprints))
	for _, fingerprint := range fingerprints {
		out[strings.ToLower(fingerprint)] = true
	}
	return out, nil
}

// CertificatesRenewing is CertificatesRenewingTx in its own tenant read.
func (s *Store) CertificatesRenewing(ctx context.Context, tenantID string, now time.Time) (map[string]bool, error) {
	var out map[string]bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = s.CertificatesRenewingTx(ctx, tx, tenantID, now)
		return err
	})
	return out, err
}
