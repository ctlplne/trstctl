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
	// Issued says that trstctl issued the certificate, so that a second address for it is
	// worth a person's look.
	Issued bool
}

// sightingElsewhereSQL holds for a finding f that shows the certificate at another address than
// the given one now. Only a network scan sees an address: the file on the host itself and the entry
// of a transparency log are no second place, and neither is an address that serves another
// certificate by now.
func sightingElsewhereSQL(address string) string {
	return `f.kind = 'x509_certificate' AND f.provenance LIKE 'network%' AND f.triage_status <> 'remediated'
	        AND lower(btrim(f.ref)) <> lower(btrim(` + address + `))`
}

// OwnCertificateAt looks a certificate up that a scan saw at an address. Only a certificate that
// trstctl issued can be its own, and only where it belongs: at the endpoint that trstctl installed
// it to, or, for a certificate that a client renews, at the one address where a scan has seen it, or
// at an address where a person accepted an earlier certificate of the same client: several servers
// that share a client's certificate are decided once and not at every renewal. The person's newest
// decision at the address counts.
// The same certificate at a second address, or at an address that trstctl does not install it
// to, is not claimed: a copy that nobody renews stays visible. A revoked or ended certificate is
// no longer in order wherever it is served.
func (s *Store) OwnCertificateAt(ctx context.Context, tenantID, fingerprint, address string, now time.Time) (OwnCertificate, error) {
	var own OwnCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		own, err = s.OwnCertificateAtTx(ctx, tx, tenantID, fingerprint, address, now)
		return err
	})
	return own, err
}

// OwnCertificateAtTx is OwnCertificateAt on the caller's tenant transaction.
func (s *Store) OwnCertificateAtTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint, address string, now time.Time) (OwnCertificate, error) {
	var own OwnCertificate
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if fingerprint == "" || strings.TrimSpace(address) == "" {
		return own, nil
	}
	// What a cluster controller reports names an object of that cluster and vouches for nothing
	// else, so a report counts only for a certificate that trstctl issued.
	err := tx.QueryRow(ctx, `WITH named AS MATERIALIZED (
	  SELECT c.id, `+renewalNamesSQL("c")+` FROM certificates c WHERE c.tenant_id = $1 AND c.fingerprint = $2
	), decided AS MATERIALIZED (
	  SELECT f.triage_status = 'managed' AS accepted
	    FROM named JOIN certificates p ON p.tenant_id = $1 AND p.id <> named.id AND `+sameClientSQL("p", "named")+`
	    JOIN discovery_findings f ON f.tenant_id = $1 AND f.fingerprint = p.fingerprint
	   WHERE f.kind = 'x509_certificate' AND lower(btrim(f.ref)) = lower(btrim($3))
	     AND f.triage_actor <> '' AND f.triage_actor NOT LIKE 'agent:%' AND f.triaged_at IS NOT NULL
	   ORDER BY f.triaged_at DESC, f.id DESC LIMIT 1
	) SELECT ((`+asksAgainSQL("c")+` OR (c.source = 'issued' AND EXISTS (SELECT 1 FROM kubernetes_certificate_provenance pr
	                                  WHERE pr.tenant_id = c.tenant_id AND pr.fingerprint = c.fingerprint)))
	          AND (NOT EXISTS (SELECT 1 FROM discovery_findings f
	                            WHERE f.tenant_id = c.tenant_id AND f.fingerprint = c.fingerprint AND `+sightingElsewhereSQL("$3")+`)
	               OR EXISTS (SELECT 1 FROM decided WHERE accepted))),
	       (c.source = 'issued' OR c.issuance_idempotency_key <> ''),
	       coalesce((SELECT i.id::text FROM connector_delivery_receipts d
	          JOIN identities i ON i.tenant_id = d.tenant_id AND i.id = d.identity_id
	          JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
	         WHERE d.tenant_id = c.tenant_id AND d.fingerprint = c.fingerprint AND `+servedEndpointSQL+`
	           AND lower(btrim(t.config->>'verify_address')) = lower(btrim($3)) AND c.fingerprint = `+lastServedFingerprintSQL+`
	         ORDER BY i.id LIMIT 1), '')
	  FROM certificates c
	 WHERE c.tenant_id = $1 AND c.fingerprint = $2 AND c.status <> 'revoked' AND (c.not_after IS NULL OR c.not_after > $4)`,
		tenantID, fingerprint, address, now.UTC()).Scan(&own.RenewedByClient, &own.Issued, &own.IdentityID)
	if errors.Is(err, pgx.ErrNoRows) {
		return OwnCertificate{}, nil
	}
	return own, err
}

// certificatesRenewingSQL selects the fingerprints of the tenant's certificates that end within
// 30 days and that nobody has to act on: trstctl renews them for an endpoint in service, or
// their own client does, and neither is late. now is $2.
var certificatesRenewingSQL = `WITH ` + needsActionWithSQL(2, estateWide) + certificatesEndingSoonSQL + `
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

// OwnCertificateFileIdentity names the identity whose endpoint installed the certificate with the
// fingerprint in the file at path on the agent's host: trstctl issued the certificate, had that very
// agent write it to that very path, and the endpoint still belongs to a live identity. The same
// certificate in another file or on another host is a copy and is not claimed, and neither is
// another certificate in that file. It returns "" when there is none.
func (s *Store) OwnCertificateFileIdentity(ctx context.Context, tenantID, agentID, fingerprint, path string) (string, error) {
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if fingerprint == "" || strings.TrimSpace(path) == "" || agentID == "" {
		return "", nil
	}
	var identityID string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT i.id::text FROM connector_delivery_receipts d
			  JOIN identities i ON i.tenant_id = d.tenant_id AND i.id = d.identity_id
			  JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
			  JOIN certificates c ON c.tenant_id = d.tenant_id AND c.fingerprint = d.fingerprint
			 WHERE d.tenant_id = $1 AND d.fingerprint = $2 AND d.destination = 'connector.deploy' AND d.status IN ('delivered', 'verified')
			   AND `+servedEndpointSQL+` AND btrim(t.config->>'cert_path') = btrim($3) AND t.config->>'required_agent_id' = $4
			   AND c.issuance_idempotency_key <> '' AND c.status <> 'revoked'
			 ORDER BY i.id LIMIT 1`, tenantID, fingerprint, path, agentID).Scan(&identityID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return identityID, err
}
