// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// NoticeCertificate is what a notice says about the certificate that it is about.
type NoticeCertificate struct {
	Subject string
	SANs    []string
	Issuer  string
	Owner   string
	// Places are the destinations that took it, or else where it was found.
	Places []string
}

// NoticeCertificate reads the certificate a notice names by its id or fingerprint, or,
// for a notice about an identity alone, the one that identity has installed last.
func (s *Store) NoticeCertificate(ctx context.Context, tenantID, certificateID, fingerprint, identityID string) (NoticeCertificate, bool, error) {
	var out NoticeCertificate
	found := false
	// One exact key at a time, so that each notice of a list reads one row by its index.
	which, key, isID := `c.id = $2::uuid`, certificateID, true
	switch {
	case certificateID != "":
	case fingerprint != "":
		which, key, isID = `c.fingerprint = $2`, fingerprint, false
	default:
		which, key = `c.fingerprint = (
			SELECT r.fingerprint FROM connector_delivery_receipts r
			 WHERE r.tenant_id = $1 AND r.identity_id = $2::uuid AND r.fingerprint <> ''
			   AND r.status IN ('delivered', 'verified', 'rolled_back')
			 ORDER BY r.updated_at DESC, r.id DESC LIMIT 1)`, identityID
	}
	if isID && uuid.Validate(key) != nil {
		return out, false, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var location, print string
		err := tx.QueryRow(ctx, `
			SELECT c.fingerprint, c.subject, c.sans, c.issuer, coalesce(o.name, ''), coalesce(c.deployment_location, '')
			  FROM certificates c
			  LEFT JOIN owners o ON o.tenant_id = c.tenant_id AND o.id = c.owner_id
			 WHERE c.tenant_id = $1 AND `+which, tenantID, key).
			Scan(&print, &out.Subject, &out.SANs, &out.Issuer, &out.Owner, &location)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		rows, err := tx.Query(ctx, `SELECT DISTINCT target FROM connector_delivery_receipts
			WHERE tenant_id = $1 AND fingerprint = $2 AND status IN ('delivered', 'verified', 'rolled_back') AND target <> ''
			ORDER BY target LIMIT 20`, tenantID, print)
		if err != nil {
			return err
		}
		if out.Places, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		if len(out.Places) == 0 && location != "" {
			out.Places = []string{location}
		}
		return nil
	})
	return out, found, err
}

// RefusedRevocation is a certificate that its CA refused to revoke.
type RefusedRevocation struct {
	Serial, AuthorityID, Answer string
	RefusedAt                   time.Time
}

// RefusedRevocationsOfIdentity lists the refused revocations of the certificates that an
// identity installed.
func (s *Store) RefusedRevocationsOfIdentity(ctx context.Context, tenantID, identityID string) ([]RefusedRevocation, error) {
	var out []RefusedRevocation
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.serial, n.authority_id, n.detail, n.noted_at
			  FROM external_ca_order_notes n
			  JOIN certificates c ON c.tenant_id = n.tenant_id AND n.operation_key = 'revoke:' || c.fingerprint
			 WHERE n.tenant_id = $1 AND n.kind = $3 AND c.fingerprint IN (
			       SELECT r.fingerprint FROM connector_delivery_receipts r WHERE r.tenant_id = $1 AND r.identity_id = $2::uuid)
			 ORDER BY n.noted_at, c.serial LIMIT 100`, tenantID, identityID, ExternalCARevocationRefused)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RefusedRevocation])
		return err
	})
	return out, err
}
