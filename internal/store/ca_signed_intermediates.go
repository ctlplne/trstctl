// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// caSignedIntermediateEvent is the event that writes the ledger row and the
// inventory row of a CA certificate signed for a key held outside trstctl.
const caSignedIntermediateEvent = "ca.intermediate_csr.issued"

// CASignedIntermediate is one CA certificate that a managed CA signed for a key
// held outside trstctl: its row in that CA's ledger and in the inventory.
type CASignedIntermediate struct {
	CAID               string
	Serial             string
	SignedAt           time.Time
	EventID            string
	LedgerRevokedAt    *time.Time
	CertificateID      string
	Fingerprint        string
	Status             string
	NotBefore          *time.Time
	NotAfter           *time.Time
	CertificatePEM     []byte
	RevocationReason   string
	InventoryRevokedAt *time.Time
}

// CASignedIntermediateCursor is the position after which a page continues.
type CASignedIntermediateCursor struct {
	SignedAt time.Time
	Serial   string
}

// ListCASignedIntermediates pages the certificates a CA signed for outside keys,
// newest first. more says that a further page exists.
func (s *Store) ListCASignedIntermediates(ctx context.Context, tenantID, caID string, limit int, after *CASignedIntermediateCursor) ([]CASignedIntermediate, bool, error) {
	if limit < 1 {
		limit = 50
	}
	var cursorAt *time.Time
	cursorSerial := ""
	if after != nil {
		at := after.SignedAt.UTC()
		cursorAt, cursorSerial = &at, after.Serial
	}
	var out []CASignedIntermediate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT l.ca_id::text, l.serial, l.issued_at, l.issuance_event_id, l.revoked_at,
		       c.id::text, c.fingerprint, c.status, c.not_before, c.not_after,
		       CASE WHEN octet_length(c.certificate_pem) > 0 THEN c.certificate_pem ELSE c.certificate_der END,
		       c.revocation_reason, c.revoked_at
		  FROM ca_issued_certs l
		  JOIN certificates c ON c.tenant_id = l.tenant_id AND c.issuance_event_id = l.issuance_event_id
		 WHERE l.tenant_id = $1 AND l.ca_id = $2 AND l.issuance_event_type = $3
		   AND ($4::timestamptz IS NULL OR (l.issued_at, l.serial) < ($4::timestamptz, $5::text))
		 ORDER BY l.issued_at DESC, l.serial DESC
		 LIMIT $6`, tenantID, caID, caSignedIntermediateEvent, cursorAt, cursorSerial, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r CASignedIntermediate
			if err := rows.Scan(&r.CAID, &r.Serial, &r.SignedAt, &r.EventID, &r.LedgerRevokedAt,
				&r.CertificateID, &r.Fingerprint, &r.Status, &r.NotBefore, &r.NotAfter, &r.CertificatePEM,
				&r.RevocationReason, &r.InventoryRevokedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// CASignedCertificateIDsTx says which of the given inventory certificates are CA
// certificates that a managed CA signed for a key held outside trstctl. The
// inventory row and the ledger row share the event that wrote them.
func (s *Store) CASignedCertificateIDsTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) (map[string]bool, error) {
	out := make(map[string]bool, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text FROM certificates c
		  JOIN ca_issued_certs l ON l.tenant_id = c.tenant_id AND l.issuance_event_id = c.issuance_event_id
		 WHERE c.tenant_id = $1 AND c.id::text = ANY($2) AND l.issuance_event_type = $3`,
		tenantID, ids, caSignedIntermediateEvent)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, id := range found {
		out[id] = true
	}
	return out, nil
}

// CASignedCertificateIDs is CASignedCertificateIDsTx in its own tenant read.
func (s *Store) CASignedCertificateIDs(ctx context.Context, tenantID string, ids []string) (map[string]bool, error) {
	var out map[string]bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = s.CASignedCertificateIDsTx(ctx, tx, tenantID, ids)
		return err
	})
	return out, err
}

// CertificatesIssuedBy reads at most limit certificates of the inventory whose issuer
// name is issuer, with the bytes to check their signatures. more says that there are others.
func (s *Store) CertificatesIssuedBy(ctx context.Context, tenantID, issuer string, limit int) ([]Certificate, bool, error) {
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+certificateColumns+` FROM certificates
		 WHERE tenant_id = $1 AND issuer = $2 AND status <> 'revoked' AND octet_length(certificate_der) > 0
		 ORDER BY id LIMIT $3`, tenantID, issuer, limit+1)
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
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, err
}
