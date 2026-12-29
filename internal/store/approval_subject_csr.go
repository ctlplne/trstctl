// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// AttachOperationApprovalCSRTx keeps the certificate request of an approval request. Only a
// request whose evidence names this exact request's digest takes it.
func (s *Store) AttachOperationApprovalCSRTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, csrDigest, csrPEM string) error {
	_, err := tx.Exec(ctx, `UPDATE operation_approval_requests SET subject_csr_pem = $4
		WHERE tenant_id = $1 AND id = $2 AND evidence_refs ? $3`,
		tenantID, requestID, "csr-sha256:"+csrDigest, csrPEM)
	return err
}

// OperationApprovalCSRs returns the kept certificate requests of these approval requests,
// by request ID.
func (s *Store) OperationApprovalCSRs(ctx context.Context, tenantID string, requestIDs []string) (map[string]string, error) {
	out := map[string]string{}
	err := s.tenantQuery(ctx, tenantID, `SELECT id::text, subject_csr_pem FROM operation_approval_requests
		WHERE tenant_id = $1 AND id::text = ANY($2) AND subject_csr_pem IS NOT NULL`,
		[]any{tenantID, requestIDs}, func(rows pgx.Rows) error {
			for rows.Next() {
				var id, csr string
				if err := rows.Scan(&id, &csr); err != nil {
					return err
				}
				out[id] = csr
			}
			return rows.Err()
		})
	return out, err
}

// CertificateIDBySerial returns an inventory row with this serial number, or "".
func (s *Store) CertificateIDBySerial(ctx context.Context, tenantID, serial string) (string, error) {
	var id string
	err := s.tenantQuery(ctx, tenantID, `SELECT id::text FROM certificates WHERE tenant_id = $1 AND serial = $2 LIMIT 1`,
		[]any{tenantID, serial}, func(rows pgx.Rows) error {
			for rows.Next() {
				if err := rows.Scan(&id); err != nil {
					return err
				}
			}
			return rows.Err()
		})
	return id, err
}
