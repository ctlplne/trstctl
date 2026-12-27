// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// CACrossAndResponderCertificates returns the organization's cross-certificates and
// the certificates of its delegated OCSP responders, as DER. Neither is in the
// certificate inventory.
func (s *Store) CACrossAndResponderCertificates(ctx context.Context, tenantID string) (cross, responders [][]byte, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		read := func(query string, into *[][]byte) error {
			rows, err := tx.Query(ctx, query, tenantID)
			if err != nil {
				return err
			}
			*into, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
			return err
		}
		if err := read(`SELECT cross_certificate_der FROM ca_cross_sign_receipts WHERE tenant_id = $1`, &cross); err != nil {
			return err
		}
		return read(`SELECT responder_cert_der FROM ca_ocsp_responders WHERE tenant_id = $1`, &responders)
	})
	return cross, responders, err
}
