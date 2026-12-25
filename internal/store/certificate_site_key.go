// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ActiveCertificateKeyAt returns the key algorithm and size of the newest active certificate
// recorded at a deployment location such as host:port. found is false when none is.
func (s *Store) ActiveCertificateKeyAt(ctx context.Context, tenantID, location string) (algorithm string, bits int, found bool, err error) {
	if location == "" {
		return "", 0, false, nil
	}
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT key_algorithm, key_bits FROM certificates
			  WHERE tenant_id = $1 AND deployment_location = $2 AND status = 'active'
			  ORDER BY not_after DESC NULLS LAST, id LIMIT 1`, tenantID, location).Scan(&algorithm, &bits)
	})
	if err == pgx.ErrNoRows {
		return "", 0, false, nil
	}
	return algorithm, bits, err == nil, err
}
