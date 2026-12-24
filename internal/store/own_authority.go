// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// OwnAuthorityFingerprintsTx returns the SHA-256 fingerprints, lower-case hex, of every
// certificate in the tenant's CA hierarchy: the roots it registered, its issuing CAs and
// their predecessors, and the chain each of them holds. These are the tenant's own, wherever
// a scan finds them, and are no strangers in a chain file that trstctl wrote.
func (s *Store) OwnAuthorityFingerprintsTx(ctx context.Context, tx pgx.Tx, tenantID string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT certificate_pem FROM ca_authorities WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("store: certificates of the tenant's CAs: %w", err)
	}
	pems, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("store: certificates of the tenant's CAs: %w", err)
	}
	out := map[string]bool{}
	for _, pem := range pems {
		chain, err := certinfo.CertificateChainDER([]byte(pem))
		if err != nil {
			// An authority whose certificate cannot be read claims nothing.
			continue
		}
		for _, der := range chain {
			out[crypto.SHA256Hex(der)] = true
		}
	}
	return out, nil
}

// OwnAuthorityFingerprints is OwnAuthorityFingerprintsTx in its own tenant read.
func (s *Store) OwnAuthorityFingerprints(ctx context.Context, tenantID string) (map[string]bool, error) {
	var out map[string]bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = s.OwnAuthorityFingerprintsTx(ctx, tx, tenantID)
		return err
	})
	return out, err
}
