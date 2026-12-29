// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// IdentityOwnersOfFingerprints returns, for the certificates named by their fingerprints, the
// owner of the identity that each belongs to. A certificate that trstctl renewed and found
// again on a host needs no owner of its own. One whose identities have different owners, or
// none, is left out, so that a person decides.
func (s *Store) IdentityOwnersOfFingerprints(ctx context.Context, tenantID string, fingerprints []string) (map[string]string, error) {
	out := map[string]string{}
	if len(fingerprints) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, fingerprint FROM certificates
			 WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		byID := map[string]string{}
		var ids []string
		var id, fingerprint string
		if _, err := pgx.ForEachRow(rows, []any{&id, &fingerprint}, func() error {
			byID[id], ids = fingerprint, append(ids, id)
			return nil
		}); err != nil {
			return err
		}
		for start := 0; start < len(ids); start += maxCertificatePage {
			bindings, err := s.CertificateIdentityBindingsTx(ctx, tx, tenantID, ids[start:min(start+maxCertificatePage, len(ids))])
			if err != nil {
				return err
			}
			var identities []string
			for _, bound := range bindings {
				identities = append(identities, bound...)
			}
			owners, err := identityOwnersTx(ctx, tx, tenantID, identities)
			if err != nil {
				return err
			}
			for certificate, bound := range bindings {
				owner := owners[bound[0]]
				for _, identity := range bound[1:] {
					if owners[identity] != owner {
						owner = ""
					}
				}
				if owner != "" {
					out[byID[certificate]] = owner
				}
			}
		}
		return nil
	})
	return out, err
}

func identityOwnersTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, owner_id::text FROM identities
		 WHERE tenant_id = $1 AND id::text = ANY($2::text[]) AND owner_id IS NOT NULL`, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var id, owner string
	_, err = pgx.ForEachRow(rows, []any{&id, &owner}, func() error {
		out[id] = owner
		return nil
	})
	return out, err
}
