// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// SwitchingIssuanceSubject joins a live renewal assignment to the original
// import. Only its tenant-scoped, reserved fingerprint selects the public DER.
type SwitchingIssuanceSubject struct {
	CommonName  string
	Fingerprint string
	OwnerID     string
	TargetID    string
	Authority   SwitchingWaveAuthority
	SANs        []string
	DER         []byte
}

const liveSwitchingSubjectSQL = `SELECT i.common_name, r.imported_fingerprint, i.owner_id::text, r.target_id::text,
		    w.authority_source, w.authority_id, i.sans, i.certificate_der
		    FROM switching_wave_rows r
		    JOIN switching_waves w ON w.tenant_id = r.tenant_id AND w.id = r.wave_id
		    LEFT JOIN switching_import_rows i ON i.tenant_id = r.tenant_id AND i.import_id = r.import_id
		        AND i.row_number = r.row_number AND i.fingerprint = r.imported_fingerprint
		    WHERE r.tenant_id = $1 AND r.identity_id = $2 AND r.live AND w.status = 'cut_over'`

// LiveSwitchingIssuanceSubjectRead is the question that LiveSwitchingIssuanceSubject asks (WithUpcomingReads).
func LiveSwitchingIssuanceSubjectRead(tenantID, identityID string) TenantRead {
	return TenantRead{sql: liveSwitchingSubjectSQL, args: []any{tenantID, identityID}}
}

// LiveSwitchingIssuanceSubject returns nil when no active handoff owns this identity.
func (s *Store) LiveSwitchingIssuanceSubject(ctx context.Context, tenantID, identityID string) (*SwitchingIssuanceSubject, error) {
	var subject *SwitchingIssuanceSubject
	err := s.tenantQuery(ctx, tenantID, liveSwitchingSubjectSQL, []any{tenantID, identityID}, func(rows pgx.Rows) error {
		result, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (*SwitchingIssuanceSubject, error) {
			var v SwitchingIssuanceSubject
			err := row.Scan(&v.CommonName, &v.Fingerprint, &v.OwnerID, &v.TargetID, &v.Authority.Source, &v.Authority.ID, &v.SANs, &v.DER)
			return &v, err
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		subject = result
		return err
	})
	return subject, err
}

// ConflictingSwitchingIdentity finds an active identity that already manages one
// of the imported DNS names. Look up the entire set in one tenant transaction.
func (s *Store) ConflictingSwitchingIdentity(ctx context.Context, tenantID, identityID string, names []string) (name, id string, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT name, id::text FROM identities
			WHERE tenant_id = $1 AND id <> $2 AND status NOT IN ('revoked','retired','handed_over')
			  AND lower(name) = ANY(SELECT lower(n) FROM unnest($3::text[]) AS dns(n))
			ORDER BY name, id LIMIT 1`, tenantID, identityID, names).Scan(&name, &id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return name, id, err
}
