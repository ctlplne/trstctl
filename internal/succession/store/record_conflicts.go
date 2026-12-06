// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// Origins of a conflicting record.
const (
	ConflictOriginMint     = "mint"
	ConflictOriginKEM      = "kem_record_event"
	ConflictOriginRecovery = "recovery_record_event"
)

// maxRecordConflictsListed bounds one tenant's conflict read. Each row is a
// signer fault, so a tenant with more than this has a larger problem than the
// monitor missing the tail.
const maxRecordConflictsListed = 1024

// RecordConflict is a signed record that arrived for an identity and epoch
// that already held a different record (N0271).
type RecordConflict struct {
	IdentityID string
	Epoch      uint64
	Encoded    []byte
	Origin     string
}

// SaveRecordConflictTx keeps a second, different record for an occupied epoch.
// Saving the same bytes again is a no-op.
func SaveRecordConflictTx(ctx context.Context, tx pgx.Tx, identityID string, epoch uint64, encoded []byte, origin string) error {
	_, err := tx.Exec(ctx, `INSERT INTO succession_record_conflicts
		(tenant_id, identity_id, epoch, record_sha256, record, origin)
		VALUES (current_setting('trstctl.tenant_id')::uuid, $1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING`, identityID, int64(epoch), crypto.SHA256Sum(encoded), encoded, origin) // #nosec G115 -- callers bound the epoch by math.MaxInt64 (CWE-190)
	if err != nil {
		return fmt.Errorf("succession store: save record conflict: %w", err)
	}
	return nil
}

// ListRecordConflicts returns the tenant's conflicting records, oldest first.
func (r *Repo) ListRecordConflicts(ctx context.Context, tenantID string) ([]RecordConflict, error) {
	var out []RecordConflict
	err := r.core.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT identity_id, epoch, record, origin
			FROM succession_record_conflicts
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			ORDER BY observed_at ASC, identity_id ASC, epoch ASC, record_sha256 ASC
			LIMIT $1`, maxRecordConflictsListed)
		if err != nil {
			return fmt.Errorf("succession store: list record conflicts: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var c RecordConflict
			var epoch int64
			if err := rows.Scan(&c.IdentityID, &epoch, &c.Encoded, &c.Origin); err != nil {
				return fmt.Errorf("succession store: scan record conflict: %w", err)
			}
			c.Epoch = uint64(epoch) // #nosec G115 -- the column only holds values written from a bounded uint64 (CWE-190)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}
