// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// CodeSigningKey is a code-signing key made through the API, or the retirement of one that
// was exchanged: the projection of codesign.key_created and codesign.key_retired.
type CodeSigningKey struct {
	TenantID  string
	KeyID     string
	Algorithm string
	// SignerHandle names the key in the isolated signer. It is empty for a key that the
	// configuration names.
	SignerHandle  string
	PublicKeyDER  []byte
	CreatedBy     string
	CreatedAt     *time.Time
	Replaces      string
	RetiredAt     *time.Time
	RetiredBy     string
	RetiredReason string
	ReplacedBy    string
}

const codeSigningKeyColumns = `tenant_id::text, key_id, algorithm, signer_handle, public_key_der, created_by, created_at,
       replaces, retired_at, retired_by, retired_reason, replaced_by`

func scanCodeSigningKey(row pgx.Row, k *CodeSigningKey) error {
	return row.Scan(&k.TenantID, &k.KeyID, &k.Algorithm, &k.SignerHandle, &k.PublicKeyDER, &k.CreatedBy, &k.CreatedAt,
		&k.Replaces, &k.RetiredAt, &k.RetiredBy, &k.RetiredReason, &k.ReplacedBy)
}

func codeSigningKeySequence(sequence uint64) (int64, error) {
	if sequence == 0 || sequence > 1<<62 {
		return 0, fmt.Errorf("store: code-signing key event sequence %d is out of range", sequence)
	}
	return int64(sequence), nil // #nosec G115 -- bounded above (CWE-190)
}

// ApplyCodeSigningKeyCreatedTx records a new key. A key name is taken once: a later event
// for the same name changes nothing.
func (s *Store) ApplyCodeSigningKeyCreatedTx(ctx context.Context, tx pgx.Tx, k CodeSigningKey, eventSequence uint64) error {
	sequence, err := codeSigningKeySequence(eventSequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO code_signing_keys
		        (tenant_id, key_id, algorithm, signer_handle, public_key_der, created_by, created_at, replaces, event_sequence)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		 ON CONFLICT (tenant_id, key_id) DO NOTHING`,
		k.TenantID, k.KeyID, k.Algorithm, k.SignerHandle, k.PublicKeyDER, k.CreatedBy, k.CreatedAt, k.Replaces, sequence)
	return err
}

// ApplyCodeSigningKeyRetiredTx closes a key for signing. The first retirement stands.
func (s *Store) ApplyCodeSigningKeyRetiredTx(ctx context.Context, tx pgx.Tx, k CodeSigningKey, eventSequence uint64) error {
	sequence, err := codeSigningKeySequence(eventSequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO code_signing_keys (tenant_id, key_id, retired_at, retired_by, retired_reason, replaced_by, event_sequence)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 ON CONFLICT (tenant_id, key_id) DO UPDATE
		    SET retired_at = EXCLUDED.retired_at, retired_by = EXCLUDED.retired_by,
		        retired_reason = EXCLUDED.retired_reason, replaced_by = EXCLUDED.replaced_by,
		        event_sequence = EXCLUDED.event_sequence
		  WHERE code_signing_keys.retired_at IS NULL`,
		k.TenantID, k.KeyID, k.RetiredAt, k.RetiredBy, k.RetiredReason, k.ReplacedBy, sequence)
	return err
}

// GetCodeSigningKey returns the record of a key; found is false for a key of the
// configuration that was never exchanged, and for a name nobody used.
func (s *Store) GetCodeSigningKey(ctx context.Context, tenantID, keyID string) (key CodeSigningKey, found bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		scanErr := scanCodeSigningKey(tx.QueryRow(ctx,
			`SELECT `+codeSigningKeyColumns+` FROM code_signing_keys WHERE tenant_id = $1 AND key_id = $2`, tenantID, keyID), &key)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return nil
		}
		found = scanErr == nil
		return scanErr
	})
	return key, found, err
}

// maxCodeSigningKeys bounds one list of a tenant's keys.
const maxCodeSigningKeys = 1000

// ListCodeSigningKeys returns the recorded keys of a tenant in name order.
func (s *Store) ListCodeSigningKeys(ctx context.Context, tenantID string) ([]CodeSigningKey, error) {
	var out []CodeSigningKey
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+codeSigningKeyColumns+` FROM code_signing_keys WHERE tenant_id = $1 ORDER BY key_id LIMIT $2`,
			tenantID, maxCodeSigningKeys)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k CodeSigningKey
			if err := scanCodeSigningKey(rows, &k); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}
