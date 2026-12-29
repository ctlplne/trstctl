// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// CodeSigningKeyState says whether a code-signing key was switched off, the
// projection of codesign.key_disabled and codesign.key_enabled.
type CodeSigningKeyState struct {
	TenantID  string
	KeyID     string
	Disabled  bool
	Reason    string
	ChangedBy string
	ChangedAt time.Time
}

// ApplyCodeSigningKeyStateTx keeps the newest state of a key; an older event
// replayed after a newer one changes nothing.
func (s *Store) ApplyCodeSigningKeyStateTx(ctx context.Context, tx pgx.Tx, c CodeSigningKeyState, eventSequence uint64) error {
	if c.TenantID == "" || c.KeyID == "" {
		return errors.New("store: a code-signing key state needs its tenant and key")
	}
	if eventSequence == 0 || eventSequence > 1<<62 {
		return fmt.Errorf("store: code-signing key state event sequence %d is out of range", eventSequence)
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO code_signing_key_states
		        (tenant_id, key_id, disabled, reason, changed_by, changed_at, event_sequence)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 ON CONFLICT (tenant_id, key_id) DO UPDATE
		    SET disabled = EXCLUDED.disabled, reason = EXCLUDED.reason, changed_by = EXCLUDED.changed_by,
		        changed_at = EXCLUDED.changed_at, event_sequence = EXCLUDED.event_sequence
		  WHERE code_signing_key_states.event_sequence < EXCLUDED.event_sequence`,
		c.TenantID, c.KeyID, c.Disabled, c.Reason, c.ChangedBy, c.ChangedAt, int64(eventSequence)) // #nosec G115 -- bounded above (CWE-190)
	return err
}

// GetCodeSigningKeyState returns the state of a key; a key that was never
// switched off or on has none, and found is false.
func (s *Store) GetCodeSigningKeyState(ctx context.Context, tenantID, keyID string) (state CodeSigningKeyState, found bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		scanErr := tx.QueryRow(ctx,
			`SELECT tenant_id::text, key_id, disabled, reason, changed_by, changed_at
			   FROM code_signing_key_states WHERE tenant_id = $1 AND key_id = $2`, tenantID, keyID).Scan(
			&state.TenantID, &state.KeyID, &state.Disabled, &state.Reason, &state.ChangedBy, &state.ChangedAt)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return nil
		}
		found = scanErr == nil
		return scanErr
	})
	return state, found, err
}

// CodeSigningKeyRecord is what the read models know of one code-signing key.
type CodeSigningKeyRecord struct {
	KeyID string
	State *CodeSigningKeyState
	// LeafDER and the two fields after it describe the chain attached through
	// the API; they are empty for a key that has none.
	LeafDER         []byte
	LeafFingerprint string
	NotAfter        *time.Time
	LastUsedAt      *time.Time
}

// lastUseWindow bounds how many recent completed signatures are read to find
// when each key last signed.
const lastUseWindow = 2000

// ListCodeSigningKeyRecords reads, for the given configured keys, the state,
// the attached certificate and the last signature, in one transaction and
// without asking the signer.
func (s *Store) ListCodeSigningKeyRecords(ctx context.Context, tenantID string, keyIDs []string) ([]CodeSigningKeyRecord, error) {
	out := make([]CodeSigningKeyRecord, 0, len(keyIDs))
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT k.key_id, st.disabled, st.reason, st.changed_by, st.changed_at,
			        c.chain_der[1], c.leaf_fingerprint, c.not_after
			   FROM unnest($2::text[]) AS k(key_id)
			   LEFT JOIN code_signing_key_states st ON st.tenant_id = $1 AND st.key_id = k.key_id
			   LEFT JOIN code_signing_key_certificates c ON c.tenant_id = $1 AND c.key_id = k.key_id AND c.detached_at IS NULL
			  ORDER BY k.key_id`, tenantID, keyIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				rec      CodeSigningKeyRecord
				disabled *bool
				reason   *string
				by       *string
				at       *time.Time
				leaf     []byte
				fp       *string
			)
			if err := rows.Scan(&rec.KeyID, &disabled, &reason, &by, &at, &leaf, &fp, &rec.NotAfter); err != nil {
				return err
			}
			if disabled != nil {
				rec.State = &CodeSigningKeyState{TenantID: tenantID, KeyID: rec.KeyID, Disabled: *disabled, Reason: deref(reason), ChangedBy: deref(by)}
				if at != nil {
					rec.State.ChangedAt = *at
				}
			}
			rec.LeafDER, rec.LeafFingerprint = leaf, deref(fp)
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return s.fillCodeSigningLastUse(ctx, tx, tenantID, out)
	})
	return out, err
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s *Store) fillCodeSigningLastUse(ctx context.Context, tx pgx.Tx, tenantID string, records []CodeSigningKeyRecord) error {
	rows, err := tx.Query(ctx,
		`SELECT updated_at, response FROM code_signing_operations
		  WHERE tenant_id = $1 AND status = 'completed' AND mode = 'key'
		  ORDER BY updated_at DESC LIMIT $2`, tenantID, lastUseWindow)
	if err != nil {
		return err
	}
	defer rows.Close()
	index := make(map[string]int, len(records))
	for i, rec := range records {
		index[rec.KeyID] = i
	}
	for rows.Next() {
		var at time.Time
		var response []byte
		if err := rows.Scan(&at, &response); err != nil {
			return err
		}
		var answer struct {
			KeyID string `json:"key_id"`
		}
		if json.Unmarshal(response, &answer) != nil {
			continue
		}
		if i, ok := index[answer.KeyID]; ok && records[i].LastUsedAt == nil {
			used := at
			records[i].LastUsedAt = &used
		}
	}
	return rows.Err()
}
