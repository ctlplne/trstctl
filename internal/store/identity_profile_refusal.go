// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// MaxProfileRefusalBytes bounds the sentence kept for a refused issuance.
const MaxProfileRefusalBytes = 512

// ProfileRefusal is the rule of a certificate profile that refused an identity's
// request, as the audited profile decision recorded it. The sentence comes from
// trstctl's own profile check; no other error text is ever kept here.
type ProfileRefusal struct {
	Profile string    `json:"profile"`
	Version int       `json:"version,omitempty"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

// BoundProfileRefusalReason cuts a sentence to MaxProfileRefusalBytes at a character
// boundary.
func BoundProfileRefusalReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if len(reason) <= MaxProfileRefusalBytes {
		return reason
	}
	cut := MaxProfileRefusalBytes
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut]
}

// ApplyProfileRefusalTx is only called by the projection of a profile decision. A
// refusal replaces the one before it; an allowed issuance clears it.
func (s *Store) ApplyProfileRefusalTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, refusal *ProfileRefusal) error {
	var raw []byte
	if refusal != nil {
		var err error
		if raw, err = json.Marshal(refusal); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE identities SET profile_refusal = $3::jsonb
		WHERE tenant_id = $1 AND id = $2 AND profile_refusal IS DISTINCT FROM $3::jsonb`, tenantID, identityID, raw)
	return err
}

// ProfileRefusals reads the refusal of each identity that has one.
func (s *Store) ProfileRefusals(ctx context.Context, tenantID string, ids []string) (map[string]ProfileRefusal, error) {
	out := make(map[string]ProfileRefusal, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, profile_refusal FROM identities
			WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND profile_refusal IS NOT NULL`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				return err
			}
			var refusal ProfileRefusal
			if json.Unmarshal(raw, &refusal) == nil {
				out[id] = refusal
			}
		}
		return rows.Err()
	})
	return out, err
}
