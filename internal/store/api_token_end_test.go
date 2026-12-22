// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// A token's users hear in good time that it ends. The rule exists twice, for one token and
// as a count over all of them, and both have to say the same.
func TestAPITokensThatEndSoonAreReportedAndCounted(t *testing.T) {
	s := newStore(t)
	const tenant = "49900000-0000-4000-8000-000000000a01"
	const day = 24 * time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	var counted int64
	for i, token := range []struct {
		life, left time.Duration // zero life: the token never ends
		revoked    bool
		want       bool
	}{
		{life: 90 * day, left: 15 * day, want: false},
		{life: 90 * day, left: 14 * day, want: true},
		{life: 90 * day, left: time.Minute, want: true},
		{life: 90 * day, left: -time.Minute, want: false},
		{life: 90 * day, left: day, revoked: true, want: false},
		{life: 28 * day, left: 8 * day, want: false},
		{life: 28 * day, left: 7 * day, want: true},
		{life: 7 * day, left: day, want: true},
		{life: 6 * day, left: time.Hour, want: false},
		{want: false},
	} {
		record := store.APITokenRecord{CreatedAt: now.Add(-day)}
		if token.life > 0 {
			end := now.Add(token.left)
			record.ExpiresAt, record.CreatedAt = &end, end.Add(-token.life)
		}
		if token.revoked {
			record.RevokedAt = &now
		}
		if _, err := s.SystemPool().Exec(t.Context(), `INSERT INTO api_tokens (id, tenant_id, token_hash, subject, expires_at, created_at, revoked_at)
			VALUES (gen_random_uuid(), $1, $2, 'ci', $3, $4, $5)`, tenant, fmt.Sprintf("ends-soon-%d", i), record.ExpiresAt, record.CreatedAt, record.RevokedAt); err != nil {
			t.Fatal(err)
		}
		if got := record.EndsSoon(now); got != token.want {
			t.Errorf("a token with a life of %s and %s left (revoked %v): ends soon = %v, want %v", token.life, token.left, token.revoked, got, token.want)
		}
		if token.want {
			counted++
		}
		if got, err := s.APITokensEndingSoon(t.Context(), now); err != nil || got != counted {
			t.Errorf("after the token with a life of %s and %s left the count is %d (%v), want %d", token.life, token.left, got, err, counted)
		}
	}
}
