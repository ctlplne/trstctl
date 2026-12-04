// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// M0042: a LogoutRequest that names a SessionIndex ends only the session
// signed in under it; a session with no recorded index keeps the subject-wide
// behavior.
func TestM0042RevokeBySessionIndexEndsOnlyThatSession(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant = "00420000-0000-4000-8b02-000000000000"
	seedTenant(t, s, tenant)
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(hash, index string) {
		t.Helper()
		if err := s.CreateBrowserSession(ctx, store.BrowserSession{TenantID: tenant, SessionHash: strings.Repeat(hash, 64),
			SubjectHash: strings.Repeat("9", 64), ExpiresAt: now.Add(time.Hour), CreatedAt: now, LastSeenAt: now,
			SAMLSessionIndexHash: index}); err != nil {
			t.Fatal(err)
		}
	}
	mk("1", strings.Repeat("a", 64))
	mk("2", strings.Repeat("b", 64))
	mk("3", "")
	if err := s.RevokeBrowserSessionsBySubjectCreatedBefore(ctx, tenant, strings.Repeat("9", 64),
		strings.Repeat("a", 64), now, now); err != nil {
		t.Fatal(err)
	}
	for hash, want := range map[string]bool{"1": true, "2": false, "3": true} {
		got, err := s.GetBrowserSession(ctx, tenant, strings.Repeat(hash, 64))
		if err != nil || (got.RevokedAt != nil) != want {
			t.Fatalf("session %s revoked=%v err=%v, want %v", hash, got.RevokedAt != nil, err, want)
		}
	}
}
