// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// C0216: SAML-born sessions are found by digests of their IdP and NameID in
// every tenant that holds one, narrowed by the IssueInstant cutoff and the
// SessionIndex; another name, another IdP and a later session stay.
func TestC0216RevokeSAMLLocatedSessionsAcrossTenants(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenantA, tenantB = "0c0216a1-0000-4000-8b02-000000000000", "0c0216b2-0000-4000-8b02-000000000000"
	seedTenant(t, s, tenantA)
	seedTenant(t, s, tenantB)
	now := time.Now().UTC().Truncate(time.Second)
	h := func(c string) string { return strings.Repeat(c, 64) }
	idp, name, otherName, otherIdP := h("a"), h("b"), h("c"), h("d")
	mk := func(tenant, session, provider, nameHash, index string, created time.Time) {
		t.Helper()
		if err := s.CreateBrowserSession(ctx, store.BrowserSession{TenantID: tenant, SessionHash: h(session),
			SubjectHash: h("9"), ExpiresAt: now.Add(2 * time.Hour), CreatedAt: created, LastSeenAt: created,
			SAMLProviderHash: provider, SAMLNameHash: nameHash, SAMLLocatorIndexHash: index}); err != nil {
			t.Fatal(err)
		}
	}
	mk(tenantA, "1", idp, name, h("e"), now)                  // named index
	mk(tenantB, "2", idp, name, "", now)                      // another tenant, no index
	mk(tenantB, "3", idp, name, h("f"), now)                  // another index
	mk(tenantA, "4", idp, name, h("e"), now.Add(time.Minute)) // signed in after the request
	mk(tenantA, "5", idp, otherName, h("e"), now)             // another person
	mk(tenantA, "6", otherIdP, name, h("e"), now)             // another IdP
	mk(tenantA, "7", "", "", "", now)                         // not a SAML sign-in

	known, tenants, err := s.RevokeSAMLLocatedSessions(ctx, idp, name, h("e"), now, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if known != 4 || len(tenants) != 2 || tenants[0] != tenantA || tenants[1] != tenantB {
		t.Fatalf("known %d in %v, want 4 in both tenants", known, tenants)
	}
	for id, want := range map[string]struct {
		tenant  string
		revoked bool
	}{"1": {tenantA, true}, "2": {tenantB, true}, "3": {tenantB, false}, "4": {tenantA, false}, "5": {tenantA, false}, "6": {tenantA, false}, "7": {tenantA, false}} {
		got, err := s.GetBrowserSession(ctx, want.tenant, h(id))
		if err != nil || (got.RevokedAt != nil) != want.revoked {
			t.Fatalf("session %s revoked=%v err=%v, want %v", id, got.RevokedAt != nil, err, want.revoked)
		}
	}
	// No index: every session of the name up to the cutoff.
	if _, _, err := s.RevokeSAMLLocatedSessions(ctx, idp, name, "", now, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetBrowserSession(ctx, tenantB, h("3")); err != nil || got.RevokedAt == nil {
		t.Fatalf("a logout without an index left a session: %v", err)
	}
	if known, tenants, err := s.RevokeSAMLLocatedSessions(ctx, idp, h("0"), "", now, now); err != nil || known != 0 || len(tenants) != 0 {
		t.Fatalf("an unknown name: known %d tenants %v err %v", known, tenants, err)
	}
}
