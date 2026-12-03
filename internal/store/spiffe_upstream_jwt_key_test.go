// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A205: published SPIRE JWT keys project per tenant; a replay converges, a
// later publication may only taint a key, a different key under a published
// ID is refused, and expired keys leave the list.
func TestSPIFFEUpstreamJWTKeysProjectPerTenant(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	later, past := now.Add(time.Hour), now.Add(-time.Minute)
	// Key IDs no other test in this package uses: the database is shared.
	keyA := store.SPIFFEUpstreamJWTKey{TenantID: tenantA, KeyID: "a205-server-a", PublicKeyDER: []byte{0x30, 0x59, 0xa1},
		ExpiresAt: &later, TrustDomain: "a205.test", CAID: "ca-1", ApprovalID: "approval-1",
		PublishedBy: "spire-upstream", PublishedAt: now, UpdatedAt: now, EventSequence: 205001}
	keyB := store.SPIFFEUpstreamJWTKey{TenantID: tenantA, KeyID: "a205-server-b", PublicKeyDER: []byte{0x30, 0x59, 0xb1},
		ExpiresAt: &later, TrustDomain: "a205.test", CAID: "ca-1", ApprovalID: "approval-1",
		PublishedBy: "spire-upstream", PublishedAt: now.Add(time.Second), UpdatedAt: now, EventSequence: 205002}
	expired := store.SPIFFEUpstreamJWTKey{TenantID: tenantA, KeyID: "a205-expired", PublicKeyDER: []byte{0x30, 0x59, 0xc1},
		ExpiresAt: &past, TrustDomain: "a205.test", CAID: "ca-1", ApprovalID: "approval-1",
		PublishedBy: "spire-upstream", PublishedAt: now, UpdatedAt: now, EventSequence: 205003}
	apply := func(k store.SPIFFEUpstreamJWTKey) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplySPIFFEUpstreamJWTKeyPublishedTx(ctx, tx, k) })
	}
	for _, k := range []store.SPIFFEUpstreamJWTKey{keyA, keyB, expired, keyA} {
		if err := apply(k); err != nil {
			t.Fatalf("apply %s: %v", k.KeyID, err)
		}
	}
	listed, err := s.ListSPIFFEUpstreamJWTKeys(ctx, tenantA, now, nil, true)
	if err != nil || len(listed) != 2 || listed[0].KeyID != "a205-server-a" || listed[1].KeyID != "a205-server-b" ||
		!bytes.Equal(listed[0].PublicKeyDER, keyA.PublicKeyDER) || listed[0].TrustDomain != "a205.test" {
		t.Fatalf("listed = %+v, %v", listed, err)
	}
	if others, err := s.ListSPIFFEUpstreamJWTKeys(ctx, tenantB, now, nil, true); err != nil || len(others) != 0 {
		t.Fatalf("tenant B sees %+v, %v", others, err)
	}

	tainted := keyA
	tainted.Tainted, tainted.EventSequence = true, 205004
	if err := apply(tainted); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSPIFFEUpstreamJWTKey(ctx, tenantA, "a205-server-a"); err != nil || !got.Tainted || got.EventSequence != 205004 {
		t.Fatalf("after tainting = %+v, %v", got, err)
	}
	// Untainting is not a change a publication can make.
	untainted := keyA
	untainted.EventSequence = 205005
	if err := apply(untainted); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetSPIFFEUpstreamJWTKey(ctx, tenantA, "a205-server-a"); !got.Tainted {
		t.Fatal("a later publication untainted the key")
	}
	other := keyA
	other.PublicKeyDER, other.EventSequence = []byte{0x30, 0x59, 0xff}, 205006
	if err := apply(other); !errors.Is(err, store.ErrSPIFFEUpstreamJWTKeyConflict) {
		t.Fatalf("a different key under a published ID = %v", err)
	}
	if _, err := s.GetSPIFFEUpstreamJWTKey(ctx, tenantA, "a205-missing"); !store.IsNotFound(err) {
		t.Fatalf("missing key = %v", err)
	}
}

// N0025: a key is served only to its own trust domain, never as the
// operator view without asking for it, and not at all once revoked; a key
// published before the binding (no trust domain) is not served until a
// publication under an approval adopts it; a replay converges.
func TestSPIFFEUpstreamJWTKeysAreBoundToATrustDomainN0025(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	later := now.Add(time.Hour)
	mk := func(kid, domain string, seq uint64) store.SPIFFEUpstreamJWTKey {
		k := store.SPIFFEUpstreamJWTKey{TenantID: tenantA, KeyID: kid, PublicKeyDER: append([]byte{0x30, 0x59}, kid...),
			ExpiresAt: &later, PublishedBy: "n0025-" + domain, PublishedAt: now, UpdatedAt: now, EventSequence: seq}
		if domain != "" {
			k.TrustDomain, k.CAID, k.ApprovalID = domain, "ca-"+domain, "approval-"+domain
		}
		return k
	}
	apply := func(k store.SPIFFEUpstreamJWTKey) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplySPIFFEUpstreamJWTKeyPublishedTx(ctx, tx, k) })
	}
	revoke := func(kid string, seq uint64) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplySPIFFEUpstreamJWTKeyRevokedTx(ctx, tx, tenantA, kid, "n0025-admin", "compromised", now, seq)
		})
	}
	dev, prod, legacy := mk("n0025-dev", "dev.test", 250001), mk("n0025-prod", "prod.test", 250002), mk("n0025-legacy", "", 250003)
	for _, k := range []store.SPIFFEUpstreamJWTKey{dev, prod, legacy, dev} {
		if err := apply(k); err != nil {
			t.Fatalf("apply %s: %v", k.KeyID, err)
		}
	}
	ids := func(keys []store.SPIFFEUpstreamJWTKey) string {
		// The database is shared with the A205 test above: look at this test's keys.
		out := ""
		for _, k := range keys {
			if strings.HasPrefix(k.KeyID, "n0025-") {
				out += k.KeyID + ","
			}
		}
		return out
	}
	list := func(domains []string, all bool) string {
		keys, err := s.ListSPIFFEUpstreamJWTKeys(ctx, tenantA, now, domains, all)
		if err != nil {
			t.Fatal(err)
		}
		return ids(keys)
	}
	if got := list([]string{"dev.test"}, false); got != "n0025-dev," {
		t.Fatalf("dev.test list = %q", got)
	}
	if got := list(nil, false); got != "" {
		t.Fatalf("an empty scope listed %q; it must list nothing", got)
	}
	if got := list(nil, true); got != "n0025-dev,n0025-prod," {
		t.Fatalf("the operator list = %q; the unattributed key must not be served", got)
	}
	if byPublisher, inDomain, err := s.CountLiveSPIFFEUpstreamJWTKeys(ctx, tenantA, "dev.test", "n0025-dev.test", now); err != nil || byPublisher != 1 || inDomain != 1 {
		t.Fatalf("live count = %d/%d, %v", byPublisher, inDomain, err)
	}

	// The same ID cannot be taken over by another publisher or trust domain.
	takeover := dev
	takeover.TrustDomain, takeover.PublishedBy, takeover.EventSequence = "prod.test", "n0025-prod.test", 250010
	if err := apply(takeover); !errors.Is(err, store.ErrSPIFFEUpstreamJWTKeyConflict) {
		t.Fatalf("a takeover of a published key ID = %v", err)
	}
	// An unattributed key is adopted by a publication under an approval.
	adopt := mk("n0025-legacy", "dev.test", 250003)
	adopt.EventSequence = 250011
	if err := apply(adopt); err != nil {
		t.Fatal(err)
	}
	if got := list([]string{"dev.test"}, false); got != "n0025-dev,n0025-legacy," {
		t.Fatalf("after adoption dev.test list = %q", got)
	}
	// Revocation removes a key for good, converges on replay, and a later
	// publication cannot bring it back.
	if err := revoke("n0025-dev", 250020); err != nil {
		t.Fatal(err)
	}
	if err := revoke("n0025-dev", 250021); err != nil {
		t.Fatal(err)
	}
	if got := list(nil, true); got != "n0025-legacy,n0025-prod," {
		t.Fatalf("after the revocation the operator list = %q", got)
	}
	got, err := s.GetSPIFFEUpstreamJWTKey(ctx, tenantA, "n0025-dev")
	if err != nil || got.RevokedAt == nil || got.RevokedBy != "n0025-admin" || got.RevokeReason != "compromised" || got.EventSequence != 250020 {
		t.Fatalf("revoked key = %+v, %v", got, err)
	}
	late := dev
	late.EventSequence = 250030
	if err := apply(late); err != nil {
		t.Fatal(err)
	}
	if got := list([]string{"dev.test"}, false); got != "n0025-legacy," {
		t.Fatalf("a publication after the revocation brought the key back: %q", got)
	}
	if others, err := s.ListSPIFFEUpstreamJWTKeys(ctx, tenantB, now, nil, true); err != nil || len(others) != 0 {
		t.Fatalf("tenant B sees %+v, %v", others, err)
	}
}
