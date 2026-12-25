// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Each line of Home counts the sites that its list shows, and a reader who may not read owners
// gets no owner lines at all.
func TestHomeAttentionCountsWhatItsListShows(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const ownerID = "23000000-0000-4000-8000-000000000001"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "home"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE owners SET ownership_verified_at = $3 WHERE tenant_id = $1 AND id = $2`, tenantA, ownerID, now.Add(-200*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for id, row := range map[string]struct{ status, attrs string }{
		"23000000-0000-4000-8000-000000000011": {"renewal_failed", `{}`},
		"23000000-0000-4000-8000-000000000012": {"deployed", `{"renewal_paused":{"t1":{"reason":"rollback"}}}`},
		"23000000-0000-4000-8000-000000000013": {"deployed", `{}`},
	} {
		if err := s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenantA, OwnerID: ownerID, Name: id, Kind: store.KindX509Certificate, Status: row.status, Attributes: []byte(row.attrs)}); err != nil {
			t.Fatal(err)
		}
	}
	// What an endpoint was last proved to serve decides, not what it served before.
	served := func(n int, name, last, status, reason string, ends time.Time) {
		t.Helper()
		site := fmt.Sprintf("23000000-0000-4000-8000-0000000001%02d", n)
		if err := s.UpsertIdentity(ctx, store.Identity{ID: site, TenantID: tenantA, OwnerID: ownerID, Name: name, Kind: store.KindX509Certificate, Status: "deployed", Attributes: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			for step, cert := range []struct {
				fingerprint, status, reason string
				ends                        time.Time
			}{{name + "-first", "superseded", "", now.Add(-48 * time.Hour)}, {last, status, reason, ends}} {
				if _, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, owner_id, subject, fingerprint, source, status, revocation_reason, not_before, not_after)
					VALUES (gen_random_uuid(), $1, $2, $3, $4, 'issued', $5, $6, $7::timestamptz - interval '90 days', $7)`,
					tenantA, ownerID, "CN="+name, cert.fingerprint, cert.status, cert.reason, cert.ends); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, fingerprint, status, idempotency_key, created_at, updated_at)
					VALUES (gen_random_uuid(), $1, $2::uuid, 'connector.deploy', 'nginx', $3, $4, 'verified', $4, $5, $5)`,
					tenantA, site, name, cert.fingerprint, now.Add(time.Duration(step-2)*time.Hour)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	served(1, "well.example.test", "well-now", "active", "", now.Add(48*time.Hour))
	served(2, "ended.example.test", "ended-now", "active", "", now.Add(-24*time.Hour))
	served(3, "longer-ended.example.test", "longer-ended-now", "superseded", "", now.Add(-36*time.Hour))
	served(4, "revoked.example.test", "revoked-now", "revoked", "keyCompromise", now.Add(48*time.Hour))
	served(5, "closed.example.test", "closed-now", "revoked", "cessationOfOperation", now.Add(48*time.Hour))

	cadence := 90 * 24 * time.Hour
	got, err := s.HomeAttention(ctx, tenantA, now, cadence, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.RenewalsFailed != 1 || got.RenewalsHeld != 1 || got.OwnersLapsed != 1 || got.LapsedSites != 8 || got.EndedServed.Count != 2 || got.RevokedServed != 1 ||
		got.EndedServed.FirstEndsAt == nil || !got.EndedServed.FirstEndsAt.Equal(now.Add(-36*time.Hour).Truncate(time.Microsecond)) {
		t.Fatalf("counts: %+v", got)
	}
	for kind, want := range map[string]int{store.HomeEnded: got.EndedServed.Count, store.HomeRevoked: got.RevokedServed, store.HomeFailed: got.RenewalsFailed, store.HomeHeld: got.RenewalsHeld, store.HomeLapsed: got.LapsedSites} {
		list, err := s.ListIdentitiesPageForAttention(ctx, tenantA, kind, now, cadence, "", 100)
		if err != nil || len(list) != want {
			t.Fatalf("%s list: %d rows, want %d (%v)", kind, len(list), want, err)
		}
	}
	hidden, err := s.HomeAttention(ctx, tenantA, now, cadence, false)
	if err != nil || hidden.OwnersLapsed != 0 || hidden.LapsedSites != 0 {
		t.Fatalf("owner lines without the right: %+v %v", hidden, err)
	}
}
