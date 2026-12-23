// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A renewal whose job used up its attempts leaves its identity in renewing. Only such a
// one is unfinished: not one that is still queued for the CA or a host, and not one that
// has just been accepted.
func TestUnfinishedRenewalsAreThoseWithNoWorkLeft(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	n := 0
	renewing := func(tenant string, since time.Duration, jobStatus, destination string) string {
		t.Helper()
		n++
		name := fmt.Sprintf("renewing-%d.example.test", n)
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenant, Kind: store.OwnerTeam, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		identity.Status = "renewing"
		if err := s.UpsertIdentity(ctx, identity); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]string{"identity_id": identity.ID})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO identity_transitions (tenant_id, identity_id, seq, from_state, to_state, event_type, occurred_at)
				VALUES ($1, $2, $3, 'deployed', 'renewing', 'identity.renewing', $4)`, tenant, identity.ID, n, now.Add(-since)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status) VALUES ($1, $2, $3, $4, $5)`,
				tenant, destination, payload, name, jobStatus)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return identity.ID
	}
	want := []string{
		renewing(tenantA, time.Hour, "failed", "ca.renew"),
		renewing(tenantA, time.Hour, "cancelled", "endpoint.renew"),
		renewing(tenantB, time.Hour, "failed", "ca.renew"),
	}
	renewing(tenantA, time.Hour, "pending", "ca.renew")
	renewing(tenantA, time.Hour, "processing", "endpoint.renew")
	renewing(tenantB, time.Minute, "failed", "ca.renew")

	stuck, err := s.UnfinishedRenewals(ctx, now.Add(-10*time.Minute), 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, renewal := range stuck {
		got = append(got, renewal.IdentityID)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("unfinished renewals = %v, want %v", got, want)
	}
	if first, err := s.UnfinishedRenewals(ctx, now.Add(-10*time.Minute), 1); err != nil || len(first) != 1 {
		t.Fatalf("one page holds %d renewals, %v", len(first), err)
	}
}

func TestRenewalFailuresCountSinceTheLastDeployment(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "failures"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: "failures.example.test", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"issuing_authority_source":"external","issuing_authority_id":"corp-adcs"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if none, err := s.RenewalFailuresForIdentity(ctx, tenantA, identity.ID); err != nil || none != (store.RenewalFailures{}) {
		t.Fatalf("an identity without a renewal = %+v, %v", none, err)
	}
	states := []string{"issued", "deployed", "renewing", "renewal_failed", "renewing", "deployed", "renewing", "renewal_failed", "renewing", "renewal_failed"}
	last := now
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		from := "requested"
		for i, to := range states {
			last = now.Add(time.Duration(i) * time.Minute)
			if _, err := tx.Exec(ctx, `INSERT INTO identity_transitions (tenant_id, identity_id, seq, from_state, to_state, event_type, occurred_at)
				VALUES ($1, $2, $3, $4, $5, 'identity.'||$5, $6)`, tenantA, identity.ID, i+1, from, to, last); err != nil {
				return err
			}
			from = to
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.RenewalFailuresForIdentity(ctx, tenantA, identity.ID)
	if err != nil || got.Count != 2 || !got.Last.Equal(last) || got.HeldByCA {
		t.Fatalf("failures since the last deployment = %+v, %v; want 2, the last at %s", got, err, last)
	}

	held := func(request int, authority, name, status string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO external_ca_held_issues (tenant_id, authority_id, ca_request_id, issue_key, request_binding, key_origin, dns_names, status, held_at, event_sequence)
				VALUES ($1, $2, $3::int, 'request-'||$3, 'binding', 'control_plane', ARRAY[$4], $5, now(), $3::int)`, tenantA, authority, request, name, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i, other := range []struct{ authority, name, status string }{
		{"another-ca", "failures.example.test", "held"}, {"corp-adcs", "other.example.test", "held"}, {"corp-adcs", "failures.example.test", "denied"},
	} {
		held(i+1, other.authority, other.name, other.status)
		if got, err := s.RenewalFailuresForIdentity(ctx, tenantA, identity.ID); err != nil || got.HeldByCA {
			t.Fatalf("a request %+v holds this identity's renewal: %+v, %v", other, got, err)
		}
	}
	held(9, "corp-adcs", "failures.example.test", "held")
	if got, err := s.RenewalFailuresForIdentity(ctx, tenantA, identity.ID); err != nil || !got.HeldByCA {
		t.Fatalf("the CA holds this identity's request, but its renewal reads %+v, %v", got, err)
	}
}

func TestNextShortRenewalDueIsTheFirstOfAManagedShortCertificate(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := s.SystemPool().Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, 'short') ON CONFLICT DO NOTHING`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	certificate := func(tenant, status string, life, left time.Duration, managed bool) {
		t.Helper()
		n++
		name := fmt.Sprintf("short-%d.example.test", n)
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenant, Kind: store.OwnerTeam, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		if managed {
			identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
			if err != nil {
				t.Fatal(err)
			}
			identity.Status = "deployed"
			if err := s.UpsertIdentity(ctx, identity); err != nil {
				t.Fatal(err)
			}
		}
		from, until := now.Add(left-life), now.Add(left)
		if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenant, OwnerID: &owner.ID, Subject: name, SANs: []string{name},
			Issuer: "local", Serial: fmt.Sprint(n), Fingerprint: fmt.Sprintf("%064d", n), Source: "issued", Status: "active", NotBefore: &from, NotAfter: &until}); err != nil {
			t.Fatal(err)
		}
		if status == "revoked" {
			if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
				return s.SetCertificateRevokedTx(ctx, tx, tenant, fmt.Sprintf("%064d", n), "superseded", now)
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	next := func(within time.Duration) (time.Duration, bool) {
		t.Helper()
		due, found, err := s.NextShortRenewalDue(ctx, now, within, 15*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			return 0, false
		}
		return due.Sub(now), true
	}
	certificate(tenantA, "active", 24*time.Hour, 8*time.Hour+time.Second, true)        // due in a second, but it has hours left
	certificate(tenantA, "active", 9*time.Minute, 3*time.Minute+time.Second, false)    // nobody renews it
	certificate(tenantA, "revoked", 9*time.Minute, 3*time.Minute+time.Second, true)    // not in this query's hands
	certificate(tenantA, "active", 9*time.Minute, 2*time.Minute, true)                 // due already: the sweep that asks has seen it
	certificate(tenantA, "active", 12*time.Minute, 4*time.Minute+50*time.Second, true) // due in 50 s
	if got, found := next(time.Minute); !found || got != 50*time.Second {
		t.Fatalf("next = %s, %v; want 50s", got, found)
	}
	certificate(tenantB, "active", 6*time.Minute, 2*time.Minute+20*time.Second, true) // another tenant's, due in 20 s
	if got, found := next(time.Minute); !found || got != 20*time.Second {
		t.Fatalf("next = %s, %v; want 20s", got, found)
	}
	if got, found := next(15 * time.Second); found {
		t.Fatalf("a certificate due in 20s is due within 15s: %s", got)
	}
}
