// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// A certificate gives its names to the identity whose request got it. A request key is free
// again after some days: when somebody sends the same key for an identity of their own, the
// records tie the certificate to both, and then it gives its names to neither.
func TestACertificateTiedToTwoIdentitiesGivesItsNamesToNeither(t *testing.T) {
	const (
		theirs, mine = "10000000-0000-4000-8000-0000000000a1", "10000000-0000-4000-8000-0000000000a2"
		owner, key   = "10000000-0000-4000-8000-0000000000b1", "first certificate of the payments team"
	)
	ctx, s := t.Context(), newStore(t)
	mustRegisterTenant(t, s, tenantA)
	o := orchestrator.NewOrchestrator(openLog(t), s, orchestrator.NewOutbox(s))
	issuedBy := func(identity string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO identity_transitions (tenant_id, identity_id, seq, from_state, to_state, event_type, reason, occurred_at, idempotency_key)
				VALUES ($1, $2, (SELECT count(*) + 1 FROM identity_transitions WHERE tenant_id = $1), 'requested', 'issued', 'identity.issued', 'first certificate', now(), $3)`, tenantA, identity, key)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name) VALUES ($1, $2, 'team', 'payments')`, owner, tenantA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO identities (id, tenant_id, kind, name, owner_id, status)
			SELECT id, $1, 'x509_certificate', 'www.example.test', $2, 'deployed' FROM unnest($3::uuid[]) AS id`, tenantA, owner, []string{theirs, mine})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(24 * time.Hour)
	ownerID := owner
	if _, err := o.RecordCertificate(ctx, tenantA, store.Certificate{OwnerID: &ownerID, Subject: "CN=www.example.test", SANs: []string{"www.example.test", "pay.example.test"},
		Serial: "01", Fingerprint: strings.Repeat("ab", 32), Source: "issued", NotAfter: &until, IssuanceIdempotencyKey: "issue:transition:" + key}); err != nil {
		t.Fatal(err)
	}
	holds := func(identity string) bool {
		t.Helper()
		held, err := orchestrator.HoldsNames(ctx, s, tenantA, identity, profile.AskedFromNames("www.example.test", "pay.example.test"))
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
	issuedBy(theirs)
	if !holds(theirs) || holds(mine) {
		t.Fatalf("the certificate gives its names to the payments team: %v, to somebody else with the same owner and name: %v", holds(theirs), holds(mine))
	}
	renews := func() int {
		t.Helper()
		certificates, err := orchestrator.CertificatesToRenew(ctx, s, tenantA, store.Identity{ID: mine, TenantID: tenantA, OwnerID: owner, Name: "www.example.test"})
		if err != nil {
			t.Fatal(err)
		}
		return len(certificates)
	}
	if n := renews(); n != 0 {
		t.Fatalf("a renewal follows %d certificates of somebody else", n)
	}
	issuedBy(mine)
	if holds(theirs) || holds(mine) {
		t.Fatalf("a certificate that is tied to two identities gives its names: %v, %v", holds(theirs), holds(mine))
	}
}

// A renewal that ran by itself has no request key, and its finished job is gone after a day. Its
// run stays and says whose certificate it made.
func TestTheRunOfARenewalSaysWhoseCertificateItMade(t *testing.T) {
	const (
		theirs, mine = "10000000-0000-4000-8000-0000000000c1", "10000000-0000-4000-8000-0000000000c2"
		owner        = "10000000-0000-4000-8000-0000000000d1"
	)
	ctx, s := t.Context(), newStore(t)
	mustRegisterTenant(t, s, tenantA)
	o := orchestrator.NewOrchestrator(openLog(t), s, orchestrator.NewOutbox(s))
	fingerprint, ownerID, until := strings.Repeat("cd", 32), owner, time.Now().Add(24*time.Hour)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name) VALUES ($1, $2, 'team', 'payments')`, owner, tenantA); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO identities (id, tenant_id, kind, name, owner_id, status)
			SELECT id, $1, 'x509_certificate', 'www.example.test', $2, 'renewal_failed' FROM unnest($3::uuid[]) AS id`, tenantA, owner, []string{theirs, mine}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO lifecycle_rotation_runs (id, tenant_id, identity_id, status, trigger, successor_fingerprint, created_at, updated_at)
			VALUES (gen_random_uuid(), $1, $2, 'failed', 'scheduled', $3, now(), now())`, tenantA, theirs, fingerprint)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.RecordCertificate(ctx, tenantA, store.Certificate{OwnerID: &ownerID, Subject: "CN=www.example.test", SANs: []string{"www.example.test", "pay.example.test"},
		Serial: "02", Fingerprint: fingerprint, Source: "issued", NotAfter: &until, IssuanceIdempotencyKey: "renew:0190a000-0000-7000-8000-000000000001"}); err != nil {
		t.Fatal(err)
	}
	for identity, want := range map[string]bool{theirs: true, mine: false} {
		held, err := orchestrator.HoldsNames(ctx, s, tenantA, identity, profile.AskedFromNames("www.example.test", "pay.example.test"))
		if err != nil || held != want {
			t.Errorf("identity %s holds the names of the renewed certificate: %v (%v), want %v", identity, held, err, want)
		}
		renews, err := orchestrator.CertificatesToRenew(ctx, s, tenantA, store.Identity{ID: identity, TenantID: tenantA, OwnerID: owner, Name: "www.example.test"})
		if err != nil || (len(renews) == 1) != want {
			t.Errorf("identity %s renews %d certificates (%v)", identity, len(renews), err)
		}
	}
}
