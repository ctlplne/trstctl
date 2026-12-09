// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestPasskeysKeepTheirMemberAndCounterAcrossRestore(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	const subject = "local-administrator"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.WithTenant(cleanup, tenantA, func(tx pgx.Tx) error {
			return s.ApplyLocalCredentialRemovedTx(cleanup, tx, tenantA, subject)
		}); err != nil {
			t.Errorf("cleaning up the test credential: %v", err)
		}
	})
	const rp = "console.example.org"
	now := time.Now().UTC().Truncate(time.Microsecond)
	handle, err := s.PasskeyRegistrationHandle(ctx, tenantA, subject, rp)
	if err != nil || len(handle) != 32 {
		t.Fatalf("registration user handle bytes=%d err=%v", len(handle), err)
	}
	record := store.LocalPasskey{RegistrationSequence: 10, RPID: rp, UserHandle: handle, CredentialID: []byte("authenticator-public-id"), SourceEventID: "registration-1", SealedVerifier: []byte("protected public verifier fixture"), RegisteredAt: now, Counter: 2}
	register := func(tx pgx.Tx) error {
		if err := s.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, Roles: []string{"admin"}, CreatedAt: now, UpdatedAt: now, Source: "local", EventSequence: 10}); err != nil {
			return err
		}
		if err := s.BindTenantMemberLoginSourceTx(ctx, tx, tenantA, subject, "local", ""); err != nil {
			return err
		}
		if err := s.ApplyLocalCredentialSetTx(ctx, tx, tenantA, subject, store.LocalCredential{SourceSchema: 3, SourceEventID: "existing-passphrase", SealedHash: []byte("protected fixture"), SetAt: now}); err != nil {
			return err
		}
		if err := s.CheckPasskeyRegistrationTx(ctx, tx, tenantA, subject, record); err != nil {
			return err
		}
		if err := s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, record); err != nil {
			return err
		}
		return s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, record)
	}
	if err := s.WithTenant(ctx, tenantA, register); err != nil {
		t.Fatal(err)
	}
	again, err := s.PasskeyRegistrationHandle(ctx, tenantA, subject, rp)
	if err != nil || !bytes.Equal(again, handle) {
		t.Fatal("second registration changed user handle", err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.CheckPasskeyRegistrationTx(ctx, tx, tenantA, subject, record); !errors.Is(err, store.ErrPasskeyRegistrationConflict) {
			t.Fatalf("duplicate credential admission=%v", err)
		}
		wrong := record
		wrong.UserHandle = bytes.Repeat([]byte{4}, 32)
		wrong.CredentialID = []byte("another-credential")
		if err := s.CheckPasskeyRegistrationTx(ctx, tx, tenantA, subject, wrong); !errors.Is(err, store.ErrPasskeyRegistrationConflict) {
			t.Fatalf("concurrent first handle admission=%v", err)
		}
		// The second unique index also participates in replay. A reused event
		// ID may never create another credential, even under another public ID.
		second := record
		second.CredentialID = []byte("another-public-id")
		if err := s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, second); !errors.Is(err, store.ErrPasskeyRegistrationConflict) {
			t.Fatalf("reused registration ID: %v", err)
		}
		for _, n := range []uint32{3, 2, 0} {
			if err := s.ApplyLocalPasskeyUsedTx(ctx, tx, tenantA, rp, record.SourceEventID, record.CredentialID, n); err != nil {
				return err
			}
		}
		return s.ApplyLocalPasskeyUsedTx(ctx, tx, tenantA, rp, "different-registration", record.CredentialID, 8)
	}); err != nil {
		t.Fatal(err)
	}
	check := func(tenant, rpID string, want bool) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			user, key, found, err := s.LocalPasskeyForAssertionTx(ctx, tx, tenant, rpID, record.CredentialID)
			if err != nil {
				return err
			}
			if found != want || found && (user != subject || key.Counter != 3 || key.SourceEventID != record.SourceEventID || !bytes.Equal(key.SealedVerifier, record.SealedVerifier) || !bytes.Equal(key.UserHandle, handle)) {
				t.Fatalf("tenant=%s rp=%s found=%t count=%d user=%q", tenant, rpID, found, key.Counter, user)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(tenantA, rp, true)
	check(tenantB, rp, false)
	check(tenantA, "renamed.example.org", false)
	if n, err := s.WriteReadModelSnapshots(ctx); err != nil || n != 2 {
		t.Fatalf("snapshot n=%d err=%v", n, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalCredentialRemovedTx(ctx, tx, tenantA, subject) }); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, false)
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, true)
	// A late offboarding event must not change a newer member. Actual
	// offboarding permanently removes the keys, even after later reactivation.
	for _, seq := range []uint64{9, 11, 12} {
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			m := store.TenantMember{TenantID: tenantA, Subject: subject, UpdatedAt: now, CreatedAt: now, Source: "local", EventSequence: seq}
			if seq == 12 {
				if err := s.ApplyTenantMemberUpsertedTx(ctx, tx, m); err != nil {
					return err
				}
				return s.BindTenantMemberLoginSourceTx(ctx, tx, tenantA, subject, "local", "")
			}
			return s.ApplyTenantMemberOffboardedTx(ctx, tx, m)
		}); err != nil {
			t.Fatal(err)
		}
		check(tenantA, rp, seq == 9)
	}
	// A catch-up reader can see the original registration after the member is
	// reactivated. Its sequence is covered by the retained revocation.
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, record) }); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, false)

	// Rehire may arrive before the older departure on a second reader.
	// Keep registrations newer than that departure and revoke older ones.
	record.SourceEventID = "registration-13"
	record.RegistrationSequence = 13
	record.Counter = 3
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, record); err != nil {
			return err
		}
		return s.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, CreatedAt: now, UpdatedAt: now, Source: "local", EventSequence: 16})
	}); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, true)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyTenantMemberOffboardedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: subject, UpdatedAt: now, EventSequence: 14})
	}); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, false)
	if n, err := s.WriteReadModelSnapshots(ctx); err != nil || n != 2 {
		t.Fatalf("revocation snapshot n=%d err=%v", n, err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, record) }); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, false)
	record.SourceEventID = "registration-17"
	record.RegistrationSequence = 17
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyLocalPasskeyRegisteredTx(ctx, tx, tenantA, subject, record) }); err != nil {
		t.Fatal(err)
	}
	check(tenantA, rp, true)
}
