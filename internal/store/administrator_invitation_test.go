// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestAdministratorInvitationReplayPreservesNewestGrant(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	at := time.Now().UTC().Truncate(time.Microsecond)
	issuerEventID := guuid.NewString()
	makeGrant := func(n byte) store.AdministratorInvitation {
		return store.AdministratorInvitation{ID: guuid.NewString(), IssuerRef: "issuer", SubjectRef: "invitee",
			IssuerMemberSequence: 1, IssuerCredentialID: issuerEventID, IssuedSequence: uint64(n),
			CommandDigest: bytes.Repeat([]byte{n}, 32), CodeHash: bytes.Repeat([]byte{n + 1}, 32),
			IssuedAt: at, ExpiresAt: at.Add(time.Hour)}
	}
	issue := func(tenant string, g store.AdministratorInvitation) error {
		return s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyAdministratorInvitationIssuedTx(ctx, tx, tenant, g)
		})
	}
	accept := func(tenant string, g store.AdministratorInvitation, seq uint64, at time.Time) error {
		return s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyAdministratorInvitationAcceptedTx(ctx, tx, tenant, g.ID, g.SubjectRef, seq, at, bytes.Repeat([]byte{42}, 32))
		})
	}
	old, newer := makeGrant(5), makeGrant(10)
	for _, g := range []store.AdministratorInvitation{newer, old, newer} {
		if err := issue(tenantA, g); err != nil {
			t.Fatal(err)
		}
	}
	if err := issue(tenantB, old); err != nil {
		t.Fatal(err)
	}
	if err := accept(tenantA, old, 11, at); !errors.Is(err, store.ErrInvitationUnavailable) {
		t.Fatalf("superseded link: %v", err)
	}
	if err := accept(tenantA, newer, 12, newer.ExpiresAt); !errors.Is(err, store.ErrInvitationUnavailable) {
		t.Fatalf("expired link: %v", err)
	}
	wrong := newer
	wrong.SubjectRef = "other"
	if err := accept(tenantA, wrong, 12, at); !errors.Is(err, store.ErrInvitationUnavailable) {
		t.Fatalf("other subject: %v", err)
	}
	if err := issue(tenantA, wrong); !errors.Is(err, store.ErrInvitationUnavailable) {
		t.Fatalf("different grant reused the same ID: %v", err)
	}
	// Concurrent replays and a second UUID using the same issuer command
	// reach different uniqueness indexes. Only the original receipt is valid.
	twin := newer
	twin.ID = guuid.NewString()
	start := make(chan struct{})
	results := make(chan error, 3)
	for _, candidate := range []store.AdministratorInvitation{newer, newer, twin} {
		go func() {
			<-start
			err := issue(tenantA, candidate)
			if candidate.ID == twin.ID && errors.Is(err, store.ErrInvitationUnavailable) {
				err = nil
			} else if candidate.ID == twin.ID && err == nil {
				err = errors.New("issuer command was reused by another grant")
			}
			results <- err
		}()
	}
	close(start)
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := accept(tenantA, newer, 12, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := issue(tenantA, newer); err != nil {
		t.Fatal(err)
	}
	if err := accept(tenantA, newer, 13, at); !errors.Is(err, store.ErrInvitationUnavailable) {
		t.Fatalf("accepted a second decision: %v", err)
	}
	if n, err := s.WriteReadModelSnapshots(ctx); err != nil || n != 2 {
		t.Fatalf("snapshots=%d err=%v", n, err)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM administrator_invitations WHERE tenant_id=$1`, tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	if err := accept(tenantA, newer, 14, at); !errors.Is(err, store.ErrInvitationUnavailable) {
		t.Fatal("restore reopened a consumed grant", err)
	}
	for tenant, want := range map[string]store.AdministratorInvitation{tenantA: newer, tenantB: old} {
		err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			got, err := s.CurrentAdministratorInvitationTx(ctx, tx, tenant, want.SubjectRef)
			if err != nil {
				return err
			}
			if got.ID != want.ID || (got.AcceptedAt != nil) != (tenant == tenantA) {
				t.Errorf("wrong effective grant or consumption in %s", tenant)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
