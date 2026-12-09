// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestPasskeyChallengeReplicasShareOneDecision(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	scope := store.PasskeyScope{Purpose: "register", Binding: bytes.Repeat([]byte{1}, 32), Subject: "administrator", RPID: "console.example.org", Origin: "https://console.example.org"}
	command := guuid.NewString()
	makeChallenge := func(tenantID string, scope store.PasskeyScope, key string) (store.PasskeyChallenge, error) {
		return s.BeginPasskeyChallenge(ctx, tenantID, scope, key, bytes.Repeat([]byte{3}, 32))
	}
	first, err := makeChallenge(tenantA, scope, command)
	if err != nil || len(first.Nonce) != 32 || time.Until(first.ExpiresAt) > 5*time.Minute || time.Until(first.ExpiresAt) < 4*time.Minute {
		t.Fatalf("challenge creation or lifetime, err=%v", err)
	}
	second, err := makeChallenge(tenantA, scope, command)
	if err != nil || first.ID != second.ID || !bytes.Equal(first.Nonce, second.Nonce) {
		t.Fatalf("begin replay changed the challenge, err=%v", err)
	}
	other := scope
	other.Origin = "https://console.example.org:9443"
	if _, err := makeChallenge(tenantA, other, command); !errors.Is(err, store.ErrPasskeyCommandConflict) {
		t.Fatalf("changed origin with same key: %v", err)
	}
	apply := func(tenant string, sc store.PasskeyScope, id string, fn func(store.PasskeyChallenge) error) error {
		return s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			ch, err := s.TakePasskeyChallengeTx(ctx, tx, tenant, sc, id)
			if err != nil {
				return err
			}
			return fn(ch)
		})
	}
	unsent := func(store.PasskeyChallenge) error { t.Fatal("wrong ceremony reached verification"); return nil }
	if err := apply(tenantB, scope, first.ID, unsent); !errors.Is(err, store.ErrPasskeyChallengeUnavailable) {
		t.Fatal(err)
	}
	if err := apply(tenantA, other, first.ID, unsent); !errors.Is(err, store.ErrPasskeyChallengeUnavailable) {
		t.Fatal(err)
	}
	errVerify := errors.New("fixture: credential verification did not finish")
	if err := apply(tenantA, scope, first.ID, func(store.PasskeyChallenge) error { return errVerify }); !errors.Is(err, errVerify) {
		t.Fatal(err)
	}
	results := make(chan error, 4)
	var group sync.WaitGroup
	for range cap(results) {
		group.Go(func() {
			results <- apply(tenantA, scope, first.ID, func(ch store.PasskeyChallenge) error {
				if !bytes.Equal(ch.Nonce, first.Nonce) {
					return errors.New("wrong challenge")
				}
				return nil
			})
		})
	}
	group.Wait()
	close(results)
	var accepted int
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, store.ErrPasskeyChallengeUnavailable) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("%d accepted uses", accepted)
	}
	for _, key := range []string{command, guuid.NewString()} {
		ch, err := makeChallenge(tenantA, scope, key)
		if key == command {
			if !errors.Is(err, store.ErrPasskeyChallengeUnavailable) {
				t.Fatalf("spent begin replay = %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE webauthn_challenges SET issued_at=now()-interval '6 minutes',expires_at=now()-interval '1 minute' WHERE tenant_id=$1 AND id=$2`, tenantA, ch.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := apply(tenantA, scope, ch.ID, unsent); !errors.Is(err, store.ErrPasskeyChallengeUnavailable) {
			t.Fatalf("expired ceremony: %v", err)
		}
	}
}
