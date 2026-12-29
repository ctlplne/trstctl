// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

func preLoginRow(id, ip string) store.OIDCPreLogin {
	d := func(v string) []byte { return crypto.SHA256Sum([]byte(v)) }
	return store.OIDCPreLogin{IDDigest: d(id), StateDigest: d("s" + id), NonceDigest: d("n" + id), VerifierDigest: d("v" + id),
		ClientIP: ip, ReturnTo: "/certificates", Reauth: true}
}

func TestOIDCPreLoginIsUsedOnceAcrossConcurrentCallers(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	row := preLoginRow("one", "198.51.100.1")
	if err := s.CreateOIDCPreLogin(ctx, row, 10*time.Minute, 100, 10); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.ConsumeOIDCPreLogin(ctx, row.IDDigest)
			if err == nil && (!got.Reauth || got.ReturnTo != "/certificates" || got.ClientIP != "198.51.100.1" || got.StartedAt.IsZero()) {
				err = errors.New("the record lost a field")
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	accepted := 0
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, store.ErrOIDCPreLoginNotFound) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("%d callers accepted one answer, want 1", accepted)
	}
}

func TestOIDCPreLoginExpiresAndIsBounded(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	expiring := preLoginRow("expiring", "198.51.100.2")
	if err := s.CreateOIDCPreLogin(ctx, expiring, time.Second, 100, 10); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if _, err := s.ConsumeOIDCPreLogin(ctx, expiring.IDDigest); !errors.Is(err, store.ErrOIDCPreLoginNotFound) {
		t.Fatalf("an expired start was accepted: %v", err)
	}
	for _, id := range []string{"a", "b"} {
		if err := s.CreateOIDCPreLogin(ctx, preLoginRow(id, "198.51.100.3"), time.Minute, 100, 2); err != nil {
			t.Fatal(err)
		}
	}
	var capacity store.OIDCPreLoginCapacityError
	err := s.CreateOIDCPreLogin(ctx, preLoginRow("c", "198.51.100.3"), time.Minute, 100, 2)
	if !errors.As(err, &capacity) || capacity.RetryAfter <= 0 || capacity.RetryAfter > time.Minute {
		t.Fatalf("per-source limit: %v", err)
	}
	if err := s.CreateOIDCPreLogin(ctx, preLoginRow("d", "198.51.100.4"), time.Minute, 100, 2); err != nil {
		t.Fatalf("another source is refused: %v", err)
	}
	if err := s.CreateOIDCPreLogin(ctx, preLoginRow("e", "198.51.100.5"), time.Minute, 3, 2); !errors.As(err, &capacity) {
		t.Fatalf("total limit: %v", err)
	}
}

// Whoever has one IPv6 address has the /64 around it. They count as one source, and a neighbor
// network does not count.
func TestOIDCPreLoginCountsAnIPv6NetworkAsOneSource(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2:ffff:1:2:3"} {
		if err := s.CreateOIDCPreLogin(ctx, preLoginRow(string(rune('m'+i)), ip), time.Minute, 100, 2); err != nil {
			t.Fatal(err)
		}
	}
	var capacity store.OIDCPreLoginCapacityError
	if err := s.CreateOIDCPreLogin(ctx, preLoginRow("p", "2001:db8:1:2:abcd::9"), time.Minute, 100, 2); !errors.As(err, &capacity) {
		t.Fatalf("a third address of one /64: %v, want the per-source limit", err)
	}
	for id, ip := range map[string]string{"q": "2001:db8:1:3::1", "r": "198.51.100.77", "s": "unknown"} {
		if err := s.CreateOIDCPreLogin(ctx, preLoginRow(id, ip), time.Minute, 100, 2); err != nil {
			t.Fatalf("%s is refused: %v", ip, err)
		}
	}
}
