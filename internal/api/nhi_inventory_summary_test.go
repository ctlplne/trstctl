// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// Many browsers ask for the totals of a large inventory at once and get one count. A small
// inventory is counted for every request, so that a change shows at once.
func TestTotalsOfALargeInventoryAreCountedOnceForManyBrowsers(t *testing.T) {
	var s nhiSummaries
	var mu sync.Mutex
	counts := map[string]int{}
	count := func(took time.Duration) func(context.Context, string) (nhiInventoryResponse, error) {
		return func(_ context.Context, tenant string) (nhiInventoryResponse, error) {
			mu.Lock()
			counts[tenant]++
			n := counts[tenant]
			mu.Unlock()
			time.Sleep(took)
			return nhiInventoryResponse{ItemsTotal: n, Items: []nhiInventoryItem{{ID: "row"}}}, nil
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := s.get(t.Context(), "large", count(slowNHICount+50*time.Millisecond))
			if err != nil || out.ItemsTotal != 1 || len(out.Items) != 0 {
				t.Errorf("totals = %+v, %v; want those of the one count, without rows", out, err)
			}
		}()
	}
	wg.Wait()
	for want := 1; want <= 2; want++ {
		if out, err := s.get(t.Context(), "small", count(0)); err != nil || out.ItemsTotal != want {
			t.Errorf("request %d for a small inventory = %+v, %v; want a count of its own", want, out, err)
		}
	}
	if counts["large"] != 1 {
		t.Errorf("the large inventory was counted %d times, want once", counts["large"])
	}
}

func TestAFailedCountIsNotKept(t *testing.T) {
	var s nhiSummaries
	busy := errors.New("busy")
	if _, err := s.get(t.Context(), "a", func(context.Context, string) (nhiInventoryResponse, error) {
		time.Sleep(slowNHICount + 10*time.Millisecond)
		return nhiInventoryResponse{}, busy
	}); !errors.Is(err, busy) {
		t.Fatalf("error = %v", err)
	}
	if out, err := s.get(t.Context(), "a", func(context.Context, string) (nhiInventoryResponse, error) {
		return nhiInventoryResponse{ItemsTotal: 7}, nil
	}); err != nil || out.ItemsTotal != 7 {
		t.Fatalf("after a failure: %+v, %v", out, err)
	}
}

// Home counts what is in use. The counts must not include what a renewal replaced, what was revoked or no
// scan finds any more, a root that a host trusts, or an identity that was retired.
func TestInventoryCountsOnlyWhatIsInUse(t *testing.T) {
	for status, want := range map[string]bool{
		"active": true, "superseded": false, "revoked": false, store.CertificateNotFound: false, store.CertificateTrustAnchor: false,
	} {
		if got := certificateInUse(store.Certificate{Status: status}, nil); got != want {
			t.Errorf("certificate %q in use = %v, want %v", status, got, want)
		}
	}
	if !certificateInUse(store.Certificate{Status: "superseded", Fingerprint: "f1"}, map[string]bool{"f1": true}) {
		t.Error("a certificate that a rollback put back into service is not counted")
	}
	for status, want := range map[string]bool{"deployed": true, "renewing": true, "revoked": true, "retired": false} {
		if got := identityInUse(store.Identity{Status: status}); got != want {
			t.Errorf("identity %q in use = %v, want %v", status, got, want)
		}
	}
}
