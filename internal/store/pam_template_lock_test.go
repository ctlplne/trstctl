// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestPAMTemplateContentionNeverReplaysTheMutation(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	calls := 0
	failAfterEntry := func() error {
		calls++
		return store.ErrPAMCatalogInUse
	}
	if err := s.WithPAMTemplateWriteLock(ctx, tenantA, failAfterEntry); !errors.Is(err, store.ErrPAMCatalogInUse) || calls != 1 {
		t.Fatalf("a callback returning busy ran %d times: %v", calls, err)
	}
	err := s.WithPAMCatalogLock(ctx, tenantA, func() error {
		unavailable := func() error { t.Error("entered while the catalog was held"); return nil }
		if err := s.WithPAMTemplateWriteLock(ctx, tenantA, unavailable); !errors.Is(err, store.ErrPAMCatalogInUse) {
			t.Fatalf("persistent contention: %v", err)
		}
		cancelled, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
		if err := s.WithPAMTemplateWriteLock(cancelled, tenantA, unavailable); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("request deadline while waiting for the catalog: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
