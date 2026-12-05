// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/eventprotect"
)

// busyKeys refuses the first busy openings the way the store does while a
// writer holds the tenant's protection fence.
type busyKeys struct {
	inner EventProtectionKeys
	busy  atomic.Int32
	calls atomic.Int32
}

func (k *busyKeys) WithKey(ctx context.Context, ref eventprotect.KeyRef, fn func(seal.KeyWrapper) error) error {
	k.calls.Add(1)
	if k.busy.Add(-1) >= 0 {
		return fmt.Errorf("store: datastore busy: %w", eventprotect.ErrTenantAdmissionInUse)
	}
	return k.inner.WithKey(ctx, ref, fn)
}

// The projection tail reads the event a writer has just published while that
// writer still holds the tenant's protection fence. Opening is a read, so it
// waits the hold out instead of failing and stopping the tail (CI: the warm
// erased-lifetime tail stopped with "tenant event protection is in use").
func TestOpeningAProtectedEventWaitsOutABusyTenantFence(t *testing.T) {
	log, protection, _ := protectedStorageFixture(t)
	input := Event{ID: "open-busy-fence", Type: protectedStorageTestType,
		TenantID: "d59b4292-1adc-4d43-a405-781f95b1779c",
		Data:     []byte(`{"email":"open-busy@example.invalid"}`),
	}
	if _, err := log.Append(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	keys := &busyKeys{inner: protection.Keys}
	log.eventProtection.Keys = keys

	keys.busy.Store(3)
	got, found, err := log.EventByID(t.Context(), input.ID)
	if err != nil || !found || !bytes.Equal(got.Data, input.Data) {
		t.Fatalf("open after a busy fence: found=%v err=%v data=%q", found, err, got.Data)
	}
	if keys.calls.Load() < 4 {
		t.Fatalf("opened after %d key calls, want the busy refusals retried", keys.calls.Load())
	}

	// A canceled reader stops waiting at once.
	keys.busy.Store(1 << 20)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, err := log.EventByID(ctx, input.ID); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled open = %v, want the context's deadline", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("canceled open waited %s", waited)
	}
}
