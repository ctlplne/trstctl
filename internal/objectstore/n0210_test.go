// SPDX-License-Identifier: BUSL-1.1

package objectstore_test

import (
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/objectstore/s3test"
)

// N0210: one tenant cannot hold more than half the in-flight slots, so another
// tenant's call still runs while the first tenant's are stalled.
func TestN0210OneTenantCannotTakeEveryInFlightSlot(t *testing.T) {
	srv := s3test.NewServer(t)
	store := srv.Open(t, func(o *objectstore.Options) { o.MaxInFlight = 4; o.Timeout = 2 * time.Second })
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	viewA, err := objectstore.ForTenant(t.Context(), store, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := objectstore.ForTenant(t.Context(), store, tenantB)
	if err != nil {
		t.Fatal(err)
	}
	srv.Seed("tenant/"+tenantA+"/x", []byte("x"))
	srv.Seed("tenant/"+tenantB+"/x", []byte("x"))
	release := srv.Stall("HEAD")
	defer release()
	for i := 0; i < 2; i++ {
		go func() { _, _ = viewA.Head(t.Context(), "x") }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(srv.Requests()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := viewA.Head(t.Context(), "x"); !errors.Is(err, objectstore.ErrBusy) {
		t.Fatalf("a third call by the same tenant = %v, want ErrBusy", err)
	}
	release()
	if _, err := viewB.Head(t.Context(), "x"); err != nil {
		t.Fatalf("another tenant was starved: %v", err)
	}
}
