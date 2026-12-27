// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A renewal that has no certificate to start from ends at once: the identity says that
// its renewal failed and why, and the same command does not run again.
func TestRenewalWithoutACertificateEndsAndSaysWhy(t *testing.T) {
	ctx := t.Context()
	h := newIssuanceDispatcherHarness(t)
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.store.CreateIdentity(ctx, store.Identity{TenantID: h.tenant, Kind: store.KindX509Certificate, Name: "gone.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "deployed"
	if err := h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateRenewing, "due"); err != nil {
		t.Fatal(err)
	}
	renewals := orchestrator.DestinationScope{IncludePrefixes: []string{"ca.renew"}}
	if did, err := h.outbox.DispatchOneScoped(ctx, h.handler, renewals); !did {
		t.Fatalf("no renewal was dispatched: %v", err)
	}
	if did, err := h.outbox.DispatchOneScoped(ctx, h.handler, renewals); did || err != nil {
		t.Fatalf("the renewal runs again: did=%v err=%v", did, err)
	}
	after, err := h.store.GetIdentity(ctx, h.tenant, identity.ID)
	if err != nil || after.Status != "renewal_failed" {
		t.Fatalf("identity is %q: %v", after.Status, err)
	}
	failure, found, err := h.store.LatestRenewalFailure(ctx, h.tenant, identity.ID, false)
	if err != nil || !found || failure.Cause != store.RenewalCauseNoCertificate {
		t.Fatalf("cause: found=%v %q %v", found, failure.Cause, err)
	}
}
