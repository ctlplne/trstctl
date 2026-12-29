// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/pem"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/store"
)

// A certificate for two names renews at its set time, again and again. Its requester holds the
// key and installs it by hand, so no delivery says whose it is, and the finished job of the
// renewal before, which does, is gone after a day.
func TestARenewalGoesOnWhenTheJobBeforeItIsGone(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx, names := t.Context(), []string{"www.example.test", "status.example.test"}
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "team", "web", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: names[0], OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateHostSubjectKey(names[0], names)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	sign := func() {
		t.Helper()
		for more := true; more; {
			if more, err = h.outbox.DispatchOneScoped(ctx, h.handler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca."}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := h.orch.TransitionWithSubjectCSR(ctx, h.tenant, identity.ID, orchestrator.StateIssued, "first certificate", "first",
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: key.CSRDER}))); err != nil {
		t.Fatal(err)
	}
	sign()
	if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateDeployed, "installed by hand"); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 3; n++ {
		if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateRenewing, "scheduled"); err != nil {
			t.Fatalf("renewal %d does not start: %v", n, err)
		}
		sign()
		after, err := h.store.GetIdentity(ctx, h.tenant, identity.ID)
		if err != nil {
			t.Fatal(err)
		}
		if certificates := len(dispatcherCertificates(t, h)); after.Status != string(orchestrator.StateDeployed) || certificates != n+1 {
			t.Fatalf("renewal %d ends with %s and %d certificates", n, after.Status, certificates)
		}
		// A day later.
		if _, err := outboxgc.New(h.store, time.Nanosecond).Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
