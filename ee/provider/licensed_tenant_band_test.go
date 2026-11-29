// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

func TestProviderProvisionSerializesLicensedTenantBand(t *testing.T) {
	st, _, sink := isolatedTemplateFixture(t)
	firstID := CustomerID("licensed-first")
	secondID := CustomerID("licensed-second")
	entered := make(chan struct{})
	release := make(chan struct{})
	sink.projection.applyHook = func(_ context.Context, event events.Event) error {
		if event.Type == AuditTenantProvisioned && event.TenantID == firstID {
			close(entered)
			<-release
		}
		return nil
	}
	svc := NewService(Config{License: providerLicense(t, 1), Store: NewPGStore(st), Mutations: sink,
		Delegations: fullyDelegated("op-1", firstID, secondID)})
	op := providerOperator("op-1")
	first := make(chan error, 1)
	go func() {
		_, err := svc.Provision(ContextWithMutationKey(t.Context(), "licensed-first"), op,
			ProvisionRequest{Slug: "licensed-first", Name: "First"})
		first <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("first customer did not reach projection")
	}
	second := make(chan error, 1)
	go func() {
		_, err := svc.Provision(ContextWithMutationKey(t.Context(), "licensed-second"), op,
			ProvisionRequest{Slug: "licensed-second", Name: "Second"})
		second <- err
	}()
	select {
	case err := <-second:
		close(release)
		t.Fatalf("second customer completed before the first: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first provision: %v", err)
	}
	if err := <-second; !errors.Is(err, ErrTenantBandExhausted) {
		t.Fatalf("second provision = %v; want licensed band refusal", err)
	}
	count, err := NewPGStore(st).CountBillableTenants(t.Context())
	if err != nil || count != 1 {
		t.Fatalf("licensed tenant count = %d, %v; want 1", count, err)
	}
}

func TestProviderProvisionReplaysAdmittedCustomerAtBandLimit(t *testing.T) {
	st, _, sink := isolatedTemplateFixture(t)
	id := CustomerID("licensed-replay")
	svc := NewService(Config{License: providerLicense(t, 1), Store: NewPGStore(st), Mutations: sink,
		Clock: fixedClock(), Delegations: fullyDelegated("op-1", id)})
	ctx := ContextWithMutationKey(t.Context(), "licensed-replay")
	command := ProvisionRequest{Slug: "licensed-replay", Name: "Licensed Replay"}
	first, err := svc.Provision(ctx, providerOperator("op-1"), command)
	if err != nil {
		t.Fatalf("initial provision: %v", err)
	}
	replayed, err := svc.Provision(ctx, providerOperator("op-1"), command)
	if err != nil || replayed.ID != first.ID {
		t.Fatalf("admitted replay = %+v, %v; want original customer", replayed, err)
	}
}
