// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/eventstest"
)

// C0370: a grant keeps the customer's consent rule from when it was
// requested. Switching the rule off or lowering it afterwards does not
// release a pending grant.
func TestC0370LoweredTenantPolicyDoesNotReleasePendingGrant(t *testing.T) {
	ctx := context.Background()
	consent := &fakeTenantConsent{require: true, approvals: 2, decisions: map[string][]TenantConsentDecision{}}
	svc := breakGlassService(t)
	svc.tenantConsent = consent
	op := providerOperator("op-1")
	grant := requestGrant(t, svc)
	if !grant.PolicyConsentRequired || grant.PolicyConsentApprovals != 2 {
		t.Fatalf("grant recorded policy required=%v approvals=%d, want true/2", grant.PolicyConsentRequired, grant.PolicyConsentApprovals)
	}
	for _, approver := range []string{"approver-a", "approver-b"} {
		if _, err := svc.ConsentBreakGlass(ctx, providerOperator(approver), "tenant-x", grant.ID, true); err != nil {
			t.Fatalf("provider consent %s: %v", approver, err)
		}
	}
	consent.require = false // one access:write holder switches the rule off
	if _, err := svc.BreakGlassResults(ctx, op, grant.ID); !errors.Is(err, ErrBreakGlassTenantConsentPending) {
		t.Fatalf("results after the rule was switched off = %v, want pending", err)
	}
	consent.require, consent.approvals = true, 1 // or lowers it to one
	consent.decisions[grant.ID] = []TenantConsentDecision{{Subject: "mallory@customer.test", Approve: true, DecidedAt: time.Now()}}
	if _, err := svc.BreakGlassResults(ctx, op, grant.ID); !errors.Is(err, ErrBreakGlassTenantConsentPending) {
		t.Fatalf("results after the rule was lowered to one = %v, want pending", err)
	}
	consent.decisions[grant.ID] = append(consent.decisions[grant.ID], TenantConsentDecision{Subject: "bob@customer.test", Approve: true, DecidedAt: time.Now()})
	if _, err := svc.BreakGlassResults(ctx, op, grant.ID); err != nil {
		t.Fatalf("results with the originally required two approvals: %v", err)
	}
	// A stricter rule set later still applies, and an older grant with no
	// recorded rule follows the live one alone.
	if got := (tenantConsentStanding{required: true, needed: 3}).atLeast(grant); got.needed != 3 {
		t.Fatalf("stricter live rule lowered to %d", got.needed)
	}
	if got := (tenantConsentStanding{}).atLeast(BreakGlassGrant{}); got.required {
		t.Fatal("a grant recorded before the policy fields gained a requirement")
	}
}

// C0370: the recorded rule is stored with the grant and read back.
func TestC0370GrantPolicyIsProjectedAndRead(t *testing.T) {
	ctx := context.Background()
	st := openProviderStore(t)
	truncateProviderAuthority(t, st)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	mutations := NewEventMutationSink(log, NewAuthorityProjection(st))
	customer := CustomerID("c0370-policy-test")
	now := time.Date(2026, 12, 4, 7, 0, 0, 0, time.UTC)
	grant := BreakGlassGrant{ID: "c0370-grant", TenantID: customer, OperatorID: "requester", OperatorEmail: "oncall@provider.example",
		Reason: "incident", RequestedAt: now, ExpiresAt: now.Add(time.Hour),
		PolicyConsentRequired: true, PolicyConsentApprovals: 3}
	if _, err := mutations.Append(ctx, "request", AuditBreakGlassRequested, customer, AuthorityEvent{Grant: &grant,
		Audit: AuditEvent{Type: AuditBreakGlassRequested, TenantID: customer, OperatorID: "requester", GrantID: grant.ID, Reason: grant.Reason, At: now}}); err != nil {
		t.Fatal(err)
	}
	got, err := NewPGStore(st).BreakGlassGrant(ctx, grant.ID)
	if err != nil || !got.PolicyConsentRequired || got.PolicyConsentApprovals != 3 {
		t.Fatalf("stored grant = %+v %v, want the policy recorded at request time", got, err)
	}
}
