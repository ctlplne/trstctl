// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestM0018ConsentRefusesTheRequestersOtherIdentity proves the two-person rule does not
// count one person who signed in under two raw subjects as two operators: an approver
// whose e-mail is the requester's is refused even with a different operator id.
func TestM0018ConsentRefusesTheRequestersOtherIdentity(t *testing.T) {
	ctx := context.Background()
	customer := CustomerID("m0018")
	svc := NewService(Config{License: providerLicense(t, 10), Store: NewMemStore(), Audit: &captureAudit{}, Clock: fixedClock(),
		Delegations: fullyDelegated("saml-subject-1", customer)})
	if _, err := svc.store.(*MemStore).CreateTenant(ctx, Tenant{ID: customer, Slug: "m0018", Name: "M", Status: TenantActive,
		CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	requester := Operator{ID: "oidc-sub-1", Email: "Pat@Provider.Example.Test", Role: OperatorAdmin, MFA: true}
	grant, err := svc.store.(*MemStore).CreateBreakGlassGrant(ctx, BreakGlassGrant{ID: "g1", TenantID: customer,
		OperatorID: requester.ID, OperatorEmail: requester.Email, Reason: "incident", RequestedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	other := Operator{ID: "saml-subject-1", Email: "pat@provider.example.test", Role: OperatorAdmin, MFA: true}
	if _, err := svc.ConsentBreakGlass(ctx, other, customer, grant.ID, true); !errors.Is(err, ErrBreakGlassConsentByRequester) {
		t.Fatalf("consent by the requester's other identity = %v, want ErrBreakGlassConsentByRequester", err)
	}
}
