// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

type reviewTargetAuthorityFixture struct {
	PAMService
	disabled bool
}

func TestReviewOnlyOverlapsIndependentAPITokens(t *testing.T) {
	tokenA := store.NHIReviewItem{NHIID: "token:aa"}
	tokenB := store.NHIReviewItem{NHIID: "token:bb"}
	pam := store.NHIReviewItem{NHIID: "pam:session"}
	if !independentReviewToken([]store.NHIReviewItem{tokenA}, tokenB) {
		t.Fatal("two distinct bearer tokens could not share a batch")
	}
	if independentReviewToken([]store.NHIReviewItem{tokenA, tokenB}, store.NHIReviewItem{NHIID: "token:AA"}) {
		t.Fatal("two references to the same token shared a batch")
	}
	if independentReviewToken([]store.NHIReviewItem{tokenA}, pam) || independentReviewToken([]store.NHIReviewItem{pam}, tokenA) {
		t.Fatal("a PAM decision shared a token batch")
	}
}

func (f *reviewTargetAuthorityFixture) DisablePAMTarget(context.Context, string, string, string, string, string) (PAMTarget, error) {
	f.disabled = true
	return PAMTarget{}, nil
}

type reviewLeaseAuthorityFixture struct {
	dynsecret.Lifecycle
	lease   dynsecret.Lease
	revoked bool
}

func (f *reviewLeaseAuthorityFixture) GetLease(string) (dynsecret.Lease, error) {
	return f.lease, nil
}

func (f *reviewLeaseAuthorityFixture) Revoke(context.Context, string) error {
	f.revoked = true
	return nil
}

func TestReviewRevocationRequiresCredentialAuthority(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111111111"
	principal := authz.Principal{TenantID: tenantID, Subject: "reviewer", Grants: []authz.Grant{{
		Role: authz.Role{Permissions: []authz.Permission{authz.AccessWrite}}, Scope: authz.Scope{TenantID: tenantID},
	}}}
	ctx := context.WithValue(t.Context(), principalCtxKey, principal)
	target := &reviewTargetAuthorityFixture{}
	lease := &reviewLeaseAuthorityFixture{lease: dynsecret.Lease{Provider: "database"}}
	a := &API{pam: target, secrets: &secretsService{leases: map[string]dynsecret.Lifecycle{}, be: SecretsBackend{DynamicLifecycleForTenant: func(string) (dynsecret.Lifecycle, error) {
		return lease, nil
	}}}}
	for _, id := range []string{"pam-account:postgres/account", "lease:lease-id"} {
		item := store.NHIReviewItem{NHIID: id, DecisionBy: principal.Subject}
		status, _ := a.RevokeReviewedCredential(ctx, tenantID, "campaign", item)
		if status != store.NHIReviewRevocationManual {
			t.Errorf("review %s without its write authority = %s, want manual", id, status)
		}
	}
	if target.disabled || lease.revoked {
		t.Fatal("review changed a credential without its write authority")
	}
	principal.Grants[0].Role.Permissions = append(principal.Grants[0].Role.Permissions, authz.AccessTargetsWrite, authz.SecretsWrite)
	ctx = context.WithValue(t.Context(), principalCtxKey, principal)
	for _, id := range []string{"pam-account:postgres/account", "lease:lease-id"} {
		item := store.NHIReviewItem{NHIID: id, DecisionBy: principal.Subject}
		status, _ := a.RevokeReviewedCredential(ctx, tenantID, "campaign", item)
		if status != store.NHIReviewRevocationRequested {
			t.Errorf("review %s with its write authority = %s, want requested", id, status)
		}
	}
	if !target.disabled || !lease.revoked {
		t.Fatal("review did not use the credential's own operation with write authority")
	}
	target.disabled, lease.revoked = false, false
	otherReviewer := principal
	otherReviewer.Subject = "another-reviewer"
	otherCtx := context.WithValue(t.Context(), principalCtxKey, otherReviewer)
	for _, id := range []string{"pam-account:postgres/account", "lease:lease-id"} {
		status, _ := a.RevokeReviewedCredential(otherCtx, tenantID, "campaign", store.NHIReviewItem{NHIID: id, DecisionBy: principal.Subject})
		if status != store.NHIReviewRevocationManual {
			t.Errorf("review %s with another principal = %s, want manual", id, status)
		}
	}
	if target.disabled || lease.revoked {
		t.Fatal("another principal acted on the original reviewer's decision")
	}
	target.disabled, lease.revoked = false, false
	for _, id := range []string{"pam-account:postgres/account", "lease:lease-id"} {
		status, _ := a.RevokeReviewedCredential(t.Context(), tenantID, "campaign", store.NHIReviewItem{NHIID: id, DecisionBy: principal.Subject})
		if status != store.NHIReviewRevocationManual {
			t.Errorf("review %s without a request principal = %s, want manual", id, status)
		}
	}
	if target.disabled || lease.revoked {
		t.Fatal("background reconciliation changed a credential without reviewer authority")
	}
	lease.revoked = false
	lease.lease.Role = dynsecret.DecoyRole
	status, _ := a.RevokeReviewedCredential(ctx, tenantID, "campaign", store.NHIReviewItem{NHIID: "lease:lease-id", DecisionBy: principal.Subject})
	if status != store.NHIReviewRevocationManual || lease.revoked {
		t.Fatalf("hidden lease review = %s, revoked %t", status, lease.revoked)
	}
}
