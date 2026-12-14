// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

func TestProfileApprovalRequirementResolvesIdentityBoundProfile(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	mustRegisterTenant(t, st, tenantA)
	orch := orchestrator.NewOrchestrator(openLog(t), st, orchestrator.NewOutbox(st))
	aliceCtx := events.ContextWithActor(ctx, events.Actor{Subject: "alice"})
	bobCtx := events.ContextWithActor(ctx, events.Actor{Subject: "bob"})

	normalSpec := mustProfileSpec(t, profile.CertificateProfile{
		Name:        "standard",
		MaxValidity: profile.Duration(24 * time.Hour),
	})
	if _, err := orch.CreateProfile(aliceCtx, tenantA, "standard", normalSpec); err != nil {
		t.Fatalf("CreateProfile standard: %v", err)
	}

	gatedSpec := mustProfileSpec(t, profile.CertificateProfile{
		Name:             "prod",
		RequiresApproval: true,
		MaxValidity:      profile.Duration(24 * time.Hour),
	})
	_, err := orch.CreateProfile(aliceCtx, tenantA, "prod", gatedSpec)
	pending := profileEditPending(t, err)
	if _, err := orch.ApproveProfileEdit(bobCtx, tenantA, pending.Request.ID, "bob"); err != nil {
		t.Fatalf("ApproveProfileEdit prod: %v", err)
	}

	owner, err := orch.CreateOwner(aliceCtx, tenantA, "team", "payments", "payments@example.test")
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	normalIdentity, err := orch.CreateIdentity(aliceCtx, tenantA, store.Identity{
		Kind:       store.KindX509Certificate,
		Name:       "standard-cert",
		OwnerID:    owner.ID,
		Attributes: json.RawMessage(`{"profile_name":"standard"}`),
	})
	if err != nil {
		t.Fatalf("CreateIdentity standard: %v", err)
	}
	gatedIdentity, err := orch.CreateIdentity(aliceCtx, tenantA, store.Identity{
		Kind:       store.KindX509Certificate,
		Name:       "prod-cert",
		OwnerID:    owner.ID,
		Attributes: json.RawMessage(`{"profile_name":"prod"}`),
	})
	if err != nil {
		t.Fatalf("CreateIdentity prod: %v", err)
	}

	normal, err := orch.ProfileApprovalRequirement(ctx, tenantA, normalIdentity.ID)
	if err != nil {
		t.Fatalf("ProfileApprovalRequirement standard: %v", err)
	}
	normalActive, err := st.GetActiveProfile(ctx, tenantA, "standard")
	if err != nil {
		t.Fatalf("GetActiveProfile standard: %v", err)
	}
	if normal.ProfileName != "standard" || normal.ProfileID == "" || normal.ProfileVersion != 1 ||
		normal.ProfileID != normalActive.ID || normal.ProfileSpecDigest != store.ProfileSpecDigest(normalActive.Spec) ||
		normal.RequestedTTLSeconds != int64(orchestrator.DefaultIdentityIssuanceTTL/time.Second) ||
		normal.EffectiveTTLSeconds != int64((24*time.Hour)/time.Second) || normal.RequiresApproval {
		t.Fatalf("standard requirement = %+v, want standard without approval", normal)
	}
	gated, err := orch.ProfileApprovalRequirement(ctx, tenantA, gatedIdentity.ID)
	if err != nil {
		t.Fatalf("ProfileApprovalRequirement prod: %v", err)
	}
	gatedActive, err := st.GetActiveProfile(ctx, tenantA, "prod")
	if err != nil {
		t.Fatalf("GetActiveProfile prod: %v", err)
	}
	if gated.ProfileName != "prod" || gated.ProfileID == "" || gated.ProfileVersion != 1 ||
		gated.ProfileID != gatedActive.ID || gated.ProfileSpecDigest != store.ProfileSpecDigest(gatedActive.Spec) ||
		gated.RequestedTTLSeconds != int64(orchestrator.DefaultIdentityIssuanceTTL/time.Second) ||
		gated.EffectiveTTLSeconds != int64((24*time.Hour)/time.Second) || !gated.RequiresApproval {
		t.Fatalf("prod requirement = %+v, want prod requiring approval", gated)
	}

	// The explicit profile takes priority over a different served default.
	// An unavailable named profile still permits the reviewed route.
	missing := normalIdentity
	missing.Attributes = json.RawMessage(`{"profile_name":"removed-profile"}`)
	ssh := gatedIdentity
	ssh.Kind = store.KindSSHCertificate
	for _, tc := range []struct {
		name     string
		identity store.Identity
		fallback string
		want     bool
	}{
		{"standard over reviewed default", normalIdentity, "prod", false},
		{"reviewed over standard default", gatedIdentity, "standard", true},
		{"missing named profile", missing, "standard", true},
		{"unrelated identity type", ssh, "prod", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := orch.RevocationRequiresApproval(ctx, tenantA, tc.identity, tc.fallback)
			if err != nil || got != tc.want {
				t.Fatalf("revocation requires approval = %v, want %v, err=%v", got, tc.want, err)
			}
		})
	}
	if _, err := orch.RevocationRequiresApproval(ctx, tenantB, gatedIdentity, ""); !errors.Is(err, store.ErrApprovalDrifted) {
		t.Fatalf("another tenant's identity was accepted, err=%v", err)
	}
}

func profileEditPending(t *testing.T, err error) *orchestrator.ProfileEditPendingError {
	t.Helper()
	var pending *orchestrator.ProfileEditPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("CreateProfile err = %v, want ProfileEditPendingError", err)
	}
	return pending
}
