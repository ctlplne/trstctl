// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type closeAnswer struct {
	Preview          bool `json:"preview"`
	ApprovalRequired bool `json:"approval_required"`
	Items            []struct {
		IdentityID string   `json:"identity_id"`
		Result     string   `json:"result"`
		State      string   `json:"state"`
		Steps      []string `json:"steps"`
		Yours      []string `json:"yours"`
		Detail     string   `json:"detail"`
	} `json:"items"`
}

func closeSitesAs(t *testing.T, h *servedHarness, token, key string, preview bool, ids ...string) (int, []byte, closeAnswer) {
	t.Helper()
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/close", token, key, map[string]any{"identity_ids": ids, "preview": preview})
	var got closeAnswer
	if status == http.StatusOK && (json.Unmarshal(body, &got) != nil || len(got.Items) != len(ids)) {
		t.Fatalf("close: %s", body)
	}
	return status, body, got
}

// Taking a site out of service previews what happens, then revokes, retires and removes the
// destination that nothing else uses in one command, which can be repeated.
func TestServedCloseIdentitiesPreviewsClosesAndRepeats(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	admin := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:issue", "connectors:write")
	noTargets := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:issue")
	noRevoke := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "connectors:write")
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "web ops"})
	if err != nil {
		t.Fatal(err)
	}
	const alone, first, second, requested = "11111111-1111-4111-8111-11111111c001", "11111111-1111-4111-8111-11111111c002",
		"11111111-1111-4111-8111-11111111c003", "11111111-1111-4111-8111-11111111c004"
	const own, shared = "22222222-2222-4222-8222-22222222c001", "22222222-2222-4222-8222-22222222c002"
	for id, name := range map[string]string{own: "web-1-site10", shared: "web-1-shared"} {
		if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: id, TenantID: h.tenant, Name: name, Type: "nginx", Config: json.RawMessage(`{}`), Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, site := range []struct{ id, name, status, target string }{
		{alone, "site10.example.test", "deployed", own}, {first, "a.example.test", "deployed", shared},
		{second, "b.example.test", "deployed", shared}, {requested, "new.example.test", "requested", ""},
	} {
		attributes := json.RawMessage(`{}`)
		if site.target != "" {
			attributes = json.RawMessage(`{"deployment_target_id":"` + site.target + `"}`)
		}
		if err := h.store.UpsertIdentity(ctx, store.Identity{ID: site.id, TenantID: h.tenant, Kind: store.KindX509Certificate, Name: site.name,
			OwnerID: owner.ID, Status: site.status, Attributes: attributes}); err != nil {
			t.Fatal(err)
		}
	}
	state := func(id string) string {
		t.Helper()
		identity, err := h.store.GetIdentity(ctx, h.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return identity.Status
	}

	_, _, preview := closeSitesAs(t, h, admin, "close-preview", true, alone)
	if item := preview.Items[0]; !preview.Preview || preview.ApprovalRequired || item.Result != "would_close" || state(alone) != "deployed" ||
		!slices.ContainsFunc(item.Steps, func(s string) bool { return strings.Contains(s, "web-1-site10 is removed") }) || len(item.Yours) != 2 {
		t.Fatalf("preview = %+v, want the steps, what stays the operator's, and nothing changed", preview)
	}
	// Without the right to change destinations the site closes and its destination stays.
	if _, _, got := closeSitesAs(t, h, noTargets, "close-preview-2", true, alone); len(got.Items[0].Yours) != 3 || strings.Contains(strings.Join(got.Items[0].Yours, " "), "web-1-site10") {
		t.Fatalf("preview without connectors:write = %+v, want the destination left to somebody else, unnamed", got)
	}
	if status, body, _ := closeSitesAs(t, h, noRevoke, "close-denied", false, alone); status != http.StatusForbidden || state(alone) != "deployed" {
		t.Fatalf("close without the right to revoke: HTTP %d %s, state %s; want 403 and nothing changed", status, body, state(alone))
	}
	if _, body, got := closeSitesAs(t, h, admin, "close-run", false, alone); len(got.Items) != 1 || got.Items[0].Result != "closed" || got.Items[0].State != "retired" || got.Items[0].Detail != "" || state(alone) != "retired" {
		t.Fatalf("close = %s, want closed and retired", body)
	}
	if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, own); !store.IsNotFound(err) {
		t.Fatalf("the destination that nothing uses is still there: %v", err)
	}
	if _, _, got := closeSitesAs(t, h, admin, "close-again", false, alone); got.Items[0].Result != "already_closed" {
		t.Fatalf("repeat = %+v, want already_closed", got)
	}

	// A destination that another site uses stays until the last one closes.
	// A claim that never had a certificate closes without a revocation.
	if _, _, got := closeSitesAs(t, h, admin, "close-first", false, first, requested); got.Items[0].Result != "closed" || got.Items[1].Result != "closed" || state(requested) != "retired" {
		t.Fatalf("close one of two sites and one without a certificate = %+v", got)
	}
	if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, shared); err != nil {
		t.Fatalf("the shared destination went with the first site: %v", err)
	}
	if _, _, got := closeSitesAs(t, h, admin, "close-second", false, second); got.Items[0].Result != "closed" {
		t.Fatalf("close the second site = %+v", got)
	}
	if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, shared); !store.IsNotFound(err) {
		t.Fatalf("the shared destination is still there: %v", err)
	}
}

// Where a second person approves revocations, one approval covers all the named sites, nothing
// changes before it, and the same command closes them afterwards.
func TestServedCloseIdentitiesWaitsForOneApproval(t *testing.T) {
	f := revocationSetBatch(t, 1)
	h := f.h
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "site-owner", "lab@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"close-one.example.test", "close-two.example.test"} {
		identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.srv.orch.Transition(t.Context(), h.tenant, identity.ID, orchestrator.StateIssued, "fixture issued"); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, identity.ID)
	}
	if _, _, preview := closeSitesAs(t, h, f.requester, "close-preview", true, ids...); !preview.ApprovalRequired {
		t.Fatalf("preview = %+v, want it to say that somebody approves first", preview)
	}
	status, raw, _ := closeSitesAs(t, h, f.requester, "close-two", false, ids...)
	refusal := readRevocationSetRefusal(t, status, raw)
	for _, id := range ids {
		if identity, err := h.store.GetIdentity(t.Context(), h.tenant, id); err != nil || identity.Status != "issued" {
			t.Fatalf("identity %s changed to %q before the approval (%v)", id, identity.Status, err)
		}
	}
	f.approve(t, refusal.ApprovalRequest)
	status, raw, got := closeSitesAs(t, h, f.requester, "close-two", false, ids...)
	if status != http.StatusOK {
		t.Fatalf("the same command after the approval: HTTP %d %s", status, raw)
	}
	for _, item := range got.Items {
		if item.Result != "closed" || item.State != "retired" {
			t.Errorf("site = %+v, want closed", item)
		}
	}
}
