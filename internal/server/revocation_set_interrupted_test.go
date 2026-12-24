// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// An approved revocation of a set of identities that stopped after the first one continues under
// its recorded approval when the same command comes again: it asks for no second approval.
func TestInterruptedApprovedRevocationOfIdentitiesContinuesUnderItsApproval(t *testing.T) {
	f := revocationSetBatch(t, 1)
	h := f.h
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "set-owner", "lab@example.test")
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 2)
	for _, name := range []string{"set-one.example.test", "set-two.example.test"} {
		identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.srv.orch.Transition(t.Context(), h.tenant, identity.ID, orchestrator.StateIssued, "fixture issued"); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, identity.ID)
	}
	revoke := func() (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/bulk-revoke", f.requester, "incident", map[string]any{"ids": ids, "reason": "keyCompromise"})
	}
	status, raw := revoke()
	refusal := readRevocationSetRefusal(t, status, raw)
	f.approve(t, refusal.ApprovalRequest)
	row, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.ApprovalRequest)
	if err != nil {
		t.Fatal(err)
	}
	use, err := store.OperationApprovalUseFromRequest(row)
	if err != nil {
		t.Fatal(err)
	}
	// The process stops after the first of the two identities: the approval is spent, one is revoked.
	stopped, stop := context.WithCancel(t.Context())
	go func() {
		for stopped.Err() == nil {
			for _, id := range ids {
				if identity, err := h.store.GetIdentity(t.Context(), h.tenant, id); err == nil && identity.Status == "revoked" {
					stop()
				}
			}
		}
	}()
	_, _ = h.srv.orch.BulkRevokeApproved(stopped, h.tenant, "incident", orchestrator.BulkRevokeRequest{IDs: ids, Reason: "keyCompromise"},
		func(context.Context, store.Identity) error { return nil }, &use)
	stop()
	if status, raw = revoke(); status != http.StatusOK {
		t.Fatalf("the same command again: HTTP %d %.260s, want it to finish", status, raw)
	}
	for _, id := range ids {
		identity, err := h.store.GetIdentity(t.Context(), h.tenant, id)
		if err != nil || identity.Status != "revoked" {
			t.Fatalf("identity %s is %q (%v), want revoked", id, identity.Status, err)
		}
	}
}
