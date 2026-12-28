// SPDX-License-Identifier: BUSL-1.1
//go:build integration

package intwire

import (
	"errors"
	"strings"
	"testing"
	"time"

	agidapi "trstctl.com/trstctl/internal/agentid/api"
	"trstctl.com/trstctl/internal/agentid/delegation"
)

const tenantRefusal = "66666666-6666-6666-6666-666666666666"

func refusalRequest(t *testing.T, h *harness, agentID, nonce string, widened bool) agidapi.IssueChainBoundRequest {
	t.Helper()
	pre, err := delegation.EncodePreconditionsBody(delegation.PreconditionsBody{
		Chain: signedChain(t, h.tenant, agentID, widened), DesignatedClass: "agent-worker", DeclaredTools: []string{"search"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return agidapi.IssueChainBoundRequest{
		AgentID: agentID, TrustAnchorRef: agentID, DesignatedClass: "agent-worker", Chain: pre,
		AgentStackRepr: agentStackRepr(t), Scopes: []string{"read"}, DeclaredTools: []string{"search"},
		Attestation: attestationBody(t, "software", h.signedAttestation(t, agentID, nonce)), AttestationMethod: "software",
		TTLSeconds: 1200,
	}
}

// What can be known when a delegation is asked for is answered then, in a
// sentence; what turns out later ends the request at once, with its reason.
func TestAGIDARefusedDelegationIsAnsweredAndNeverRetried_RealInfra(t *testing.T) {
	h := newHarness(t, tenantRefusal)
	refused := func(req agidapi.IssueChainBoundRequest, words ...string) {
		t.Helper()
		_, err := h.api.IssueChainBound(h.ctx, h.tenant, req)
		if !errors.Is(err, agidapi.ErrDelegationRefused) {
			t.Fatalf("the request was accepted or failed otherwise: %v", err)
		}
		for _, word := range words {
			if !strings.Contains(err.Error(), word) {
				t.Fatalf("the refusal %q does not say %q", err, word)
			}
		}
	}
	refused(refusalRequest(t, h, "agent-wide", "n-wide", true), "hop 2", "shell.exec")
	other := refusalRequest(t, h, "agent-named", "n-named", false)
	other.AgentID = "agent-stranger"
	refused(other, "agent-stranger", "agent-named")

	// A delegated credential is one of the identities the inventory lists.
	issued := h.issueAgent(t, "agent-listed", "n-listed")
	live, err := h.store.ListLiveDelegatedCredentials(h.ctx, h.tenant, time.Now(), 10)
	if err != nil || len(live) != 1 || live[0].AgentID != "agent-listed" || live[0].CredentialID != issued.credentialID || live[0].Revoked {
		t.Fatalf("delegated credentials = %+v, %v", live, err)
	}

	// The parent is withdrawn after the request was queued.
	late, err := h.api.IssueChainBound(h.ctx, h.tenant, refusalRequest(t, h, "agent-late", "n-late", false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.Revoke(h.ctx, h.tenant, agidapi.RevokeRequest{Subject: "manager", Reason: "compromise"}); err != nil {
		t.Fatal(err)
	}
	h.drain(t, 20)
	status, err := h.api.GetIssuance(h.ctx, h.tenant, late.IssuanceID)
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != agidapi.IssuanceStatusRefused || status.Attempts != 1 || !strings.Contains(status.Reason, "manager") {
		t.Fatalf("the late request = %+v, want it refused after one attempt with a reason that names manager", status)
	}
	refused(refusalRequest(t, h, "agent-after", "n-after", false), "hop 1", "manager", "withdrawn")
}
