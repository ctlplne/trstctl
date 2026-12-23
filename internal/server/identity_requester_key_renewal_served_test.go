// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Every way to ask for the renewal of an identity whose requester holds the private
// key says the same true thing: trstctl cannot renew it in place, and a new request
// for the same name replaces it.
func TestServedRenewalRefusalsAgreeWhenTheRequesterHoldsTheKey(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPReadTools())
	ctx := t.Context()
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "Requester key owner", "lab@example.test")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "req.key.example.test", OwnerID: owner.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateIssued, "fixture"); err != nil {
		t.Fatal(err)
	}
	from, until := time.Now().UTC(), time.Now().UTC().Add(90*24*time.Hour)
	cert, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
		OwnerID: &owner.ID, Subject: "CN=" + identity.Name, SANs: []string{identity.Name}, Issuer: "fixture CA", Serial: "01",
		Fingerprint: crypto.SHA256Hex([]byte(identity.ID)), KeyAlgorithm: "ECDSA-P256", NotBefore: &from, NotAfter: &until, Source: "issued",
		IssuanceIdempotencyKey: "issue:transition:", KeyOrigin: string(custody.OriginRequester),
	})
	if err != nil {
		t.Fatal(err)
	}
	token := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:read", "certs:issue", "owners:read", "lifecycle:read")
	csr := mcpGateCSR(t, identity.Name)
	base := "/api/v1/identities/" + identity.ID + "/transitions"
	for name, body := range map[string]map[string]any{
		"issued to renewing":                        {"to": "renewing", "reason": "renew"},
		"renewing with a certificate request":       {"to": "renewing", "reason": "renew", "subject_csr_pem": csr},
		"issued with a request and a selected cert": {"to": "issued", "reason": "renew", "subject_csr_pem": csr, "selected_certificate_id": cert.ID},
	} {
		status, resp := secretsReq(t, h, http.MethodPost, base+"/preview", token, body)
		text := string(resp)
		if !strings.Contains(text, "trstctl-cli issuance-requests open -f request.json") || !strings.Contains(text, "revoke or retire this identity") {
			t.Errorf("%s (HTTP %d) does not say what to do instead: %s", name, status, text)
		}
		if strings.Contains(text, "deploy this one first") || strings.Contains(text, "set to to renewing") || strings.Contains(text, "only meaningful on a transition to issued") {
			t.Errorf("%s still gives the contradictory answer: %s", name, text)
		}
	}
	status, resp := secretsReq(t, h, http.MethodPost, base, token, map[string]any{"to": "renewing", "reason": "renew", "subject_csr_pem": csr})
	if status != http.StatusBadRequest || !strings.Contains(string(resp), "the requester holds its private key") {
		t.Errorf("executing the renewal with a request = %d %s", status, resp)
	}
	status, resp = secretsReq(t, h, http.MethodPost, base, token, map[string]any{"to": "renewing", "reason": "renew"})
	if status != http.StatusConflict || !strings.Contains(string(resp), "issuance-requests open") {
		t.Errorf("executing the renewal = %d %s", status, resp)
	}
}
