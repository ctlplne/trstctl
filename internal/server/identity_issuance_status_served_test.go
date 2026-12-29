// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/projections"
)

// Each caller uses a fresh tenant with one certificate identity. Read through
// the same routes as a person who returns after closing the original tab.
func assertServedIssuanceStatus(t *testing.T, h *servedHarness, id, want string) {
	t.Helper()
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "issuance-reader-"+want, "*")
	// A leaf whose delivery has not reported is issued, and its inventory says
	// that the delivery is under way.
	wantStatus := want
	if want == "delivering" {
		wantStatus = "issued"
	}
	type record struct {
		ID        string
		Status    string
		Inventory string `json:"inventory_state"`
		Failure   string `json:"issuance_failure_code,omitempty"`
	}
	read := func(path string, out any) {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities"+path, tok, nil)
		if status != http.StatusOK || json.Unmarshal(raw, out) != nil {
			t.Fatalf("read %s: HTTP %d", path, status)
		}
		if strings.Contains(string(raw), "private-provider-diagnostic") {
			t.Fatal("provider diagnostic escaped through an identity read")
		}
	}
	var detail record
	var list struct {
		Items   []record
		Summary struct {
			Total  int
			Counts map[string]int `json:"by_status"`
		}
	}
	var view struct {
		Identity  record
		Inventory string `json:"inventory_state"`
	}
	read("/"+id, &detail)
	read("?include_summary=true", &list)
	read("/"+id+"/application", &view)
	if len(list.Items) != 1 || list.Summary.Total != 1 || list.Summary.Counts[wantStatus] != 1 || len(list.Summary.Counts) != 1 {
		t.Errorf("summary=%+v items=%d, want one %s", list.Summary, len(list.Items), want)
	}
	for _, r := range append(list.Items, detail, view.Identity) {
		if (want == "issuance_failed" && r.Failure != "issuance_attempts_exhausted") || (want != "issuance_failed" && r.Failure != "") {
			t.Errorf("unexpected failure code %q for %s", r.Failure, want)
		}
		if r.ID != id || r.Status != wantStatus || r.Inventory != want {
			t.Errorf("status=%q inventory=%q, want %q %q for the exact identity", r.Status, r.Inventory, wantStatus, want)
		}
	}
	if view.Inventory != want {
		t.Errorf("application inventory=%q, want %q", view.Inventory, want)
	}
}

// This uses a real agent channel and signing service. The CA worker's
// successful handoff must not become an issuance until the host CSR is signed.
func TestServedFirstLeafTracksHostSigningToTheExactJob(t *testing.T) {
	role := newRoleHarness(t, []string{mtls.AgentRoleHost}, agentJobKindEndpointRenew)
	h := role.servedHarness
	agentID := registeredRoleAgentID(t, role)
	id := queueFirstHostIssuance(t, h, agentID)
	assertServedIssuanceStatus(t, h, id, "issuing")
	job := claimOneRenewal(t, t.Context(), role)
	key, err := crypto.GenerateHostSubjectKey("web.example.test", []string{"web.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	signed, err := role.client.SignJobCSR(t.Context(), &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil {
		t.Fatal(err)
	}
	assertServedIssuanceStatus(t, h, id, "delivering")
	token := seedScopedToken(t, h.store, h.tenant, "certs:read")
	code, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/issuance-result?request_key=host-first-issuance", token, nil)
	var result struct {
		State       string
		Certificate struct{ Fingerprint string }
		PEM         string `json:"certificate_pem"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &result) != nil || result.State != "issued" || result.Certificate.Fingerprint != signed.Fingerprint || result.PEM == "" {
		t.Fatalf("host issuance result status=%d state=%q matches signed leaf=%t public bytes=%d", code, result.State, result.Certificate.Fingerprint == signed.Fingerprint, len(result.PEM))
	}
	if err := projections.New(h.store).Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	code, replay := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/issuance-result?request_key=host-first-issuance", token, nil)
	if code != http.StatusOK || !bytes.Equal(replay, raw) {
		t.Fatalf("host issuance changed after rebuilding the read model, status=%d", code)
	}
	assertServedIssuanceStatus(t, h, id, "delivering")
}
