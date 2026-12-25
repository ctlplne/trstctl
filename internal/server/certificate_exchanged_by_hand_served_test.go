// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// Somebody replaces the certificate of a site by hand. The next real scan of the address says so on
// the old record and proposes the old owner for the new certificate, which a person then accepts.
func TestServedScanOfACertificateExchangedByHand(t *testing.T) {
	site, err := tlsprobe.NewServingTestServer("intranet.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	h := newDiscoveryRelayHarness(t, "loopback-exchange")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read", "owners:read", "owners:write")

	call := func(method, path string, body any, want int, out any) {
		t.Helper()
		status, raw := secretsReq(t, h.servedHarness, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s: status %d body %s", method, path, status, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: %v (%s)", method, path, err, raw)
			}
		}
	}
	type created struct {
		ID string `json:"id"`
	}
	var source, owner created
	call(http.MethodPost, "/api/v1/discovery/sources", map[string]any{"name": "loopback-exchange", "kind": "network",
		"config": map[string]any{"targets": []string{site.Addr}, "allow_loopback": true, "segment": "loopback-exchange"}}, http.StatusCreated, &source)
	scan := func() {
		t.Helper()
		call(http.MethodPost, "/api/v1/discovery/runs", map[string]any{"source_id": source.ID}, http.StatusCreated, nil)
		executeNextDiscoveryRelayJob(t, h)
	}
	type certificate struct {
		ID                string  `json:"id"`
		Fingerprint       string  `json:"fingerprint"`
		OwnerID           *string `json:"owner_id"`
		ProposedOwnerID   *string `json:"proposed_owner_id"`
		LifecycleStatus   string  `json:"lifecycle_status"`
		ReplacedAtAddress string  `json:"replaced_at_address"`
		ReplacedNote      string  `json:"replaced_note"`
		ReplacedByID      string  `json:"replaced_by_id"`
	}
	certificates := func() []certificate {
		t.Helper()
		var page struct {
			Items []certificate `json:"items"`
		}
		call(http.MethodGet, "/api/v1/certificates", nil, http.StatusOK, &page)
		return page.Items
	}

	scan()
	first := certificates()
	if len(first) != 1 {
		t.Fatalf("after the first scan: %+v", first)
	}
	call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "team", "name": "intranet-team"}, http.StatusCreated, &owner)
	call(http.MethodPost, "/api/v1/ownership/assignments", map[string]any{"owner_id": owner.ID,
		"inventory_ids": []string{"certificate/" + first[0].ID}, "reason": "they run the intranet"}, http.StatusOK, nil)

	if _, err := site.Exchange(); err != nil {
		t.Fatal(err)
	}
	scan()
	var old, now certificate
	for _, c := range certificates() {
		if c.ID == first[0].ID {
			old = c
		} else {
			now = c
		}
	}
	if old.LifecycleStatus != "superseded" || old.ReplacedAtAddress != site.Addr || !strings.HasSuffix(old.ReplacedNote, " read another certificate at "+site.Addr+".") || old.ReplacedByID != now.ID {
		t.Fatalf("old certificate %+v; want it replaced at %s by %s", old, site.Addr, now.ID)
	}
	if now.ID == "" || now.OwnerID != nil || now.ProposedOwnerID == nil || *now.ProposedOwnerID != owner.ID {
		t.Fatalf("new certificate %+v; want no owner and %s proposed", now, owner.ID)
	}

	var accepted struct {
		OwnerID  string   `json:"owner_id"`
		Assigned []string `json:"assigned"`
	}
	call(http.MethodPost, "/api/v1/ownership/assignments", map[string]any{"owner_id": *now.ProposedOwnerID,
		"inventory_ids": []string{now.ID}, "reason": "the owner of the certificate that it replaced"}, http.StatusOK, &accepted)
	if accepted.OwnerID != owner.ID || len(accepted.Assigned) != 1 {
		t.Fatalf("accept = %+v", accepted)
	}
	for _, c := range certificates() {
		if c.ID == now.ID && (c.OwnerID == nil || *c.OwnerID != owner.ID || c.ProposedOwnerID != nil) {
			t.Fatalf("after accepting: %+v", c)
		}
	}
}
