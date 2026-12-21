// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// B2-04: an issue preview says, before anything is issued, when the
// certificate will carry no revocation links: the built-in CA without a
// publication address, and a managed CA without
// ca.hierarchy_revocation_base_url. The CA listing marks each authority the
// same way for the console.
func TestServedIssuePreviewWarnsWhenNoRevocationLinksWillBeEmbedded(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "owners:read", "owners:write", "identities:read",
		"identities:write", "certs:read", "certs:issue", "issuers:read", "connectors:write")
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "links"})
	if err != nil {
		t.Fatal(err)
	}
	preview := func(name string, attributes map[string]any) []string {
		t.Helper()
		create := map[string]any{"owner_id": owner.ID, "kind": "x509", "name": name}
		if attributes != nil {
			create["attributes"] = attributes
		}
		status, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, create)
		var ident struct {
			ID string `json:"id"`
		}
		if status != http.StatusCreated || json.Unmarshal(body, &ident) != nil {
			t.Fatalf("create identity %s = %d: %s", name, status, body)
		}
		status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+ident.ID+"/transitions/preview", tok,
			map[string]any{"to": "issued", "reason": "links"})
		var plan struct {
			Warnings []string `json:"warnings"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &plan) != nil {
			t.Fatalf("preview %s = %d: %s", name, status, body)
		}
		return plan.Warnings
	}
	mentions := func(warnings []string, needle string) bool {
		for _, w := range warnings {
			if strings.Contains(w, needle) {
				return true
			}
		}
		return false
	}
	if w := preview("platform-links.example.test", nil); !mentions(w, "TRSTCTL_CA_PUBLICATION_BASE_URL") {
		t.Fatalf("built-in CA preview without a publication address did not warn: %q", w)
	}
	private := map[string]any{"issuing_authority_source": "private", "issuing_authority_id": "managed-ca", "issuing_authority_name": "Managed CA"}
	if w := preview("private-links.example.test", private); !mentions(w, "ca.hierarchy_revocation_base_url") {
		t.Fatalf("managed CA preview without a revocation base did not warn: %q", w)
	}
	scopes := []string{"issuers:write", "issuers:read", "certs:issue"}
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "links-operator", scopes)
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "links-approver", scopes)
	root := createRolloverRoot(t, h, operator, approver, "links root", 365*24*time.Hour)
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/ca/authorities", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list authorities = %d: %s", status, body)
	}
	var listed struct {
		Items []map[string]any `json:"items"`
	}
	var bare []map[string]any
	if json.Unmarshal(body, &listed) != nil || listed.Items == nil {
		if err := json.Unmarshal(body, &bare); err != nil {
			t.Fatalf("authorities body: %s", body)
		}
		listed.Items = bare
	}
	found := false
	for _, a := range listed.Items {
		if a["id"] != root.ID {
			continue
		}
		found = true
		if links, ok := a["leaf_revocation_links"].(bool); !ok || links {
			t.Fatalf("authority %v leaf_revocation_links = %v, want false", a["id"], a["leaf_revocation_links"])
		}
	}
	if !found {
		t.Fatalf("the managed root is missing from the listing: %s", body)
	}
}
