// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

func TestServedIdentityCreateRequiresConnectorAuthorityForRouting(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	owner, err := h.store.CreateOwner(t.Context(), store.Owner{
		TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "routing authority owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	identityWriter := seedScopedToken(t, h.store, h.tenant, "identities:write")
	routingWriter := seedScopedToken(t, h.store, h.tenant, "identities:write", "connectors:write")
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	request := map[string]any{
		"kind": "x509_certificate", "name": "routing-authority.served.test", "owner_id": owner.ID,
		"attributes": map[string]any{"connector": "nginx", "target": "edge"},
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", identityWriter,
		"routing-authority-refused", request); status != http.StatusForbidden {
		t.Fatalf("identity routing without connector authority = %d %s, want 403", status, body)
	}
	if after, err := h.log.LastSequence(t.Context()); err != nil || after != before {
		t.Fatalf("refused identity changed event head: before=%d after=%d err=%v", before, after, err)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", routingWriter,
		"routing-authority-accepted", request); status != http.StatusCreated {
		t.Fatalf("identity routing with connector authority = %d %s, want 201", status, body)
	}
}
