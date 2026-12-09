// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

func TestServedSetupIssuerRemembersOnlyAnExplicitTenantAuthority(t *testing.T) {
	const path = "/api/v1/setup/checklist"
	const caID = "first-run-external"
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: caID, Type: "digicert", Name: "Tenant issuer", TenantID: servedTestTenant, CA: factoryTestCA{}}}
	})
	admin := seedScopedToken(t, h.store, servedTestTenant, "*")
	reader := seedScopedToken(t, h.store, servedTestTenant, "access:read")
	const neighbor = "22222222-2222-4222-8222-222222222222"
	registerServedTenantID(t, h, neighbor, "Neighbor")
	other := seedScopedToken(t, h.store, neighbor, "*")
	selectIssuer := func(token, key, source, id string, want int) {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPut, path+"/issuer", token, key, map[string]string{"source": source, "id": id})
		if status != want {
			t.Fatalf("choose %q:%q = %d %s, want %d", source, id, status, body, want)
		}
	}
	check := func(token, source, id string) {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodGet, path, token, "", nil)
		var facts struct {
			Source string `json:"setup_issuer_source"`
			ID     string `json:"setup_issuer_id"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &facts) != nil || facts.Source != source || facts.ID != id {
			t.Fatalf("setup issuer = %d %s, want %q:%q", status, body, source, id)
		}
	}
	check(reader, "", "")
	selectIssuer(admin, "choose-ca", "external", caID, http.StatusOK)
	selectIssuer(admin, "choose-ca", "external", caID, http.StatusOK)
	check(reader, "external", caID)
	selectIssuer(reader, "reader-change", "deferred", "", http.StatusForbidden)
	selectIssuer(other, "foreign-ca", "external", caID, http.StatusUnprocessableEntity)
	check(other, "", "")
	selectIssuer(admin, "absent-ca", "external", "unavailable", http.StatusUnprocessableEntity)
	selectIssuer(admin, "bad-defer", "deferred", caID, http.StatusBadRequest)
	check(reader, "external", caID)
	selectIssuer(admin, "later", "deferred", "", http.StatusOK)
	check(reader, "deferred", "")
	var selections int
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == servedTestTenant && event.Type == "setup.issuer.selected" {
			selections++
		}
		return nil
	}); err != nil || selections != 2 {
		t.Fatalf("selected issuer audit events = %d, want 2: %v", selections, err)
	}
}
