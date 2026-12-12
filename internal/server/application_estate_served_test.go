// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

const estateURL = "/api/v1/cbom/application"

type estateResult struct {
	Digest     string `json:"catalog_sha256"`
	Tenant     string `json:"tenant_id"`
	App        string `json:"application_id"`
	Identities []struct {
		cbom.ApplicationReading
		Name      string `json:"name"`
		OwnerName string `json:"owner_name"`
	} `json:"identities"`
	Comparison *cbom.CatalogComparison `json:"comparison"`
}

func readEstate(t *testing.T, h *servedHarness, token string, cat *cbom.ApplicationCatalog) estateResult {
	t.Helper()
	var status int
	var raw []byte
	if cat == nil {
		status, raw = secretsReq(t, h, http.MethodGet, estateURL+"?application_id=commerce", token, nil)
	} else {
		status, raw = secretsReqKey(t, h, http.MethodPost, estateURL+"/compare", token, "", cat)
	}
	var e estateResult
	if status != http.StatusOK || json.Unmarshal(raw, &e) != nil || e.App != "commerce" || e.Tenant != h.tenant || e.Identities == nil || (e.Comparison == nil) != (cat == nil) {
		t.Fatalf("application coverage HTTP %d, %d bytes, scope %q, identities %d", status, len(raw), e.App, len(e.Identities))
	}
	for _, bad := range []string{"secret://", "PRIVATE KEY", "bearer_token_ref", "outside.example.test"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatal("response exceeded the application evidence fields")
		}
	}
	return e
}

func TestServedApplicationEstateComparesIndependentScope(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	scopes := []string{"owners:read", "identities:read", "certs:read", "connectors:read", "risk:read"}
	tok := seedScopedToken(t, h.store, h.tenant, append(scopes, "owners:write", "identities:write")...)
	now := time.Now().UTC()
	cat := cbom.ApplicationCatalog{Version: 1, TenantID: h.tenant, ApplicationID: "commerce", Source: "registry", Revision: "orders-2", ObservedAt: now, ValidUntil: now.Add(time.Hour), Complete: true,
		Services: []cbom.CatalogService{{Service: "checkout", Environment: "prod", OwnerID: uuid.NewString(), BusinessImpact: "Order entry", Certificates: []cbom.CatalogCertificate{{IdentityID: uuid.NewString(), Direction: "replace"}}}}}
	for i := range scopes {
		grants := append([]string{}, scopes[:i]...)
		limited := seedScopedToken(t, h.store, h.tenant, append(grants, scopes[i+1:]...)...)
		if status, _ := secretsReq(t, h, http.MethodGet, estateURL+"?application_id=commerce", limited, nil); status != http.StatusForbidden {
			t.Fatalf("missing %s GET HTTP %d", scopes[i], status)
		}
		if status, _ := secretsReqKey(t, h, http.MethodPost, estateURL+"/compare", limited, "", cat); status != http.StatusForbidden {
			t.Fatalf("missing %s compare HTTP %d", scopes[i], status)
		}
	}
	got := readEstate(t, h, tok, &cat)
	wire, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	wire = append(wire, '\n')
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.ts.URL+estateURL+"/compare", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	response, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var digestProof estateResult
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&digestProof) != nil || digestProof.Digest != "sha256:"+crypto.SHA256Hex(wire) {
		t.Fatal("application comparison digest differs from the original file")
	}
	if len(got.Identities) != 0 || got.Comparison.Expected == nil || *got.Comparison.Expected != 1 || got.Comparison.State != "open" || len(got.Comparison.Gaps) != 1 || got.Comparison.Gaps[0].IdentityID != cat.Services[0].Certificates[0].IdentityID {
		t.Fatal("a missing application disappeared from the comparison")
	}
	add := func(app, service, name string) {
		owner := servedCreateID(t, h, tok, name+"-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": service, "application_id": app, "service": service, "environment": "prod"})
		servedCreateID(t, h, tok, name+"-cert", "/api/v1/identities", map[string]any{"name": name + ".example.test", "kind": "x509_certificate", "owner_id": owner})
	}
	add("commerce", "orders", "orders")
	add("commerce", "payments", "payments")
	add("other", "private", "outside")
	observed := readEstate(t, h, tok, nil)
	if len(observed.Identities) != 2 || observed.Identities[0].OwnerName != "orders" || observed.Identities[1].Name != "payments.example.test" || observed.Identities[0].Current != nil {
		t.Fatal("expected both unissued identities, scoped to commerce")
	}
	got = readEstate(t, h, tok, &cat)
	if len(got.Comparison.Gaps) != 3 || got.Comparison.Gaps[1].Reason != "unexpected_identity" || got.Comparison.Covered != 0 || got.Comparison.Services[0].BusinessImpact != "Order entry" {
		t.Fatalf("new members changed the approved scope: %+v", got.Comparison)
	}
	cat.Complete = false
	if v := readEstate(t, h, tok, &cat).Comparison; v.Expected != nil || v.State != "unknown" {
		t.Fatal("an incomplete inventory inferred a total")
	}
	cat.TenantID = uuid.NewString()
	if code, _ := secretsReqKey(t, h, http.MethodPost, estateURL+"/compare", tok, "", cat); code != http.StatusBadRequest {
		t.Fatalf("tenant mismatch HTTP %d", code)
	}
	if code, _ := secretsReq(t, h, http.MethodGet, estateURL, tok, nil); code != http.StatusBadRequest {
		t.Fatalf("unscoped request HTTP %d", code)
	}
}
