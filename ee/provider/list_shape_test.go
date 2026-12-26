// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
)

// A list the contract calls an array is an empty array when there is nothing in
// it, also on a new installation with no billing system configured.
func TestEveryProviderListIsAnArrayWhenEmpty(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	id := CustomerID("empty-lists")
	now := time.Now().UTC()
	tenant := Tenant{ID: id, Slug: "empty-lists", Name: "Empty", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(t.Context(), "provision", AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	pg := NewPGStore(st)
	handler := NewHandler(Config{License: providerLicense(t, 10), Store: pg, Mutations: sink,
		Idempotency: orchestrator.NewIdempotency(st), Authenticator: stubAuth{accept: "Bearer op"},
		Delegations: fullyDelegated("op-1", id), Activity: NewEventLogActivitySource(log), Quotas: nil,
		TenantPermissions: pg, TenantConsent: pg, Telemetry: pg, BillingCompanies: NewPGBillingCompanyStore(st),
		BillingSyncPushes: st, PSATickets: st, RMMDevices: st, DocRecords: st,
		Templates: TemplateDeps{Store: pg}})
	doc := providerOpenAPIDocument(false, false)
	schemas := providerOpenAPISchemas()
	paths := doc["paths"].(map[string]map[string]any)
	names := make([]string, 0, len(paths))
	for path := range paths {
		names = append(names, path)
	}
	sort.Strings(names)
	walked := 0
	for _, path := range names {
		operation, ok := paths[path]["get"].(map[string]any)
		if !ok || strings.Contains(strings.ReplaceAll(path, "/tenants/{id}", ""), "{") {
			continue
		}
		responses := operation["responses"].(map[string]any)
		success, _ := responses["200"].(map[string]any)
		content, _ := success["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		schema, _ := media["schema"].(map[string]any)
		if schema == nil {
			continue
		}
		r := httptest.NewRequest(http.MethodGet, strings.ReplaceAll(path, "{id}", id), nil)
		r.Header.Set("Authorization", "Bearer op")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var value any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &value) != nil {
			continue
		}
		walked++
		for _, field := range providerNullArrays(schemas, schema, value, "$", 0) {
			t.Errorf("GET %s: %s is null where the contract says array", path, field)
		}
	}
	if walked < 8 {
		t.Fatalf("only %d collections answered; the walk proves too little", walked)
	}
}

func providerNullArrays(schemas, schema map[string]any, value any, at string, depth int) []string {
	if ref, _ := schema["$ref"].(string); ref != "" {
		schema, _ = schemas[ref[strings.LastIndex(ref, "/")+1:]].(map[string]any)
	}
	if schema == nil || depth > 8 {
		return nil
	}
	var out []string
	switch schema["type"] {
	case "array":
		if value == nil {
			return []string{at}
		}
		items, _ := schema["items"].(map[string]any)
		list, _ := value.([]any)
		for _, entry := range list {
			out = append(out, providerNullArrays(schemas, items, entry, at+"[]", depth+1)...)
		}
	case "object":
		object, _ := value.(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		for name, property := range properties {
			if child, present := object[name]; present {
				shape, _ := property.(map[string]any)
				out = append(out, providerNullArrays(schemas, shape, child, at+"."+name, depth+1)...)
			}
		}
	}
	return out
}
