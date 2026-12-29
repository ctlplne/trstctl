// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestProviderOpenAPIReflectsAttachedRoutes(t *testing.T) {
	h := NewHandler(Config{License: providerLicense(t, 10)})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/provider/v1/openapi.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("Provider OpenAPI = %d: %s", w.Code, w.Body.String())
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
		Paths   map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Parameters  []struct {
				Name     string `json:"name"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			Security []map[string][]string `json:"security"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" || len(doc.Paths) < 20 {
		t.Fatalf("incomplete Provider OpenAPI: version=%q paths=%d", doc.OpenAPI, len(doc.Paths))
	}
	if _, ok := doc.Paths["/provider/v1/auth/saml/login"]; ok {
		t.Fatal("unconfigured SAML route was advertised")
	}
	if _, ok := doc.Paths["/provider/scim/v2/Users"]; ok {
		t.Fatal("unconfigured SCIM route was advertised")
	}
	if _, ok := doc.Paths["/provider/v1/openapi.json"]; ok {
		t.Fatal("spec endpoint must not describe itself as a customer operation")
	}
	for _, target := range []string{
		"post /provider/v1/tenants", "get /provider/v1/tenants",
		"get /provider/v1/tenants/{id}/brand", "put /provider/v1/tenants/{id}/brand",
		"get /provider/v1/tenants/{id}/usage-evidence", "post /provider/v1/breakglass/{id}/consent",
	} {
		method, path, _ := strings.Cut(target, " ")
		op, ok := doc.Paths[path][method]
		if !ok || op.OperationID == "" {
			t.Fatalf("missing documented Provider operation %s", target)
		}
	}
	for path, methods := range doc.Paths {
		for method, op := range methods {
			// A public route is authenticated by what the identity provider signed, not by a key.
			if method != "post" && method != "put" || len(op.Security) == 0 {
				continue
			}
			if !hasRequiredHeader(op.Parameters, "Idempotency-Key") {
				t.Errorf("%s %s lacks required Idempotency-Key", method, path)
			}
		}
	}
	// Keep the document tied to the real Provider dispatch. These patterns
	// extract every exact and customer-id route from handler.go's switch arms.
	source, err := os.ReadFile("handler.go")
	if err != nil {
		t.Fatal(err)
	}
	exact := regexp.MustCompile(`case r.Method == http.Method(Get|Post|Put) && r.URL.Path == "([^"]+)"`)
	for _, match := range exact.FindAllStringSubmatch(string(source), -1) {
		if match[2] == "/provider/v1/openapi.json" {
			continue
		}
		if strings.HasPrefix(match[2], "/provider/v1/auth/saml/") {
			continue // this fixture deliberately has no attached SAML service
		}
		method := strings.ToLower(match[1])
		if _, ok := doc.Paths[match[2]][method]; !ok {
			t.Errorf("served exact route absent from OpenAPI: %s %s", method, match[2])
		}
	}
	dynamic := regexp.MustCompile(`case r.Method == http.Method(Get|Post|Put) && strings.HasPrefix\(r.URL.Path, "([^"]+)"\) && strings.HasSuffix\(r.URL.Path, "([^"]+)"\)`)
	for _, match := range dynamic.FindAllStringSubmatch(string(source), -1) {
		method, path := strings.ToLower(match[1]), match[2]+"{id}"+match[3]
		if _, ok := doc.Paths[path][method]; !ok {
			t.Errorf("served customer route absent from OpenAPI: %s %s", method, path)
		}
	}
}

func TestProviderQuotaSchemaDoesNotPromisePerCustomerTenantCap(t *testing.T) {
	doc := providerOpenAPIDocument(false, false)
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"ProviderQuota", "ProviderQuotaRequest"} {
		properties := schemas[name].(map[string]any)["properties"].(map[string]any)
		if _, ok := properties["max_tenants"]; ok {
			t.Errorf("%s promises an unenforced per-customer tenant cap", name)
		}
	}
}

func TestProviderRoleContractExplainsSignedIdentityCeiling(t *testing.T) {
	doc := providerOpenAPIDocument(false, false)
	paths := doc["paths"].(map[string]map[string]any)
	op := paths["/provider/v1/operators/{id}/role"]["post"].(map[string]any)
	if !strings.Contains(op["summary"].(string), "maximum") {
		t.Fatalf("role operation hides its ceiling semantics: %v", op["summary"])
	}
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"ProviderOperatorIdentity", "ProviderRoleRequest"} {
		properties := schemas[name].(map[string]any)["properties"].(map[string]any)
		role := properties["role"].(map[string]any)
		description, _ := role["description"].(string)
		if !strings.Contains(description, "signed IdP role") || !strings.Contains(description, "lower") {
			t.Errorf("%s.role omits the effective signed-role restriction: %q", name, description)
		}
	}
}

func TestProviderOpenAPIIncludesConfiguredIdentityRoutes(t *testing.T) {
	doc := providerOpenAPIDocument(true, true)
	paths, ok := doc["paths"].(map[string]map[string]any)
	if !ok {
		t.Fatalf("Provider paths have unexpected type %T", doc["paths"])
	}
	for _, target := range []string{
		"get /provider/v1/auth/saml/login", "post /provider/v1/auth/saml/acs",
		"get /provider/v1/auth/saml/metadata", "get /provider/scim/v2/ServiceProviderConfig",
		"post /provider/scim/v2/Users", "get /provider/scim/v2/Users",
		"get /provider/scim/v2/Users/{id}", "put /provider/scim/v2/Users/{id}",
		"patch /provider/scim/v2/Users/{id}", "delete /provider/scim/v2/Users/{id}",
		"get /provider/scim/v2/Groups", "get /provider/scim/v2/Groups/{id}",
		"patch /provider/scim/v2/Groups/{id}",
		"get /provider/v1/tenants/{id}/breakglass",
	} {
		method, path, _ := strings.Cut(target, " ")
		if _, ok := paths[path][method]; !ok {
			t.Errorf("configured identity route absent from OpenAPI: %s", target)
		}
	}
	operationCount := 0
	for _, methods := range paths {
		operationCount += len(methods)
	}
	// A89 adds POST /provider/scim/v2/Bulk.
	// A90 added the role catalog (GET /roles) and PUT/DELETE /roles/{id}: 34 paths, 43 operations;
	// A96 added GET /tenants/{id}/isolation: 35 / 44.
	// Tenant templates added /templates (record, list), /templates/{id},
	// its rollout and rollout preview, and a customer's /template and
	// /template-drift: 41 / 51. A187 added a customer's /assurance-reports and
	// /assurance-reports/{run_id}: 43 / 53. A221 added PUT /scim/v2/Groups/{id}: 43 / 54.
	// MSP-2 added a customer's /billing-companies (GET) and
	// /billing-companies/{target} (PUT, DELETE): 45 / 57, and its
	// /billing-sync push history (GET): 46 / 58.
	// /psa-tickets (GET, MSP-3): 47 / 59; /rmm-devices (GET, MSP-9): 48 / 60;
	// /rmm-devices/{target}/{device}/actions (POST, MSP-9): 49 / 61;
	// /doc-records (GET, MSP-14): 50 / 62.
	// /uncertain-deliveries (GET) and its /{ref}/release (POST): 52 / 64.
	// The overview of every customer and a customer's erasure receipt: 54 / 66.
	// Opening and entering a work session: 56 / 68. The directory check: 57 / 69. The leaver action: 58 / 70.
	// The identity provider's back-channel sign-out: 59 / 71.
	// A customer's DNS names (list, permit, withdraw): 61 / 74.
	if len(paths) != 66 || operationCount != 82 {
		t.Fatalf("configured Provider/SCIM contract = %d paths / %d operations, want 66 / 82", len(paths), operationCount)
	}
	components := doc["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range regexp.MustCompile(`"\$ref":"#/components/schemas/([^"]+)"`).FindAllStringSubmatch(string(encoded), -1) {
		if _, ok := schemas[match[1]]; !ok {
			t.Errorf("unresolved schema reference %s", match[1])
		}
	}
	seen := map[string]bool{}
	for _, methods := range paths {
		for _, value := range methods {
			op := value.(map[string]any)
			id := op["operationId"].(string)
			if seen[id] {
				t.Errorf("duplicate operationId %s", id)
			}
			seen[id] = true
		}
	}
}

func hasRequiredHeader(params []struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
}, name string) bool {
	for _, item := range params {
		if item.Name == name && item.Required {
			return true
		}
	}
	return false
}
