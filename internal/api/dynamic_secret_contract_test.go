// SPDX-License-Identifier: BUSL-1.1

package api_test

import "testing"

func TestDynamicSecretContractsExposeProviderConfigurationAndEffectFreePreview(t *testing.T) {
	doc := fetchSpec(t)
	paths := doc["paths"].(map[string]any)
	providersPath, ok := paths["/api/v1/secrets/leases/providers"].(map[string]any)
	if !ok {
		t.Fatal("dynamic-secret contract does not expose the tenant provider catalog")
	}
	providersOperation := providersPath["get"].(map[string]any)
	if providersOperation["operationId"] != "listDynamicSecretProviders" || providersOperation["x-trstctl-permission"] != "secrets:read" {
		t.Fatalf("dynamic-secret provider catalog operation = %#v", providersOperation)
	}
	previewPath, ok := paths["/api/v1/secrets/leases/preview"].(map[string]any)
	if !ok {
		t.Fatal("dynamic-secret contract does not expose an effect-free preview route")
	}
	previewOperation := previewPath["post"].(map[string]any)
	if previewOperation["operationId"] != "previewDynamicSecretLease" || previewOperation["x-trstctl-permission"] != "secrets:write" {
		t.Fatalf("dynamic-secret preview operation = %#v", previewOperation)
	}

	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	request := schemas["DynamicLeaseRequest"].(map[string]any)
	if request["properties"].(map[string]any)["preview_fingerprint"] == nil {
		t.Fatalf("dynamic lease issue request does not accept reviewed evidence: %#v", request)
	}
	catalog := schemas["DynamicSecretProviderCatalog"].(map[string]any)
	for _, field := range []string{"capability", "configuration_mode", "configuration_changes_require_restart", "secret_delivery", "supported_providers", "configured_providers", "blockers", "secret_data_handling"} {
		if !dynamicSecretContractContains(catalog["required"], field) {
			t.Fatalf("provider catalog does not require %s: %#v", field, catalog["required"])
		}
	}
	configured := schemas["DynamicSecretConfiguredProvider"].(map[string]any)
	fields := configured["properties"].(map[string]any)
	for _, key := range []string{"minimum_ttl_seconds", "maximum_ttl_seconds"} {
		field, ok := fields[key].(map[string]any)
		if !ok || field["type"] != "integer" {
			t.Errorf("provider catalog needs an integer %s", key)
		}
	}
	preview := schemas["DynamicLeasePreview"].(map[string]any)
	for _, field := range []string{"capability", "operation", "ready", "effect_free", "provider_id", "provider_type", "role", "effective_ttl_seconds", "maximum_ttl_seconds", "request_fingerprint", "preview_writes", "preview_external_effects", "execute_writes", "execute_external_effects", "recovery_steps", "verification_steps", "secret_data_handling"} {
		if !dynamicSecretContractContains(preview["required"], field) {
			t.Fatalf("dynamic lease preview does not require %s: %#v", field, preview["required"])
		}
	}
}

func dynamicSecretContractContains(value any, want string) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestDynamicLeaseContractDistinguishesRevocationFromProviderCompletion(t *testing.T) {
	doc := fetchSpec(t)
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	lease := schemas["DynamicLease"].(map[string]any)
	properties := lease["properties"].(map[string]any)
	for _, field := range []string{"hard_expires_at", "native_expires_at", "revocation_status", "revoked_at", "revocation_completed_at"} {
		if properties[field] == nil {
			t.Errorf("lease metadata hides durable %s", field)
		}
		if dynamicSecretContractContains(lease["required"], field) {
			t.Errorf("%s must remain optional for older immutable operation receipts", field)
		}
	}
}

func TestDynamicLeaseHistoryContract(t *testing.T) {
	doc := fetchSpec(t)
	op := doc["paths"].(map[string]any)["/api/v1/secrets/leases"].(map[string]any)["get"].(map[string]any)
	if op["operationId"] != "listMyDynamicSecretLeases" || op["x-trstctl-permission"] != "secrets:read" {
		t.Fatal("history must be a scoped read")
	}
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	fields := schemas["DynamicLeaseReceipt"].(map[string]any)["properties"].(map[string]any)
	for _, k := range []string{"id", "provider", "role", "state", "requested_at", "expires_at", "revocation_status", "last_failure_cause"} {
		if len(fields) != 8 || fields[k] == nil {
			t.Fatal("history must contain only the eight receipt fields")
		}
	}
}
