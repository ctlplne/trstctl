// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// The API refuses a field that it does not know: a misspelled limit that was dropped instead
// would leave no limit at all. Every operation that takes a JSON body is sent one such field.
func TestEveryOperationRefusesAnUnknownRequestField(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "field-checker", "*")
	const id = "7e1f0c2a-7a43-4c55-9d2b-1f3a5c9e0b11"
	const field = "zz_unknown_field"

	// The rotation of a trust source reads the source before the request, so it needs one.
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	jwk, err := crypto.PublicJWK(key.Public(), "one")
	if err != nil {
		t.Fatal(err)
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", token, "unknown-field-source", map[string]any{
		"name": "fields", "method": "k8s_sat", "issuer": "https://cluster.example.test", "audience": "trstctl",
		"allowed_service_account": []string{"qa/only-this-one"}, "jwks": crypto.JWKS{Keys: []crypto.JWK{jwk}},
	})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "allowed_service_account") {
		t.Errorf("a misspelled limit of a trust source: HTTP %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", token, "unknown-field-source-2", map[string]any{
		"name": "fields-two", "method": "k8s_sat", "issuer": "https://cluster.example.test", "audience": "trstctl", "jwks": crypto.JWKS{Keys: []crypto.JWK{jwk}},
	})
	var source struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &source) != nil {
		t.Fatalf("trust source: HTTP %d %s", status, raw)
	}

	status, raw = secretsReqKey(t, h, http.MethodGet, "/api/v1/openapi.json", token, "", nil)
	var spec struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			RequestBody *struct {
				Content map[string]json.RawMessage `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &spec) != nil || len(spec.Paths) == 0 {
		t.Fatalf("openapi: HTTP %d", status)
	}
	// These refuse a value in the address before they read the body.
	addressFirst := []string{"appendPAMServiceDependentReviewPage", "compareApplicationEstate", "endAgentJob", "executeADCSDecision",
		"executeMDMCheckIn", "executeMDMCheckInWave", "importCBOM", "previewProfileRestore", "requestADCSDecisionApproval",
		"requestMDMCheckInApproval", "requestMDMCheckInWaveApproval", "resolveExpiryNotice", "restoreProfileVersion",
		"reviewApplicationCatalog", "syncApplicationTicket"}
	var accepted []string
	refused := map[string]bool{}
	sent, unread := 0, 0
	for _, path := range slices.Sorted(maps.Keys(spec.Paths)) {
		for method, operation := range spec.Paths[path] {
			if operation.RequestBody == nil || operation.RequestBody.Content["application/json"] == nil {
				continue
			}
			parts := strings.Split(path, "/")
			for i, part := range parts {
				if strings.HasPrefix(part, "{") {
					parts[i] = id
					if strings.Contains(operation.OperationID, "WorkloadAttesterTrustSource") {
						parts[i] = source.ID
					}
				}
			}
			sent++
			status, raw := secretsReqKey(t, h, strings.ToUpper(method), strings.Join(parts, "/"), token,
				fmt.Sprintf("unknown-field-%d", sent), map[string]any{field: true})
			switch {
			case status == http.StatusBadRequest && strings.Contains(string(raw), field):
				refused[operation.OperationID] = true
			case status == http.StatusBadRequest && slices.Contains(addressFirst, operation.OperationID),
				// What is not set up here, or not there, is answered before the body is read.
				status == http.StatusForbidden, status == http.StatusNotFound, status == http.StatusConflict,
				status == http.StatusNotImplemented, status == http.StatusServiceUnavailable:
				unread++
			// A cluster's audit log is in the cluster's own format, fields and all.
			case operation.OperationID == "reportKubernetesAuditEvents":
			default:
				accepted = append(accepted, fmt.Sprintf("%s %d %.200s", operation.OperationID, status, raw))
			}
		}
	}
	slices.Sort(accepted)
	t.Logf("%d operations take a body: %d refused the field, %d answered before reading it", sent, len(refused), unread)
	for _, line := range accepted {
		t.Error("did not refuse the unknown field: " + line)
	}
	// The operations that look at the body themselves before they decode it.
	for _, operation := range []string{"createWorkloadAttesterTrustSource", "updateWorkloadAttesterTrustSource",
		"rotateWorkloadAttesterTrustSource", "createAccessChangeRequest", "decideAccessChangeRequest", "createACMEDNS01ProviderConfig",
		"createConnectorTarget", "updateConnectorTarget", "createEndpointBinding", "createServiceNowTicket", "createMDMSCEPPolicy",
		"dispatchResponseIntegrations", "startPQCMigrationCampaign", "updatePQCMigrationCampaign", "startNHIReviewCampaign", "decideNHIReviewItem"} {
		if !refused[operation] {
			t.Errorf("%s did not answer 400 to the unknown field, or is no operation any more", operation)
		}
	}
}
