// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// An ML-DSA managed key is offered only for the providers that hold one
// inside themselves. The preview is ready for those and names the reason for
// the others, without touching the key service.
func TestManagedKeyPreviewOffersMLDSAOnlyWhereAProviderHoldsIt(t *testing.T) {
	for provider, holds := range map[string]bool{
		"aws": true, "gcp-kms": true, "pkcs11": true,
		"azure-key-vault": false, "tpm2": false, "yubihsm2": false,
	} {
		t.Run(provider, func(t *testing.T) {
			service := &stubManagedKeys{}
			handler := api.New(nil, nil, nil,
				api.WithInsecureHeaderResolver(),
				api.WithManagedKeyCustody(api.ManagedKeyCustodyConfiguration{Enabled: true, Provider: provider}),
				api.WithManagedKeys(service),
			)
			for _, algorithm := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/managed-keys/preview", strings.NewReader(`{"provider":"`+provider+`","algorithm":"`+algorithm+`"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Tenant-ID", managedKeyTestTenant)
				req.Header.Set("X-Subject", "operator-a")
				req.Header.Set("X-Roles", "admin")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s preview status=%d body=%s", algorithm, rec.Code, rec.Body.String())
				}
				var got api.ManagedKeyGenerationPreview
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Ready != holds || got.Algorithm != algorithm {
					t.Fatalf("%s preview ready=%v blockers=%v, want ready=%v", algorithm, got.Ready, got.Blockers, holds)
				}
				if !holds && (len(got.Blockers) != 1 || !strings.Contains(got.Blockers[0], "no ML-DSA key type")) {
					t.Fatalf("%s blockers=%v", algorithm, got.Blockers)
				}
			}
			if calls := managedKeyServiceCalls(service); calls != 0 {
				t.Fatalf("previews called the key service %d times", calls)
			}
		})
	}
}
