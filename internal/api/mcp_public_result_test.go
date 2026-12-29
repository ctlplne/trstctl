// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	publicCSR  = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"
	publicCert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	secretPEM  = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
)

// The result that the next step needs is in the answer, and nothing that unlocks a key is.
func TestMCPPublicResultReturnsWhatTheNextStepNeeds(t *testing.T) {
	answer := func(v map[string]any) []byte {
		raw, _ := json.Marshal(v)
		return raw
	}
	got, ok := mcpPublicResult("rest_issue_intermediate_ca_from_csr", "issueIntermediateCAFromCSR", http.StatusCreated,
		answer(map[string]any{"certificate_pem": publicCert, "serial": "0a01", "not_after": "2030-01-01T00:00:00Z"}))
	if !ok || len(got.Findings) != 1 || got.Findings[0].Attributes["certificate_pem"] != publicCert || got.Findings[0].Attributes["serial"] != "0a01" {
		t.Fatalf("signed intermediate = %+v, %v; want the certificate and its serial", got, ok)
	}
	got, ok = mcpPublicResult("rest_create_code_signing_key_csr", "createCodeSigningKeyCSR", http.StatusOK,
		answer(map[string]any{"key_id": "key-1", "csr_pem": publicCSR}))
	if !ok || got.Findings[0].Attributes["csr_pem"] != publicCSR || got.Findings[0].Attributes["key_id"] != "key-1" {
		t.Fatalf("code-signing CSR = %+v, %v", got, ok)
	}
	got, ok = mcpPublicResult("rest_create_root_ca", "createRootCA", http.StatusCreated,
		answer(map[string]any{"id": "0b7e3b7e-0000-4000-8000-000000000001", "signer_handle": "ca-root-1", "certificate_pem": publicCert}))
	if !ok || got.Findings[0].Attributes["id"] == "" || got.Findings[0].Attributes["signer_handle"] != "ca-root-1" {
		t.Fatalf("created root = %+v, %v; want its id and signer handle", got, ok)
	}

	// A PEM block of a key, and a multi-line value in any other field, are not passed on.
	got, ok = mcpPublicResult("rest_create_root_ca", "createRootCA", http.StatusCreated,
		answer(map[string]any{"id": "0b7e3b7e-0000-4000-8000-000000000001", "certificate_pem": publicCert + secretPEM, "signer_handle": "a\nb"}))
	if !ok {
		t.Fatal("the id alone is a result")
	}
	for name, value := range got.Findings[0].Attributes {
		if strings.Contains(value, "PRIVATE") || name == "signer_handle" || name == "certificate_pem" {
			t.Fatalf("attribute %s = %q must not be passed on", name, value)
		}
	}
	if _, ok := mcpPublicResult("rest_list_things", "listCertificates", http.StatusOK, answer(map[string]any{"id": "x"})); ok {
		t.Fatal("an operation without a public result answered one")
	}
	if _, ok := mcpPublicResult("rest_create_root_ca", "createRootCA", http.StatusConflict, answer(map[string]any{"id": "x"})); ok {
		t.Fatal("a refusal answered a result")
	}
}
