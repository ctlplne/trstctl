// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// An assistant asks for a certificate of an identity with a request of its own. The person who
// approves reads every name in that request, the last as well as the first: the certificate
// is for them, whatever the identity is called.
func TestAReviewerReadsEveryNameOfACertificateRequest(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	names := []string{"test-printer.example.internal"}
	for i := range 60 {
		names = append(names, fmt.Sprintf("a-harmless-and-rather-long-name-%02d.example.internal", i))
	}
	names = append(names, "*.example.internal")
	der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "sso-admin.example.internal", DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"to": "issued", "reason": "a new key",
		"subject_csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	const id, path = "11111111-1111-4111-8111-111111111111", "/api/v1/identities/{id}/transitions"
	r := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(path, "{id}", id), nil)
	r.SetPathValue("id", id)
	got, err := New(nil, nil, nil).askedInPlainWords(t.Context(), r, "tenant", path, body)
	if err != nil {
		t.Fatal(err)
	}
	// The names stand under the argument that carries the request.
	want := []string{"asks:subject csr pem common name: sso-admin.example.internal", "asks:subject csr pem key algorithm: ECDSA"}
	for i, name := range names {
		want = append(want, fmt.Sprintf("asks:subject csr pem DNS name %d of %d: %s", i+1, len(names), name))
	}
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("the reviewer does not read %q", line)
		}
	}
	if strings.Contains(strings.Join(got, "\n"), "not shown") {
		t.Errorf("something is hidden: %q", got)
	}
}
