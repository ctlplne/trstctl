// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

const c0385RootPEM = `-----BEGIN CERTIFICATE-----
MIIBZDCCAQqgAwIBAgIUAXGqBBLXZ+FpeTy+qw6f8U90VKgwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNdGVzdCB0cG0gcm9vdDAeFw0yNjEyMDQwNDQ4MjBaFw0zNjEy
MDEwNDQ4MjBaMBgxFjAUBgNVBAMMDXRlc3QgdHBtIHJvb3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAQdOmASOoCfpOPpwIlIuBT8gihYVn2Pl6jCJ4e5Vs3QXbNa
3yiv/1PnYXZaloKt65D/1zR5FfOAnexbHhVktODHozIwMDAdBgNVHQ4EFgQUU5+L
jvI6yRQbKhcOT6U7jlX5u78wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI
ADBFAiEA/g/pP4vBb6/e/vCk2z2by6jNsS95nq2C8fltp4ftbHwCIF9Ptx3UznIb
u/Sisf04RaCFXCQUJn7mZsdPkQrElVjs
-----END CERTIFICATE-----
`

// A tpm source needs roots and nothing else: a quote is made over a challenge
// the control plane issues per request (C0385), so the stored nonce is no
// longer required. One that is sent must still be well formed.
func TestC0385TPMTrustSourceNeedsNoStoredNonce(t *testing.T) {
	roots := []string{c0385RootPEM}
	if err := validateWorkloadAttesterTrustMaterial("tpm", nil, roots, ""); err != nil {
		t.Fatalf("tpm source without a stored nonce rejected: %v", err)
	}
	if err := validateWorkloadAttesterTrustMaterial("tpm", nil, roots, "bm9uY2U="); err != nil {
		t.Fatalf("tpm source with a stored nonce rejected: %v", err)
	}
	if err := validateWorkloadAttesterTrustMaterial("tpm", nil, roots, "not base64!"); err == nil {
		t.Fatal("a malformed stored nonce was accepted")
	}
	if err := validateWorkloadAttesterTrustMaterial("tpm", nil, nil, ""); err == nil {
		t.Fatal("a tpm source with no roots was accepted")
	}
}
