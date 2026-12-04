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

// TestC0385TPMTrustSourceRequiresNonce proves a tpm source cannot be saved
// without the nonce the attestor demands.
func TestC0385TPMTrustSourceRequiresNonce(t *testing.T) {
	roots := []string{c0385RootPEM}
	if err := validateWorkloadAttesterTrustMaterial("tpm", nil, roots, "bm9uY2U="); err != nil {
		t.Fatalf("tpm source with a nonce rejected: %v", err)
	}
	if err := validateWorkloadAttesterTrustMaterial("tpm", nil, roots, ""); err == nil {
		t.Fatal("tpm source without a nonce was accepted")
	}
}
