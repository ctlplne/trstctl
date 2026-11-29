// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/url"
	"testing"
)

func TestExchangeSPIFFEIDSeparatesLoginMethods(t *testing.T) {
	const principal = "system:serviceaccount:payments:api"
	const domain = "example.test"
	if got, want := exchangeSPIFFEID(domain, "kubernetes", principal),
		"spiffe://example.test/ns/payments/sa/api"; got != want {
		t.Fatalf("Kubernetes identity = %q, want %q", got, want)
	}
	for _, method := range []string{"oidc", "jwt", "gcp", "azure"} {
		want := "spiffe://example.test/machine/" + method + "/" + url.PathEscape(principal)
		if got := exchangeSPIFFEID(domain, method, principal); got != want {
			t.Errorf("%s identity = %q, want %q", method, got, want)
		}
	}
}
