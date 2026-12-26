// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestExchangeSPIFFEIDSeparatesLoginMethods(t *testing.T) {
	const principal = "system:serviceaccount:payments:api"
	const domain = "example.test"
	if got, want := exchangeSPIFFEID(domain, "kubernetes", principal),
		"spiffe://example.test/ns/payments/sa/api"; got != want {
		t.Fatalf("Kubernetes identity = %q, want %q", got, want)
	}
	for _, method := range []string{"oidc", "jwt", "gcp", "azure"} {
		want := "spiffe://example.test/machine/" + method + "/esc.system_3aserviceaccount_3apayments_3aapi"
		if got := exchangeSPIFFEID(domain, method, principal); got != want {
			t.Errorf("%s identity = %q, want %q", method, got, want)
		}
	}
}

// Every principal gives a valid SPIFFE ID, and no two give the same one.
func TestExchangeSPIFFEIDIsValidAndNeverShared(t *testing.T) {
	principals := []string{
		"oidc:6f1c2a34-9a8b-4c5d-9e0f-1a2b3c4d5e6f", "oidc:repo:org/name:ref:refs/heads/main", "jwt:mia@corp.example",
		"mia@corp.example", "mia_40corp.example", "esc.mia_40corp.example", "a/b", "a%2Fb", "a//b", "a/b/", "/a/b",
		".", "..", "a/./b", "a/../b", "é", "a b", "trstctl-hex-613a62",
	}
	seen := map[string]string{}
	for _, principal := range principals {
		id := exchangeSPIFFEID("example.test", "oidc", principal)
		if _, err := crypto.ParseSPIFFEID(id); err != nil {
			t.Errorf("principal %q gives an invalid SPIFFE ID %q: %v", principal, id, err)
		}
		if other, taken := seen[id]; taken {
			t.Errorf("principals %q and %q share %q", principal, other, id)
		}
		seen[id] = principal
	}
	if got, want := exchangeSPIFFEID("example.test", "oidc", "oidc:repo:org/name:ref:refs/heads/main"),
		"spiffe://example.test/machine/oidc/esc.oidc_3arepo_3aorg/esc.name_3aref_3arefs/heads/main"; got != want {
		t.Errorf("GitHub subject = %q, want %q", got, want)
	}
}
