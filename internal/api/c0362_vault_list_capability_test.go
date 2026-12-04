// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestC0362VaultListQueryIsListCapability proves GET ?list=true is evaluated
// as the list capability, as the Vault server does, not as read.
func TestC0362VaultListQueryIsListCapability(t *testing.T) {
	cases := []struct {
		method, target, want string
	}{
		{http.MethodGet, "/v1/secret/metadata/app?list=true", "list"},
		{http.MethodGet, "/v1/secret/data/app", "read"},
		{http.MethodGet, "/v1/secret/data/app?list=false", "read"},
		{"LIST", "/v1/secret/metadata/app", "list"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.target, nil)
		if got := vaultRequestCapability(r); got != c.want {
			t.Fatalf("%s %s = %q, want %q", c.method, c.target, got, c.want)
		}
	}
}
