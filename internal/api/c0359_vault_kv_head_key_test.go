// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestC0359VaultKVStockKeyFollowsHeadVersion proves an identical stock-CLI body
// derives a different key once another write moved the secret's head version,
// while an immediate retry (same head) derives the same key.
func TestC0359VaultKVStockKeyFollowsHeadVersion(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/secret/data/app", strings.NewReader(`{"data":{"a":"1"}}`))
	r.Header.Set("Authorization", "Bearer t-0123456789abcdef")
	w := httptest.NewRecorder()
	base, ok := vaultStockCLIKey(w, r, []byte(`{"data":{"a":"1"}}`))
	if !ok {
		t.Fatal("no stock key")
	}
	if vaultKVKeyAtHead(base, 1) == vaultKVKeyAtHead(base, 2) {
		t.Fatal("same key at different head versions")
	}
	retry := vaultKVKeyAtHead(base, 2)
	if vaultKVKeyAtHead(base, 2) != retry {
		t.Fatal("retry at the same head must replay")
	}
}
