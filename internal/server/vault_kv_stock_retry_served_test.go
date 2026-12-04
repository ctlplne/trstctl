// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestVaultKVStockRetryReplaysThenRewriteIsNew pins the stock-CLI contract the
// real-client CI job relies on: an exact retry of a keyless KV write replays the
// original receipt (C0359 must not turn it into a second version), while the same
// body written again after an intervening write is a new command.
func TestVaultKVStockRetryReplaysThenRewriteIsNew(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "Vault stock retry tenant")
	token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	put := func(v string) (int, string) {
		st, b := doBearer(t, h.ts, http.MethodPut, "/v1/secret/data/retry-app", token, "",
			map[string]any{"data": map[string]string{"k": v}})
		return st, string(b)
	}
	s1, first := put("a")
	s2, retry := put("a")
	if s1 != http.StatusOK || s2 != http.StatusOK || first != retry {
		t.Fatalf("exact retry did not replay: %d %s / %d %s", s1, first, s2, retry)
	}
	if _, second := put("b"); second == first {
		t.Fatal("distinct write replayed the first receipt")
	}
	if _, third := put("a"); third == first {
		t.Fatal("rewriting an earlier value after an intervening write replayed the old receipt")
	}
}
