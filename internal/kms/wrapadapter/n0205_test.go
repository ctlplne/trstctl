// SPDX-License-Identifier: BUSL-1.1

package wrapadapter

import (
	"net/http/httptest"
	"testing"
)

// N0205: the frame's algorithm is unauthenticated, so unwrap refuses one that
// is not the configured algorithm.
func TestN0205AzureUnwrapPinsTheConfiguredAlgorithm(t *testing.T) {
	double := &azureDouble{current: "v1"}
	server := httptest.NewServer(double)
	defer server.Close()
	tokenFile := writeFile(t, t.TempDir(), "token", "azure-access-token\n")
	rsa := writeConfig(t, map[string]any{"azure": map[string]any{
		"allow_insecure_loopback": true, "bearer_token_file": tokenFile,
	}})
	keyRef := server.URL + "/keys/signer"
	wrapped, stderr, code := invoke(t, rsa, dataKey, "wrap", "azurekv", keyRef)
	if code != ExitOK {
		t.Fatalf("wrap = %d (%s)", code, stderr)
	}
	aes := writeConfig(t, map[string]any{"azure": map[string]any{
		"allow_insecure_loopback": true, "bearer_token_file": tokenFile, "algorithm": "A256KW",
	}})
	if _, _, code := invoke(t, aes, wrapped, "unwrap", "azurekv", keyRef); code != ExitFailed {
		t.Fatalf("unwrap of a frame under another algorithm = %d, want refused", code)
	}
}
