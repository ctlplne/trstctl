// SPDX-License-Identifier: LicenseRef-trstctl-EE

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
		"allow_insecure_loopback": true, "bearer_token_file": tokenFile, "algorithm": "RSA-OAEP-256",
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

// N0205: with no algorithm set, new data keys are not wrapped (RSA-OAEP gives
// no integrity), but a frame wrapped earlier under RSA-OAEP-256 still opens.
func TestN0205AzureImplicitDefaultRefusesNewWrapButReadsOld(t *testing.T) {
	double := &azureDouble{current: "v1"}
	server := httptest.NewServer(double)
	defer server.Close()
	tokenFile := writeFile(t, t.TempDir(), "token", "azure-access-token\n")
	explicit := writeConfig(t, map[string]any{"azure": map[string]any{
		"allow_insecure_loopback": true, "bearer_token_file": tokenFile, "algorithm": "RSA-OAEP-256",
	}})
	implicit := writeConfig(t, map[string]any{"azure": map[string]any{
		"allow_insecure_loopback": true, "bearer_token_file": tokenFile,
	}})
	keyRef := server.URL + "/keys/signer"
	wrapped, stderr, code := invoke(t, explicit, dataKey, "wrap", "azurekv", keyRef)
	if code != ExitOK {
		t.Fatalf("explicit wrap = %d (%s)", code, stderr)
	}
	if _, _, code := invoke(t, implicit, dataKey, "wrap", "azurekv", keyRef); code == ExitOK {
		t.Fatal("wrap with no algorithm set succeeded, want refused")
	}
	plain, stderr, code := invoke(t, implicit, wrapped, "unwrap", "azurekv", keyRef)
	if code != ExitOK || string(plain) != string(dataKey) {
		t.Fatalf("unwrap of an older frame = %d (%s)", code, stderr)
	}
}
