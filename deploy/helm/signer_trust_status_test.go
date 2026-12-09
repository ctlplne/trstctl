// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"strings"
	"testing"
)

func TestManualTrustConsoleAndInstallNotesNameTheSameSigner(t *testing.T) {
	for _, tc := range []struct{ mode, target string }{{"sidecar", "deploy/trstctl"}, {"isolated", "deploy/trstctl-signer"}} {
		t.Run(tc.mode, func(t *testing.T) {
			v := defaultishValues()
			v["signer"].(map[string]any)["mode"] = tc.mode
			data := renderConfigMapDataWithValues(t, v)
			requireLoaderKey(t, data, "TRSTCTL_SIGNER_KEY_STORE_DIR", "/data/control-plane/keys")
			if tc.mode == "sidecar" {
				requireLoaderKey(t, data, "TRSTCTL_SIGNER_SOCKET", "/run/trstctl/private/signer.sock")
			}
			cmd := data["TRSTCTL_SIGNER_TRUST_OPERATOR_COMMAND"]
			want := "kubectl -n trstctl exec -i " + tc.target + " -c signer -- /usr/local/bin/trstctl-signer --keystore=/data/signer/keys --agid-provision-verdict-pem=- --agid-verdict-key-id=agentid-reach-verdict < reviewed-verdict-key.pem"
			notes := renderChartFile(t, "NOTES.txt", v)
			if cmd != want || !strings.Contains(notes, cmd) || !strings.Contains(notes, "--export-agid-verdict-key") {
				t.Fatalf("installer and waiting page must name the same verifier and signer; command %q", cmd)
			}
			trustAt := strings.Index(notes, cmd)
			setupAt := strings.Index(notes, " setup-link")
			if setupAt <= trustAt {
				t.Fatal("new administrators need the signer trust instructions before the setup link")
			}
			v["tls"].(map[string]any)["mode"] = "disabled"
			if cmd := renderConfigMapDataWithValues(t, v)["TRSTCTL_SIGNER_TRUST_OPERATOR_COMMAND"]; cmd != "" {
				t.Fatal("configured a plaintext custody waiting page")
			}
		})
	}
}
