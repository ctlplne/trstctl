// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
)

// A files destination writes every configured file, and the host puts the
// previous files back, with their permissions, when the test or the reload
// action fails.
func TestFilesDestinationOnAHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses the true and false programs")
	}
	certPEM, keyPEM, chainPEM, fingerprint := hostServerCredentialWithChain(t, "redis.example.test")
	material := relay.Material{"credential.cert_pem": certPEM, "credential.key_pem": keyPEM, "credential.chain_pem": chainPEM}
	full := append(append([]byte(nil), certPEM...), chainPEM...)

	for name, tc := range map[string]struct {
		test, reload string
		wantErr      string
	}{
		"watched":      {},
		"reloaded":     {test: "ok", reload: "ok-too"},
		"test fails":   {test: "bad", reload: "ok", wantErr: "configuration test failed"},
		"reload fails": {test: "ok", reload: "bad", wantErr: "reload"},
	} {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			at := func(n string) string { return filepath.Join(root, n) }
			target := relay.HostTargetConfig{CertPath: at("tls.crt"), KeyPath: at("tls.key"), ChainPath: at("chain.pem"),
				BundlePath: at("bundle.pem"), TestAction: tc.test, ReloadAction: tc.reload}
			paths := []string{target.CertPath, target.KeyPath, target.ChainPath, target.BundlePath}
			for _, p := range paths {
				if err := os.WriteFile(p, []byte("previous"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := json.Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			profile := connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{
				{LogicalName: "ok", Command: "/usr/bin/true"}, {LogicalName: "ok-too", Command: "/usr/bin/true"},
				{LogicalName: "bad", Command: "/usr/bin/false"},
			}}
			_, err = relay.ExecuteOnHost(t.Context(), profile, relay.DeployIntent{Connector: "files", Target: "redis",
				TargetID: "files-target", TargetConfig: raw, Fingerprint: fingerprint}, material)
			want := [][]byte{full, keyPEM, chainPEM, append(append([]byte(nil), keyPEM...), full...)}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				want = [][]byte{[]byte("previous"), []byte("previous"), []byte("previous"), []byte("previous")}
			} else if err != nil {
				t.Fatal(err)
			}
			for i, p := range paths {
				got, err := os.ReadFile(p) // #nosec G304 -- fixed names below t.TempDir (CWE-22)
				if err != nil || !bytes.Equal(got, want[i]) {
					t.Fatalf("%s holds %d bytes, want %d; err=%v", filepath.Base(p), len(got), len(want[i]), err)
				}
				info, err := os.Stat(p)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("%s mode: %v err=%v", filepath.Base(p), info, err)
				}
			}
			if left, err := os.ReadDir(root); err != nil || len(left) != len(paths) {
				t.Fatalf("staging files left behind: %v %v", left, err)
			}
		})
	}
}

// A destination chooses its actions by name, so it must not be able to choose
// the stop action of a containment.
func TestFilesDestinationCannotChooseAContainmentAction(t *testing.T) {
	for _, field := range []string{"test_action", "reload_action"} {
		raw, err := json.Marshal(map[string]string{"cert_path": "/x/c", "key_path": "/x/k", field: "stop-app"})
		if err != nil {
			t.Fatal(err)
		}
		profile := connector.LocalOpsConfig{Containments: []connector.LocalContainment{{Action: "stop-app"}}}
		_, err = relay.ExecuteOnHost(t.Context(), profile, relay.DeployIntent{Connector: "files", TargetConfig: raw}, nil)
		if err == nil || !strings.Contains(err.Error(), field+" names a containment action") {
			t.Fatalf("%s: err = %v", field, err)
		}
	}
}
