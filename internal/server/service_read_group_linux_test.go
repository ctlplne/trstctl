// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
)

func TestConnectorRegistryServiceReadGroup(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	gid := os.Getegid()
	if gid == 0 {
		gid = 99
	}
	raw, err := json.Marshal(map[string]any{"enabled": []string{"nginx"}, "local_profiles": map[string]any{"edge": map[string]any{
		"allowed_roots":       []string{dir},
		"service_read_groups": []map[string]any{{"path": keyPath, "connector": "nginx", "gid": gid}},
		"actions":             []map[string]any{{"logical_name": "nginx", "command": regularHostCommand(t, "/usr/bin/true"), "pass_args": true}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Connectors
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	registry, err := connectorRegistryFromConfig(cfg, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	target, err := json.Marshal(map[string]string{"profile": "edge", "cert_path": certPath, "key_path": keyPath})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := []byte("test leaf"), []byte("test material")
	if err := registry.Deploy(context.Background(), connector.DeployPayload{
		Connector: "nginx", Target: "edge", TargetConfig: target, CertPEM: cert, KeyPEM: key, Fingerprint: crypto.SHA256Hex(cert),
	}); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{certPath: 0o600, keyPath: 0o640} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Fatalf("mode for %s = %o, want %o", path, st.Mode().Perm(), mode)
		}
	}
}
