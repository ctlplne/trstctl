// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C0196: setting ca_file does not exempt a plain-http server URL from the
// https-only rule; pod and session tokens would otherwise travel in clear text.
func TestCAFileDoesNotWaiveTheHTTPSRuleC0196(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, []byte("not read before the scheme check"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	csiCfg := write("csi.yaml", "server: http://trstctl.example.test:8080\ntenant: t1\nstate_dir: "+state+"\nca_file: "+ca+"\n")
	if err := runCSISecrets(context.Background(), filepath.Join(dir, "csi.sock"), csiCfg); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("CSI driver with http server and ca_file: %v", err)
	}
	renderCfg := write("render.yaml", "server: http://trstctl.example.test:8080\ntenant: t1\nca_file: "+ca+"\ntoken_file: "+write("tok", "x")+"\nconsumer: c1\nstate_dir: "+state+"\ntemplates:\n  - name: a\n    destination: "+filepath.Join(dir, "out")+"\n    template: x\n")
	if err := runSecretRender(context.Background(), renderCfg); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("secret-render with http server and ca_file: %v", err)
	}
}
