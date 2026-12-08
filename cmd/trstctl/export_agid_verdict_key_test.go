// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/kek"
)

// The Compose evaluation stack exports the control plane's public verdict key
// in a one-shot before the signer installs trust, so the control plane never
// starts without it. The one-shot publishes only the public half, and a second
// run is idempotent.
func TestExportAGIDVerdictKeyPublishesOnlyThePublicHalf(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Secrets.KEKFile = filepath.Join(dir, "secrets", "kek.bin")
	cfg.Signer.KeyStoreDir = filepath.Join(dir, "keys")
	if err := os.MkdirAll(filepath.Dir(cfg.Secrets.KEKFile), 0o700); err != nil {
		t.Fatal(err)
	}
	// The signer creates the deployment KEK on its first start; the one-shot
	// waits for it, so the test plays the signer's part.
	wrapper, err := kek.LoadOrCreate(cfg.Secrets.KEKFile)
	if err != nil {
		t.Fatal(err)
	}
	wrapper.Destroy()
	var first, second bytes.Buffer
	for i, out := range []*bytes.Buffer{&first, &second} {
		handled, err := runOneShotCommand(t.Context(), cfg, rootFlags{exportAGIDVerdictKey: true}, out)
		if !handled || err != nil {
			t.Fatalf("run %d: handled=%v err=%v", i, handled, err)
		}
	}
	if first.String() != second.String() || !strings.Contains(first.String(), "reachability-verdict-v1.pub") {
		t.Fatalf("outputs differ or omit the path:\n%s\n%s", first.String(), second.String())
	}
	pub, err := os.ReadFile(filepath.Join(cfg.Signer.KeyStoreDir, "agid-control-plane", "reachability-verdict-v1.pub"))
	if err != nil || !strings.HasPrefix(string(pub), "-----BEGIN PUBLIC KEY-----") || strings.Contains(string(pub), "PRIVATE") {
		t.Fatalf("public export = %q, %v", pub, err)
	}
}
