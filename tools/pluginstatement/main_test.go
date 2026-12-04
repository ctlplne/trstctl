// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/pluginhost"
)

func TestStatementMatchesTheHost(t *testing.T) {
	dir := t.TempDir()
	wasm := []byte("module bytes")
	manifest := []byte(`{"version":"1.2.0"}`)
	wasmPath, manifestPath := filepath.Join(dir, "m.wasm"), filepath.Join(dir, "m.manifest.json")
	if err := os.WriteFile(wasmPath, wasm, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	id := pluginhost.ModuleID{Kind: "connector", Name: "m", Version: "1.2.0"}
	var out bytes.Buffer
	if err := run([]string{"-name", "m", "-version", "1.2.0", "-wasm", wasmPath}, &out); err != nil || !bytes.Equal(out.Bytes(), pluginhost.ModuleStatement(id, wasm)) {
		t.Fatalf("module statement: %v\n%s", err, out.Bytes())
	}
	out.Reset()
	if err := run([]string{"-name", "m", "-wasm", wasmPath, "-manifest", manifestPath}, &out); err != nil || !bytes.Equal(out.Bytes(), pluginhost.ManifestStatement(id, wasm, manifest)) {
		t.Fatalf("manifest statement: %v\n%s", err, out.Bytes())
	}
	if err := run([]string{"-name", "Bad Name", "-version", "1.0.0", "-wasm", wasmPath}, &out); err == nil {
		t.Fatal("a malformed name was accepted")
	}
}
