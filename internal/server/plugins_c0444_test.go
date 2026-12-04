// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/pluginhost"
)

// C0444: the control plane admits a module only under a statement signature
// naming its role, name and version, and remembers the newest one it admitted.
func TestC0444ControlPlaneRefusesBareSignaturesRollbackAndSecondBuild(t *testing.T) {
	pubDER, sign, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := crypto.MarshalPublicKeyPEM(pubDER)
	workdir, grant := pluginGrantDir(t)
	hw := highWaterPath(t)
	load := func(dir string) error {
		pm, err := NewPluginManager(context.Background(), PluginConfig{
			HighWaterPath: hw, ConnectorDir: dir, TrustedKeyPEMs: [][]byte{keyPEM}, ConnectorGrant: grant,
		}, nil)
		if pm != nil {
			t.Cleanup(func() { _ = pm.Close(context.Background()) })
		}
		return err
	}
	module := connectorWASMFor(workdir)
	ship := func(version string, wasm, sig []byte) string {
		dir := t.TempDir()
		for file, body := range map[string][]byte{"demo.wasm": wasm, "demo.wasm.sig": sig, "demo.wasm.version": []byte(version + "\n")} {
			if err := os.WriteFile(filepath.Join(dir, file), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	statement := func(kind, name, version string, wasm []byte) []byte {
		return sign(pluginhost.ModuleStatement(pluginhost.ModuleID{Kind: kind, Name: name, Version: version}, wasm))
	}
	other := append(append([]byte(nil), module...), 0) // a trailing byte keeps it a valid module with another digest
	for name, dir := range map[string]string{
		"bare bytes":    ship("1.0.0", module, sign(module)),
		"another role":  ship("1.0.0", module, statement(pluginhost.KindCA, "demo", "1.0.0", module)),
		"another name":  ship("1.0.0", module, statement(pluginhost.KindConnector, "other", "1.0.0", module)),
		"another vers.": ship("1.0.0", module, statement(pluginhost.KindConnector, "demo", "2.0.0", module)),
	} {
		if err := load(dir); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	if err := load(ship("1.1.0", module, statement(pluginhost.KindConnector, "demo", "1.1.0", module))); err != nil {
		t.Fatalf("a correctly signed module: %v", err)
	}
	if err := load(ship("1.0.0", module, statement(pluginhost.KindConnector, "demo", "1.0.0", module))); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("a validly signed older version = %v, want a rollback refusal", err)
	}
	if err := load(ship("1.1.0", other, statement(pluginhost.KindConnector, "demo", "1.1.0", other))); err == nil || !strings.Contains(err.Error(), "different build") {
		t.Fatalf("a second build at one version = %v, want a refusal", err)
	}
	noVersion := ship("1.1.0", module, statement(pluginhost.KindConnector, "demo", "1.1.0", module))
	_ = os.Remove(filepath.Join(noVersion, "demo.wasm.version"))
	if err := load(noVersion); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("a module with no version file = %v", err)
	}
	if _, err := NewPluginManager(context.Background(), PluginConfig{ConnectorDir: t.TempDir(), TrustedKeyPEMs: [][]byte{keyPEM}}, nil); err == nil {
		t.Fatal("plugins served with no high-water record")
	}
}
