// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/pluginhost/wasmgen"
)

// C0444: the relay admits a module only under a signature over its own
// statement; bare bytes, another name, another version and a manifest-context
// statement are all refused, and the whole load fails loudly.
func TestC0444RelayRefusesSignaturesThatAreNotTheModuleStatement(t *testing.T) {
	module := statusModule(wasmgen.Export{Const: 0}, wasmgen.Export{Const: 0})
	id := func(name, version string) pluginhost.ModuleID {
		return pluginhost.ModuleID{Kind: pluginhost.KindConnector, Name: name, Version: version}
	}
	for name, sigFor := range map[string]func(sign func([]byte) []byte, raw []byte) []byte{
		"bare bytes": func(sign func([]byte) []byte, _ []byte) []byte { return sign(module) },
		"another name": func(sign func([]byte) []byte, _ []byte) []byte {
			return sign(pluginhost.ModuleStatement(id("other", "1.0.0"), module))
		},
		"another version": func(sign func([]byte) []byte, _ []byte) []byte {
			return sign(pluginhost.ModuleStatement(id("partner", "1.0.1"), module))
		},
		"another role": func(sign func([]byte) []byte, _ []byte) []byte {
			return sign(pluginhost.ModuleStatement(pluginhost.ModuleID{Kind: pluginhost.KindCA, Name: "partner", Version: "1.0.0"}, module))
		},
		"manifest statement": func(sign func([]byte) []byte, raw []byte) []byte {
			return sign(pluginhost.ManifestStatement(id("partner", "1.0.0"), module, raw))
		},
	} {
		dir, keyPEM, sign := signedPluginDir(t, "partner", module, pluginhost.CapNetDial)
		raw, err := os.ReadFile(filepath.Join(dir, "partner.manifest.json")) // #nosec G304 -- owned fixture under t.TempDir (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "partner.wasm.sig"), sigFor(sign, raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newRuntime(dir, keyPEM); err == nil {
			t.Errorf("%s: loaded as the module signature", name)
		}
	}
	// A module signature is not the manifest's signature.
	dir, keyPEM, sign := signedPluginDir(t, "partner", module, pluginhost.CapNetDial)
	raw, _ := os.ReadFile(filepath.Join(dir, "partner.manifest.json")) // #nosec G304 -- owned fixture under t.TempDir (CWE-22)
	for name, sig := range map[string][]byte{
		"module statement": sign(pluginhost.ModuleStatement(id("partner", "1.0.0"), module)),
		"bare manifest":    sign(raw),
	} {
		if err := os.WriteFile(filepath.Join(dir, "partner.manifest.json.sig"), sig, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newRuntime(dir, keyPEM); err == nil {
			t.Errorf("%s: loaded as the manifest signature", name)
		}
	}
	// A renamed copy keeps a valid old signature and is refused.
	dir, keyPEM, _ = signedPluginDir(t, "partner", module, pluginhost.CapNetDial)
	for _, ext := range []string{".wasm", ".wasm.sig", ".manifest.json", ".manifest.json.sig"} {
		if err := os.Rename(filepath.Join(dir, "partner"+ext), filepath.Join(dir, "renamed"+ext)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := newRuntime(dir, keyPEM); err == nil {
		t.Error("a renamed module with its old signature loaded")
	}
}

// newRuntime loads dir and closes what loaded; the caller wants the error.
func newRuntime(dir string, keyPEM []byte) (*relay.PluginRuntime, error) {
	rt, err := relay.NewPluginRuntime(context.Background(), relay.PluginConfig{
		Dir: dir, TrustedKeyPEMs: [][]byte{keyPEM}, Grant: dialGrant(), ApprovalsPath: approvalsPath(dir),
	})
	if err == nil {
		_ = rt.Close(context.Background())
	}
	return rt, err
}
