// SPDX-License-Identifier: BUSL-1.1

package pluginhost_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/pluginhost"
)

// C0444: a module signature covers a domain-separated statement naming the
// role, name, version and digest, never the bare bytes.
func TestC0444ModuleSignatureCoversTheStatementOnly(t *testing.T) {
	tp, sign := trustedSigner(t)
	module := helloWASM
	id := testID
	manifest := []byte(`{"name":"hello"}`)

	if _, err := tp.VerifyProvenance(id, module, sign(pluginhost.ModuleStatement(id, module))); err != nil {
		t.Fatalf("the module statement refused: %v", err)
	}
	refused := map[string][]byte{
		"bare bytes":                 sign(module),
		"manifest-context statement": sign(pluginhost.ManifestStatement(id, module, manifest)),
		"renamed":                    sign(pluginhost.ModuleStatement(pluginhost.ModuleID{Kind: id.Kind, Name: "other", Version: id.Version}, module)),
		"re-versioned":               sign(pluginhost.ModuleStatement(pluginhost.ModuleID{Kind: id.Kind, Name: id.Name, Version: "9.9.9"}, module)),
		"another role":               sign(pluginhost.ModuleStatement(pluginhost.ModuleID{Kind: pluginhost.KindCA, Name: id.Name, Version: id.Version}, module)),
	}
	for name, sig := range refused {
		if _, err := tp.VerifyProvenance(id, module, sig); err == nil {
			t.Errorf("%s verified as the module signature", name)
		}
	}
	// And the reverse: a module signature is not a manifest signature.
	provenance, err := tp.VerifyProvenance(id, module, sign(pluginhost.ModuleStatement(id, module)))
	if err != nil {
		t.Fatal(err)
	}
	manifestStatement := pluginhost.ManifestStatement(id, module, manifest)
	if err := tp.VerifyPublisher(provenance.Publisher, manifestStatement, sign(pluginhost.ModuleStatement(id, module))); err == nil {
		t.Error("a module-context signature verified as a manifest signature")
	}
	if err := tp.VerifyPublisher(provenance.Publisher, manifestStatement, sign(manifest)); err == nil {
		t.Error("a bare-byte signature verified as a manifest signature")
	}
	if err := tp.VerifyPublisher(provenance.Publisher, manifestStatement, sign(manifestStatement)); err != nil {
		t.Errorf("the manifest statement refused: %v", err)
	}
	// An unnamed identity is refused before any signature is checked.
	if _, err := tp.VerifyProvenance(pluginhost.ModuleID{Kind: "x", Name: id.Name, Version: id.Version}, module, sign(pluginhost.ModuleStatement(id, module))); err == nil {
		t.Error("an unknown kind was admitted")
	}
}

func TestC0444HighWaterRefusesRollbackAndSecondBuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hw.json")
	hw, err := pluginhost.NewHighWater(path)
	if err != nil {
		t.Fatal(err)
	}
	id := func(v string) pluginhost.ModuleID {
		return pluginhost.ModuleID{Kind: pluginhost.KindCA, Name: "ca-one", Version: v}
	}
	const a, b = "aa", "bb"
	if err := hw.Admit(id("1.2.0"), a); err != nil {
		t.Fatal(err)
	}
	if err := hw.Admit(id("1.2.0"), a); err != nil {
		t.Fatalf("re-admitting the same build: %v", err)
	}
	if err := hw.Admit(id("1.1.9"), a); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("a lower version admitted: %v", err)
	}
	if err := hw.Admit(id("1.2.0"), b); err == nil || !strings.Contains(err.Error(), "different build") {
		t.Fatalf("a second build at one version admitted: %v", err)
	}
	// The record persists across a restart and keeps its mark after refusals.
	again, _ := pluginhost.NewHighWater(path)
	if err := again.Admit(id("1.1.9"), a); err == nil {
		t.Fatal("rollback admitted after restart")
	}
	if err := again.Admit(id("1.3.0"), b); err != nil {
		t.Fatalf("an upgrade refused: %v", err)
	}
	if err := again.Admit(id("1.2.0"), a); err == nil {
		t.Fatal("the old version admitted after an upgrade")
	}
	// Another role with the same name is its own record.
	if err := again.Admit(pluginhost.ModuleID{Kind: pluginhost.KindDNS, Name: "ca-one", Version: "0.0.1"}, a); err != nil {
		t.Fatalf("a different role shares the mark: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v %v", info, err)
	}
	if _, err := pluginhost.NewHighWater(""); err == nil {
		t.Fatal("an empty path was accepted")
	}
}
