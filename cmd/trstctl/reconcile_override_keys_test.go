// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// N0054: a configured quarantine override key is read from its PEM file at
// startup; a file that cannot be read or parsed stops startup instead of
// leaving an override path the operator believes exists.
func TestReconcileOverrideKeysLoadFromConfigN0054(t *testing.T) {
	t.Parallel()
	signer, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "ops.pem")
	if err := os.WriteFile(good, crypto.MarshalPublicKeyPEM(signer.Public().DER), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := reconcileOverrideKeysFromConfig(config.Reconcile{QuarantineOverrideKeys: []config.ReconcileOverrideKey{{KeyID: " ops ", PublicKeyFile: good}}})
	if err != nil || len(keys) != 1 || !bytes.Equal(keys["ops"].DER, signer.Public().DER) {
		t.Fatalf("keys = %+v err=%v", keys, err)
	}
	if keys, err := reconcileOverrideKeysFromConfig(config.Reconcile{}); err != nil || keys != nil {
		t.Fatalf("no configured keys = %+v err=%v", keys, err)
	}
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing.pem"), garbage} {
		if _, err := reconcileOverrideKeysFromConfig(config.Reconcile{QuarantineOverrideKeys: []config.ReconcileOverrideKey{{KeyID: "ops", PublicKeyFile: path}}}); err == nil {
			t.Fatalf("%s loaded", path)
		}
	}
}
