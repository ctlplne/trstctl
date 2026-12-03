// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/succession"
)

// TestN0071OperatorReadsTheSuccessorAttestationKeyFromTheSignerHost: the one-shot
// mode creates the key inside the keystore on first use, prints the same public
// key and its SHA-256 afterwards, and reaches no listener.
func TestN0071OperatorReadsTheSuccessorAttestationKeyFromTheSignerHost(t *testing.T) {
	dir := t.TempDir()
	kekPath := filepath.Join(t.TempDir(), "kek")
	local, err := kek.LoadOrCreate(kekPath)
	if err != nil {
		t.Fatal(err)
	}
	local.Destroy()

	run := func() (string, string, error) {
		var out, info bytes.Buffer
		err := runSuccessorAttestationKey(dir, kekPath, "", "", "", time.Second, &out, &info)
		return out.String(), info.String(), err
	}
	first, firstInfo, err := run()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.ParsePublicKeyPEM([]byte(first))
	if err != nil {
		t.Fatalf("stdout is not one public key PEM: %v", err)
	}
	if pub.Algorithm != succession.SuccessorAttestationAlgorithm {
		t.Fatalf("attestation key algorithm = %s", pub.Algorithm)
	}
	if want := crypto.SHA256Hex(pub.DER); !strings.Contains(firstInfo, want) {
		t.Fatalf("fingerprint output %q does not carry the SHA-256 %s", firstInfo, want)
	}
	second, _, err := run()
	if err != nil || second != first {
		t.Fatalf("second run changed the key or failed: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pcas_successor-attestation_v1") && strings.HasSuffix(e.Name(), ".key") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the sealed attestation key is not in the keystore: %v", entries)
	}
	// A missing keystore, KEK or wrong KEK creates nothing.
	var out, info bytes.Buffer
	if err := runSuccessorAttestationKey("", kekPath, "", "", "", time.Second, &out, &info); err == nil {
		t.Fatal("ran without a keystore")
	}
	if err := runSuccessorAttestationKey(filepath.Join(dir, "missing"), kekPath, "", "", "", time.Second, &out, &info); err == nil {
		t.Fatal("ran against a keystore that does not exist")
	}
	if err := runSuccessorAttestationKey(dir, filepath.Join(t.TempDir(), "no-kek"), "", "", "", time.Second, &out, &info); err == nil {
		t.Fatal("ran without a KEK")
	}
	if out.Len() != 0 {
		t.Fatalf("a refused run printed a key: %q", out.String())
	}
}
