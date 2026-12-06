// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/pqc"
)

// new-request creates a composite key and a request that proves possession of
// it, keeps the key private to the machine, and never overwrites a file.
func TestCertificateNewRequestCreatesACompositeKeyAndRequest(t *testing.T) {
	dir := t.TempDir()
	keyFile, csrFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "request.pem")
	var stdout, stderr bytes.Buffer
	if code := runCertificateNewRequest([]string{"--dns", "signer.example.test,alt.example.test", "--key-out", keyFile, "--csr-out", csrFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), string(pqc.DefaultHybrid)) {
		t.Fatalf("output does not name the algorithm: %s", stdout.String())
	}
	raw, err := os.ReadFile(csrFile) // #nosec G304 -- test reads its own file under t.TempDir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatal("the request is not a PEM certificate request")
	}
	info, recognized, err := pqc.ParseCompositeCSR(block.Bytes)
	if err != nil || !recognized || info.KeyAlgorithm != string(pqc.DefaultHybrid) || len(info.DNSNames) != 2 {
		t.Fatalf("request: %+v recognized=%v err=%v", info, recognized, err)
	}
	stat, err := os.Stat(keyFile)
	if err != nil || stat.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, err %v", stat.Mode().Perm(), err)
	}
	keyPEM, err := os.ReadFile(keyFile) // #nosec G304 -- test reads its own file under t.TempDir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if keyBlock, _ := pem.Decode(keyPEM); keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		t.Fatal("the key is not PKCS#8 PEM")
	}

	// A second run must not replace either file.
	stderr.Reset()
	if code := runCertificateNewRequest([]string{"--dns", "signer.example.test", "--key-out", keyFile, "--csr-out", filepath.Join(dir, "other.pem")}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not overwritten") {
		t.Fatalf("overwrite: exit %d: %s", code, stderr.String())
	}
	after, _ := os.ReadFile(keyFile) // #nosec G304 -- test reads its own file under t.TempDir (CWE-22)
	if !bytes.Equal(after, keyPEM) {
		t.Fatal("the existing key was replaced")
	}
	// A request file that exists: the new key is not left behind.
	orphan := filepath.Join(dir, "orphan-key.pem")
	if code := runCertificateNewRequest([]string{"--dns", "signer.example.test", "--key-out", orphan, "--csr-out", csrFile}, &stdout, &stderr); code != 1 {
		t.Fatalf("existing request: exit %d", code)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("a key was left behind without its request")
	}
}

func TestCertificateNewRequestAlgorithmsAndRefusals(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	for i, algorithm := range []string{"ML-DSA-65", "MLDSA44-Ed25519-SHA512", "HYBRID"} {
		key := filepath.Join(dir, "k"+string(rune('a'+i)))
		if code := runCertificateNewRequest([]string{"--key-algorithm", algorithm, "--common-name", "svc", "--key-out", key, "--csr-out", key + ".csr"}, &stdout, &stderr); code != 0 {
			t.Fatalf("%s: exit %d: %s", algorithm, code, stderr.String())
		}
	}
	if code := runCertificateNewRequest([]string{"--key-algorithm", "RSA-2048", "--common-name", "svc", "--key-out", filepath.Join(dir, "r"), "--csr-out", filepath.Join(dir, "r.csr")}, &stdout, &stderr); code != 1 {
		t.Fatalf("classical algorithm: exit %d", code)
	}
	if code := runCertificateNewRequest([]string{"--key-out", filepath.Join(dir, "n"), "--csr-out", filepath.Join(dir, "n.csr")}, &stdout, &stderr); code != 1 {
		t.Fatalf("no names: exit %d", code)
	}
	if code := runCertificateNewRequest([]string{"--common-name", "svc"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing outputs: exit %d", code)
	}
}
