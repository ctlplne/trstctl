// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// The key ceremony runbook gives the openssl command for signing an issuing CA's request
// with an offline root. This runs that exact text and puts the result through the check
// the import makes, so the page cannot drift from what is accepted.
func TestRunbookOpenSSLCommandMakesAnAcceptedOfflineIntermediate(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	page, err := os.ReadFile("../../docs/runbooks/key-ceremony.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(page), "   cat > intermediate.ext <<'EXT'\n")
	if !found {
		t.Fatal("the runbook has no extension file block")
	}
	block, _, _ := strings.Cut(rest, "\n   ```\n")
	lines := strings.Split("   cat > intermediate.ext <<'EXT'\n"+block, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimPrefix(line, "   ")
	}
	script := strings.Join(lines, "\n")

	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...) // #nosec G204 -- openssl and the shell commands of the runbook, in the test's own folder (CWE-78)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "root-key.pem",
		"-out", "root.pem", "-days", "3650", "-subj", "/CN=Example Offline Root CA",
		"-addext", "basicConstraints=critical,CA:TRUE,pathlen:1", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
	run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "intermediate-key.pem",
		"-out", "intermediate.csr", "-subj", "/CN=Example Issuing CA")
	run("sh", "-ec", script)

	der := func(file string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, file)) // #nosec G304 -- a file that the test made in its own folder (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatalf("%s is not PEM", file)
		}
		return block.Bytes
	}
	run("openssl", "pkey", "-in", "intermediate-key.pem", "-pubout", "-outform", "DER", "-out", "intermediate.pub.der")
	public, err := os.ReadFile(filepath.Join(dir, "intermediate.pub.der")) // #nosec G304 -- a file that the test made in its own folder (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := crypto.VerifyOfflineSignedIntermediate(der("root.pem"), der("intermediate.pem"), crypto.PublicKey{DER: public}, crypto.HierarchyCAProfile{
		CommonName: "Example Issuing CA", MaxPathLen: 0, TTL: 825 * 24 * time.Hour,
		PermittedDNSDomains: []string{"example.internal"}, SignatureAlgorithm: "ecdsa-p256",
	})
	if err != nil {
		t.Fatal(err)
	}
	if issued.MaxPathLen != 0 || len(issued.PermittedDNSDomains) != 1 {
		t.Fatalf("intermediate = %+v", issued)
	}
}
