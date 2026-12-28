// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/testutil/openssltest"
)

// The device that takes the file is not this program: the stock OpenSSL has to
// open what is written here.
func TestProtectedKeyFileOpensWithOpenSSL(t *testing.T) {
	openssl := openssltest.RequireAny(t)
	for _, algorithm := range []Algorithm{ECDSAP256, RSA2048} {
		key, err := GenerateLockedKey(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		keyPEM, err := key.PrivateKeyPEM()
		if err != nil {
			t.Fatal(err)
		}
		passphrase, err := NewTransferPassphrase()
		if err != nil {
			t.Fatal(err)
		}
		protected, err := EncryptPrivateKeyPEM(keyPEM, passphrase)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(protected, passphrase) || !bytes.HasPrefix(protected, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
			t.Fatal("the file is not a protected key")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "key.pem")
		if err := os.WriteFile(path, protected, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(openssl, "pkey", "-in", path, "-passin", "env:KEY_PASSPHRASE", "-pubout") // #nosec G204 -- the test's own openssl binary and fixed arguments (CWE-78)
		cmd.Env = append(os.Environ(), "KEY_PASSPHRASE="+string(passphrase))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: openssl did not open the key file: %v\n%s", algorithm, err, out)
		}
		opened, err := DecryptPrivateKeyPEM(protected, passphrase)
		if err != nil {
			t.Fatal(err)
		}
		der, err := SelfSignedCACert(key, "match.test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := PrivateKeyMatchesCertificate(opened, EncodeCertificatePEM(der)); err != nil {
			t.Fatal(err)
		}
		other, err := GenerateLockedKey(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Destroy()
		otherPEM, err := other.PrivateKeyPEM()
		if err != nil {
			t.Fatal(err)
		}
		if err := PrivateKeyMatchesCertificate(otherPEM, EncodeCertificatePEM(der)); err == nil {
			t.Fatal("another key matched the certificate")
		}
		passphrase[0] ^= 1
		if _, err := DecryptPrivateKeyPEM(protected, passphrase); err == nil {
			t.Fatal("a wrong passphrase opened the key")
		}
	}
}
