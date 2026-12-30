// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// The roots that an operating system trusts are no certificates that a service of the host uses, so
// a scan of the certificate folders leaves them to the trust store source.
func TestFilesystemScanLeavesOperatingSystemRootsToTheTrustStoreSource(t *testing.T) {
	trusted := t.TempDir()
	other := t.TempDir()
	previous := osTrustStorePrefixes
	osTrustStorePrefixes = []string{filepath.ToSlash(trusted) + "/"}
	t.Cleanup(func() { osTrustStorePrefixes = previous })

	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: windowsTestCertDER(t, "some root")})
	for _, dir := range []string{trusted, other} {
		if err := os.WriteFile(filepath.Join(dir, "bundle.pem"), root, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rows, coverage, err := NewFilesystemSource(trusted).Scan(t.Context())
	if err != nil || len(rows) != 0 || !coverage.Complete() {
		t.Fatalf("roots in the trust store folder: %d rows, %+v, %v; want none and a complete scan", len(rows), coverage, err)
	}
	rows, _, err = NewFilesystemSource(other).Scan(t.Context())
	if err != nil || len(rows) != 1 {
		t.Fatalf("a CA certificate in another folder: %d rows, %v; want 1", len(rows), err)
	}
}

func TestOperatingSystemTrustStorePaths(t *testing.T) {
	for path, want := range map[string]bool{
		"/etc/ssl/cert.pem":                           true,
		"/private/etc/ssl/certs/root.pem":             true,
		"/private/etc/local/../ssl/certs/root.pem":    true,
		"/private/usr/share/ca-certificates/root.crt": false,
		"/private/tmp/etc/ssl/certs/root.pem":         false,
		"/private/etc-old/ssl/certs/root.pem":         false,
		"/private/etc/ssl/cert.pem":                   true,
		"/etc/ssl/certs/ca-certificates.crt":          true,
		"/etc/pki/tls/certs/ca-bundle.crt":            true,
		"/etc/pki/ca-trust/extracted/pem/x":           true,
		"/etc/nginx/tls/site.crt":                     false,
		"/etc/pki/tls/certs/site.crt":                 false,
		"/etc/ssl/private/site.key":                   false,
		"/home/me/etc/ssl/certs/ca-bundle.crt":        false,
	} {
		if got := osTrustStoreFile(path); got != want {
			t.Errorf("osTrustStoreFile(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestTrustStorePrefixUnderPrivateTmpIsLiteral(t *testing.T) {
	previous := osTrustStorePrefixes
	osTrustStorePrefixes = []string{"/private/tmp/trust/"}
	t.Cleanup(func() { osTrustStorePrefixes = previous })

	if !osTrustStoreFile("/private/tmp/trust/root.pem") {
		t.Fatal("an exact trust store path lost its /private prefix")
	}
	if osTrustStoreFile("/private/tmp/trust-old/root.pem") {
		t.Fatal("a different directory matched the private trust store")
	}
}
