// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerCertificateExportsOnlyPublicPEM(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	t.Cleanup(server.Close)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "listener.crt")
	settings := envFunc(map[string]string{
		"TRSTCTL_SERVER_TLS_MODE":      "file",
		"TRSTCTL_SERVER_TLS_CERT_FILE": path,
		"TRSTCTL_SERVER_TLS_KEY_FILE":  filepath.Join(t.TempDir(), "unused.key"),
	})
	if err := os.WriteFile(path, public, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"server-certificate"}, settings, &out, &out); err != nil || !bytes.Equal(out.Bytes(), public) {
		t.Fatal("operator did not receive the public listener certificate", err)
	}
	mixed := append(bytes.Clone(public), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid fixture")})...)
	if err := os.WriteFile(path, mixed, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runServerCertificate(nil, settings, &out); err == nil || out.Len() != 0 {
		t.Fatal("a mixed file must produce no output")
	}
}

// The built-in certificate is the one the listener presents, whatever the published file
// holds: during a start the file can still name the one that the listener replaced, and a
// listener that is not up yet has no certificate to print.
func TestServerCertificateOfTheBuiltInIdentityIsTheOneThatIsServed(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	served := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	other := httptest.NewTLSServer(nil)
	t.Cleanup(other.Close)
	stale := filepath.Join(t.TempDir(), "internal-server.crt")
	if err := os.WriteFile(stale, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := envFunc(map[string]string{
		"TRSTCTL_SERVER_TLS_MODE":                "internal",
		"TRSTCTL_SERVER_ADDR":                    strings.TrimPrefix(server.URL, "https://"),
		"TRSTCTL_SERVER_TLS_INTERNAL_TRUST_FILE": stale,
	})
	var out bytes.Buffer
	if err := runServerCertificate(nil, settings, &out); err != nil || !bytes.Equal(out.Bytes(), served) {
		t.Fatalf("the output is not the served certificate: %v", err)
	}

	server.Close()
	out.Reset()
	if err := runServerCertificate(nil, settings, &out); err == nil || out.Len() != 0 || !strings.Contains(err.Error(), "not serving HTTPS yet") {
		t.Fatalf("a listener that is down printed %q (%v)", out.String(), err)
	}
}
