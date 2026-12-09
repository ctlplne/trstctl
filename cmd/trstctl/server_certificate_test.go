// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServerCertificateExportsOnlyPublicPEM(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	t.Cleanup(server.Close)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "listener.crt")
	for _, mode := range []string{"internal", "file"} {
		t.Run(mode, func(t *testing.T) {
			settings := envFunc(map[string]string{
				"TRSTCTL_SERVER_TLS_MODE":                mode,
				"TRSTCTL_SERVER_TLS_CERT_FILE":           path,
				"TRSTCTL_SERVER_TLS_KEY_FILE":            filepath.Join(t.TempDir(), "unused.key"),
				"TRSTCTL_SERVER_TLS_INTERNAL_TRUST_FILE": path,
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
		})
	}
}
