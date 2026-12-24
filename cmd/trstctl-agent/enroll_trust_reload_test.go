// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

// After a restore the control plane may present another HTTPS certificate. An agent that holds
// the old bundle must trust the new one as soon as the file changes, with no restart, and keep
// working when the replacement is not a bundle.
func TestEnrollmentTrustFollowsTheBundleFile(t *testing.T) {
	serve := func() (url string, trust []byte) {
		cert, err := mtls.SelfSignedServerCert([]string{"127.0.0.1", "localhost"}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), ReadHeaderTimeout: time.Second}
		go func() { _ = cert.ServeHTTPS(srv, ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return "https://" + ln.Addr().String(), cert.TrustPEM
	}
	firstURL, older := serve()
	secondURL, newer := serve()

	path := filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(path, older, 0o600); err != nil {
		t.Fatal(err)
	}
	transport, err := newEnrollTrustTransport(path, older)
	if err != nil {
		t.Fatal(err)
	}
	transport.build = mtls.HTTPTransport
	transport.checkEvery = time.Millisecond
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	get := func(url string) error {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	if err := get(firstURL); err != nil {
		t.Fatalf("the certificate in the bundle is refused: %v", err)
	}
	if err := get(secondURL); err == nil {
		t.Fatal("a certificate that the bundle lacks was accepted")
	}
	if err := os.WriteFile(path, append(append([]byte{}, older...), newer...), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := get(secondURL); err != nil {
		t.Fatalf("the replaced bundle is not in force: %v", err)
	}
	if err := os.WriteFile(path, []byte("not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := get(secondURL); err != nil {
		t.Fatalf("an unusable replacement took the working bundle away: %v", err)
	}
}
