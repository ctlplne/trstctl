// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestManualSignerTrustPageBeforeAndAfterOperatorApproval(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome error
	}{{"matching key", nil}, {"different key", errors.New("signer pinned another authority")}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tls := config.TLS{Mode: config.TLSInternal, InternalStateFile: filepath.Join(root, "server.pem"), InternalTrustFile: filepath.Join(root, "server.crt")}
			identity, err := controlPlaneServerCert(tls)
			if err != nil {
				t.Fatal(err)
			}
			tr, err := mtls.HTTPTransport(identity.TrustPEM)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			defer client.CloseIdleConnections()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var operatorFinished atomic.Bool
			done := make(chan error, 1)
			go func() {
				done <- serveUntilSignerTrusted(ctx, ln, tls, signerTrustStatus{Command: "kubectl exec <reviewed-target>", Fingerprint: "public-fingerprint", PublicKey: "PUBLIC PEM"}, 10*time.Millisecond, func(context.Context) error {
					if operatorFinished.Load() {
						return tc.outcome
					}
					return errUnprovisioned
				})
			}()
			for _, req := range []struct {
				method, path string
				status       int
				text         string
			}{
				{"GET", "/healthz", 200, ""}, {"GET", "/readyz", 503, "signer_trust_pending"}, {"GET", "/setup/status", 503, "signer_trust_pending"},
				{"GET", "/setup", 200, "kubectl exec &lt;reviewed-target&gt;"}, {"GET", "/", 200, "public-fingerprint"},
				{"POST", "/setup/claim", 405, ""}, {"GET", "/api/v1/certificates", 404, ""},
			} {
				r, err := http.NewRequestWithContext(ctx, req.method, "https://"+addr+req.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != req.status || !strings.Contains(string(b), req.text) || len(resp.Cookies()) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
					t.Fatalf("%s %s: HTTP %d, expected %d and %q", req.method, req.path, resp.StatusCode, req.status, req.text)
				}
			}
			operatorFinished.Store(true)
			select {
			case err := <-done:
				if !errors.Is(err, tc.outcome) {
					t.Fatalf("wait ended with %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("waiting listener did not stop")
			}
			// The normal server must be able to bind here immediately.
			next, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			_ = next.Close()
		})
	}
}
