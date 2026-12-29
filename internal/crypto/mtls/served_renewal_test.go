// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// Only a start renewed the built-in HTTPS certificate, so a server that ran for a year lost
// every client on one day. A listener asks for the successor in the last twelfth of the
// certificate's life, once an hour, and goes on with what it has when there is none.
func TestARunningServerRenewsItsBuiltInCertificate(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "tls", "internal-server.pem")
	served, err := LoadOrCreateSelfSignedServerCert(stateFile, []string{"localhost"}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	asked, refuse := 0, true
	served.RenewWhileServing(func() (*ServerCert, error) {
		asked++
		if refuse {
			return nil, errors.New("the state file cannot be written now")
		}
		return LoadOrCreateSelfSignedServerCert(stateFile, []string{"localhost"}, 365*24*time.Hour)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Minute}
	go func() { _ = served.ServeHTTPS(srv, ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	presented := func() []byte {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) // #nosec G402 -- reads which certificate the test's own loopback listener presents (CWE-295)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		return conn.ConnectionState().PeerCertificates[0].Raw
	}

	first := served.cert.Certificate[0]
	for range 3 {
		if !bytes.Equal(presented(), first) {
			t.Fatal("the listener dropped its certificate although there is no other")
		}
	}
	if asked != 1 {
		t.Fatalf("asked %d times for a successor within an hour; want once", asked)
	}
	refuse = false
	served.renewal.mu.Lock()
	served.renewal.next = time.Time{} // an hour later
	served.renewal.mu.Unlock()
	renewed := presented()
	if bytes.Equal(renewed, first) || !bytes.Equal(renewed, presented()) || asked != 2 {
		t.Fatalf("after %d requests for a successor the listener does not present one certificate that is new", asked)
	}
	onDisk, err := LoadOrCreateSelfSignedServerCert(stateFile, []string{"localhost"}, 365*24*time.Hour)
	if err != nil || !bytes.Equal(onDisk.cert.Certificate[0], renewed) || !onDisk.RenewedFrom.IsZero() {
		t.Fatalf("a restart would present another certificate (%v)", err)
	}
}
