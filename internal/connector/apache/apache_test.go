// SPDX-License-Identifier: BUSL-1.1

package apache_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/apache"
	"trstctl.com/trstctl/internal/connector/apache/apachetest"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
)

const (
	certPath = "/etc/apache2/tls/site.crt"
	keyPath  = "/etc/apache2/tls/site.key"
)

func deploy(t *testing.T, ops connector.Ops, cert, key []byte) error {
	t.Helper()
	_, err := connector.Run(context.Background(), apache.New(certPath, keyPath), ops, connector.NewDeployment("web-1", cert, key))
	return err
}

// TestApacheDeploysAndReloads is the acceptance: a renewed cert is written to the
// SSLCertificateFile/SSLCertificateKeyFile paths, the configuration passes
// `apachectl configtest`, and `apachectl graceful` activates it.
func TestApacheDeploysAndReloads(t *testing.T) {
	goodCert, tlsKey := serverPair(t)
	srv := apachetest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	if err := deploy(t, srv, goodCert, tlsKey); err != nil {
		t.Fatalf("Deploy: %v", err)
	}

	if got, ok := srv.File(certPath); !ok || !bytes.Equal(got, goodCert) {
		t.Errorf("certificate not written to %s", certPath)
	}
	gotKey, ok := srv.File(keyPath)
	defer secret.Wipe(gotKey)
	if !ok || !bytes.Equal(gotKey, tlsKey) {
		t.Errorf("key not written to %s", keyPath)
	}
	if srv.Reloads() != 1 {
		t.Errorf("apache gracefully reloaded %d times, want 1", srv.Reloads())
	}
	if !bytes.Equal(srv.Active(), goodCert) {
		t.Error("apache is not serving the renewed certificate after graceful reload")
	}
}

// TestApacheBadCertIsNotReloaded checks an actual configtest failure.
// An empty certificate file is rejected before any graceful signal.
func TestApacheBadCertIsNotReloaded(t *testing.T) {
	_, tlsKey := serverPair(t)
	srv := apachetest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	if err := deploy(t, srv, nil, tlsKey); err == nil {
		t.Fatal("deploying a certificate that fails configtest should error")
	}
	if srv.Reloads() != 0 {
		t.Error("apache was gracefully reloaded despite a failed configtest")
	}
	if srv.Active() != nil {
		t.Error("apache activated a certificate that failed configtest")
	}
}

// TestApacheIsIdempotent: redeploying the same certificate leaves apache serving
// exactly that certificate.
func TestApacheIsIdempotent(t *testing.T) {
	goodCert, tlsKey := serverPair(t)
	srv := apachetest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	for i := 0; i < 2; i++ {
		if err := deploy(t, srv, goodCert, tlsKey); err != nil {
			t.Fatalf("Deploy %d: %v", i, err)
		}
	}
	if !bytes.Equal(srv.Active(), goodCert) {
		t.Error("idempotent redeploy corrupted the served certificate")
	}
}

// TestApacheIsLeastPrivilege: write under the cert directory and run apachectl,
// never the network.
func TestApacheIsLeastPrivilege(t *testing.T) {
	g := apache.New(certPath, keyPath).Capabilities()
	if !g.Has(pluginhost.CapFSWrite) || !g.Has(connector.CapExec) {
		t.Error("apache connector must be able to write the cert and run apachectl")
	}
	if g.Has(pluginhost.CapNetDial) {
		t.Error("apache connector should not request network access")
	}
	if !g.Allows(pluginhost.CapFSWrite, certPath) {
		t.Error("grant does not cover the certificate path")
	}
	if g.Allows(pluginhost.CapFSWrite, "/etc/passwd") {
		t.Error("grant is not scoped to the certificate directory")
	}
}

// TestApachePassesConformance: the connector passes the shared conformance suite.
func TestApachePassesConformance(t *testing.T) {
	report := connector.Conformance(context.Background(), apache.New(certPath, keyPath))
	if !report.OK() {
		t.Errorf("apache connector failed conformance: %+v", report.Checks)
	}
}

// serverPair returns a new, disposable software key and its matching leaf.
func serverPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, leaf, key, err := certtest.PrivateCAServer("web.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(key) })
	return leaf, key
}

// TestApacheFileActivation compares the host's pre-delivery guard with
// what a direct invocation of the daemon commands would do without that guard.
func TestApacheFileActivation(t *testing.T) {
	previous, key := serverPair(t)
	next, nextKey := serverPair(t)
	valid := connector.NewDeployment("web-1", previous, key)
	if err := connector.CheckDeployment("apache", valid, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		cert, key []byte
	}{
		{"empty", nil, key},
		{"plain_text", []byte("this is not a certificate\n"), key},
		{"malformed_pem", []byte("-----BEGIN CERTIFICATE-----\nMIIB-renewed-leaf\n-----END CERTIFICATE-----\n"), key},
		{"wrong_key", next, key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := apachetest.New(certPath, keyPath)
			t.Cleanup(srv.Close)
			if err := deploy(t, srv, previous, key); err != nil {
				t.Fatal(err)
			}
			invalid := connector.NewDeployment("web-1", tc.cert, tc.key)
			if err := connector.CheckDeployment("apache", invalid, time.Now()); !errors.Is(err, connector.ErrDeploymentMaterial) {
				t.Fatalf("host accepted unusable material or returned unrelated error = %v", err)
			}
			// Deliberately bypass the host guard to exercise the simulated daemon.
			err := deploy(t, srv, tc.cert, tc.key)
			// Apache 2.4.71 rejects an empty file at configtest. With a
			// nonempty malformed pair both commands can exit successfully
			// before mod_ssl fails and the listener exits (AH00020).
			if len(tc.cert) == 0 {
				if err == nil || srv.Reloads() != 1 || !bytes.Equal(srv.Active(), previous) {
					t.Fatal("empty certificate must fail configtest and preserve the running listener")
				}
			} else if err != nil || srv.Reloads() != 2 || srv.Active() != nil {
				t.Fatalf("expected accepted graceful signal followed by unavailable TLS, got err=%v reloads=%d", err, srv.Reloads())
			}
			if err := deploy(t, srv, next, nextKey); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(srv.Active(), next) {
				t.Fatal("repair did not activate the new pair")
			}
		})
	}
}

func TestApacheRejectsUnexpectedCommand(t *testing.T) {
	srv := apachetest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	cert, key := serverPair(t)
	if err := deploy(t, srv, cert, key); err != nil {
		t.Fatal(err)
	}
	if err := srv.Exec("unknown", []string{"unknown"}); err == nil {
		t.Fatal("an unsupported command silently succeeded")
	}
}
