// SPDX-License-Identifier: BUSL-1.1

package nginx_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/nginx"
	"trstctl.com/trstctl/internal/connector/nginx/nginxtest"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
)

const (
	certPath = "/etc/nginx/tls/site.crt"
	keyPath  = "/etc/nginx/tls/site.key"
)

func deploy(t *testing.T, ops connector.Ops, cert, key []byte) error {
	t.Helper()
	return mustErr(connector.Run(context.Background(), nginx.New(certPath, keyPath), ops, connector.NewDeployment("web-1", cert, key)))
}

func mustErr(_ connector.Stats, err error) error { return err }

// TestNginxDeploysAndReloads is the acceptance: a renewed cert is written to the
// paths nginx.conf references, the configuration is validated, and nginx is
// reloaded to serve it.
func TestNginxDeploysAndReloads(t *testing.T) {
	goodCert, tlsKey := serverPair(t)
	srv := nginxtest.New(certPath, keyPath)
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
		t.Errorf("nginx reloaded %d times, want 1", srv.Reloads())
	}
	if !bytes.Equal(srv.Active(), goodCert) {
		t.Error("nginx is not serving the renewed certificate after reload")
	}
}

// TestNginxBadCertIsNotReloaded is the safety property: a certificate that fails
// `nginx -t` is never reloaded, so nginx keeps serving the previous certificate.
func TestNginxBadCertIsNotReloaded(t *testing.T) {
	_, tlsKey := serverPair(t)
	srv := nginxtest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	err := deploy(t, srv, []byte("this is not a certificate\n"), tlsKey)
	if err == nil {
		t.Fatal("deploying a certificate that fails validation should error")
	}
	if srv.Reloads() != 0 {
		t.Error("nginx was reloaded despite a failed configuration test")
	}
	if srv.Active() != nil {
		t.Error("nginx activated a certificate that failed validation")
	}
}

// TestNginxIsIdempotent: redeploying the same certificate leaves nginx serving
// exactly that certificate (the basis for at-least-once outbox delivery).
func TestNginxIsIdempotent(t *testing.T) {
	goodCert, tlsKey := serverPair(t)
	srv := nginxtest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	for i := 0; i < 2; i++ {
		if err := deploy(t, srv, goodCert, tlsKey); err != nil {
			t.Fatalf("Deploy %d: %v", i, err)
		}
	}
	if !bytes.Equal(srv.Active(), goodCert) {
		t.Error("idempotent redeploy corrupted the served certificate")
	}
	if got, _ := srv.File(certPath); !bytes.Equal(got, goodCert) {
		t.Error("idempotent redeploy corrupted the cert file")
	}
}

// TestNginxIsLeastPrivilege: the connector needs only to write under its cert
// directory and run nginx — never the network.
func TestNginxIsLeastPrivilege(t *testing.T) {
	g := nginx.New(certPath, keyPath).Capabilities()
	if !g.Has(pluginhost.CapFSWrite) {
		t.Error("nginx connector must be able to write its certificate")
	}
	if !g.Has(connector.CapExec) {
		t.Error("nginx connector must be able to run nginx (-t / reload)")
	}
	if g.Has(pluginhost.CapNetDial) {
		t.Error("nginx connector should not request network access")
	}
	if !g.Allows(pluginhost.CapFSWrite, certPath) {
		t.Error("grant does not cover the certificate path")
	}
	if g.Allows(pluginhost.CapFSWrite, "/etc/passwd") {
		t.Error("grant is not scoped to the certificate directory")
	}
}

// TestNginxPassesConformance: the connector passes the shared conformance suite.
func TestNginxPassesConformance(t *testing.T) {
	report := connector.Conformance(context.Background(), nginx.New(certPath, keyPath))
	if !report.OK() {
		t.Errorf("nginx connector failed conformance: %+v", report.Checks)
	}
}

// TestNginxReexecutesInsteadOfReloadingForATPMHeldKeyTPMO1L3: WithReexec, a
// deploy is activated by the host profile's nginx-upgrade action and never by
// `nginx -s reload`, which with OpenSSL's tpm2 provider leaves nginx failing
// its handshakes or serving the previous certificate; a certificate that fails
// `nginx -t` is not activated at all.
func TestNginxReexecutesInsteadOfReloadingForATPMHeldKeyTPMO1L3(t *testing.T) {
	goodCert, tlsKey := serverPair(t)
	srv := nginxtest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	c := nginx.New(certPath, keyPath, nginx.WithReexec())
	if _, err := connector.Run(context.Background(), c, srv, connector.NewDeployment("web-1", goodCert, tlsKey)); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if srv.Reexecs() != 1 || srv.Reloads() != 0 || !bytes.Equal(srv.Active(), goodCert) {
		t.Fatalf("re-executed %d times, reloaded %d times; serving the renewed certificate: %v",
			srv.Reexecs(), srv.Reloads(), bytes.Equal(srv.Active(), goodCert))
	}
	bad := nginxtest.New(certPath, keyPath)
	t.Cleanup(bad.Close)
	if _, err := connector.Run(context.Background(), c, bad, connector.NewDeployment("web-1", []byte("this is not a certificate\n"), tlsKey)); err == nil {
		t.Fatal("a certificate that fails nginx -t was deployed")
	}
	if bad.Reexecs() != 0 || bad.Reloads() != 0 || bad.Active() != nil {
		t.Fatal("nginx was activated despite a failed configuration test")
	}
	if nginx.ReexecAction != "nginx-upgrade" {
		t.Fatalf("ReexecAction = %q; the host profile docs name nginx-upgrade", nginx.ReexecAction)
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

// TestNginxFileActivation compares the host's pre-delivery guard with
// what a direct invocation of the daemon commands would do without that guard.
func TestNginxFileActivation(t *testing.T) {
	previous, key := serverPair(t)
	next, nextKey := serverPair(t)
	valid := connector.NewDeployment("web-1", previous, key)
	if err := connector.CheckDeployment("nginx", valid, time.Now()); err != nil {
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
			srv := nginxtest.New(certPath, keyPath)
			t.Cleanup(srv.Close)
			if err := deploy(t, srv, previous, key); err != nil {
				t.Fatal(err)
			}
			invalid := connector.NewDeployment("web-1", tc.cert, tc.key)
			if err := connector.CheckDeployment("nginx", invalid, time.Now()); !errors.Is(err, connector.ErrDeploymentMaterial) {
				t.Fatalf("host accepted unusable material or returned unrelated error = %v", err)
			}
			// Deliberately bypass the host guard to exercise the simulated daemon.
			err := deploy(t, srv, tc.cert, tc.key)
			// NGINX 1.30.9 loads both files during -t.
			if err == nil || srv.Reloads() != 1 || !bytes.Equal(srv.Active(), previous) {
				t.Fatal("invalid pair must fail -t before reload and preserve the running listener")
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

func TestNginxRejectsUnexpectedCommand(t *testing.T) {
	srv := nginxtest.New(certPath, keyPath)
	t.Cleanup(srv.Close)
	cert, key := serverPair(t)
	if err := deploy(t, srv, cert, key); err != nil {
		t.Fatal(err)
	}
	if err := srv.Exec("unknown", []string{"unknown"}); err == nil {
		t.Fatal("an unsupported command silently succeeded")
	}
}
