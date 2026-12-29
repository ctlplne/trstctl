// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The deployment-connectors page gives operators two scripts to install as root
// and rely on during a key compromise. They ran only with a recent OpenSSL: the
// recovery script failed on macOS, whose system openssl is LibreSSL. This runs
// both as printed on the page, with this system's own openssl, changing only the
// settings the page tells the operator to edit.
func TestNGINXContainmentScriptsWorkAsPrinted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the scripts are for Linux and macOS NGINX hosts")
	}
	page, err := os.ReadFile("features/deployment-connectors.md")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	for _, sub := range []string{"conf.d", "tls"} {
		if err := os.Mkdir(path(sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, content []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path(name), content, mode); err != nil { // #nosec G306 G703 -- fixed names inside this test's own directory; its scripts must be executable by their owner (CWE-276, CWE-22)
			t.Fatal(err)
		}
	}
	// nginx records its arguments; "-t" fails while the file nginx-refuses exists.
	write("nginx", []byte("#!/bin/sh\necho \"$@\" >> '"+path("calls")+"'\ncase \"$*\" in *-t*) [ ! -e '"+path("nginx-refuses")+"' ] ;; esac\n"), 0o700)
	settings := strings.NewReplacer(
		"NGINX=(/usr/sbin/nginx)", "NGINX=("+path("nginx")+")",
		"SITES=/etc/nginx/conf.d", "SITES="+path("conf.d"),
		"CONTAINED=/etc/nginx/trstctl-contained", "CONTAINED="+path("contained"),
		"TLS=/etc/nginx/tls ", "TLS="+path("tls")+" ",
		"TRUST=/etc/nginx/tls/issuing-root.pem", "TRUST="+path("tls", "issuing-root.pem"))
	for name, purpose := range map[string]string{
		"nginx-contain": "# Host-owned containment action for one NGINX site.",
		"nginx-recover": "# Host-owned NGINX action for one site that may be contained.",
	} {
		_, after, found := strings.Cut(string(page), "```bash\n#!/bin/bash\n"+purpose)
		script, _, closed := strings.Cut(after, "\n```")
		if !found || !closed {
			t.Fatalf("the page no longer prints %s", name)
		}
		edited := settings.Replace("#!/bin/bash\n" + purpose + script + "\n")
		if strings.Contains(edited, "=/etc/nginx") || strings.Contains(edited, "(/usr/sbin/nginx)") {
			t.Fatalf("%s has a setting this test does not edit:\n%s", name, edited)
		}
		write(name, []byte(edited), 0o700)
	}

	// An issuer that revokes one certificate, publishing where its leaves say.
	key := func() *crypto.LockedSigner {
		t.Helper()
		signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signer.Destroy)
		return signer
	}
	caKey := key()
	caDER, err := crypto.SelfSignedCACert(caKey, "Containment Test Root", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var crl []byte
	publisher := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(crl) }))
	defer publisher.Close()
	encode := func(kind string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	}
	issue := func(dnsName string, points ...string) (certPEM, keyPEM []byte, serial string) {
		t.Helper()
		leafKey := key()
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: dnsName, DNSNames: []string{dnsName}}, leafKey)
		if err != nil {
			t.Fatal(err)
		}
		der, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csr, time.Hour, crypto.LeafProfile{CRLDistributionPoints: points})
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(der)
		if err != nil {
			t.Fatal(err)
		}
		if keyPEM, err = leafKey.PrivateKeyPEM(); err != nil {
			t.Fatal(err)
		}
		return encode("CERTIFICATE", der), keyPEM, info.SerialNumber
	}
	const site = "payments.example.test"
	at := publisher.URL + "/issuer.crl"
	oldCert, oldKey, oldSerial := issue(site, at)
	newCert, newKey, _ := issue(site, at)
	if crl, err = crypto.CreateCRL(caDER, caKey, []crypto.RevokedSerial{{Serial: oldSerial, RevokedAt: time.Now().Add(-time.Minute), Reason: 1}},
		2, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	install := func(certPEM, keyPEM []byte) {
		t.Helper()
		write("tls/payments.crt", append(bytes.Clone(certPEM), encode("CERTIFICATE", caDER)...), 0o600)
		write("tls/payments.key", keyPEM, 0o600)
	}
	write("tls/issuing-root.pem", encode("CERTIFICATE", caDER), 0o600)
	write("conf.d/payments.conf", []byte("server {}\n"), 0o600)
	write("conf.d/other.conf", []byte("server {}\n"), 0o600)
	install(oldCert, oldKey)

	run := func(name string, args ...string) (string, error) {
		output, err := exec.Command(path(name), args...).CombinedOutput() // #nosec G204 -- the page's own scripts, written above into this test's directory (CWE-78)
		return string(output), err
	}
	serving := func(name string) bool { _, err := os.Stat(path("conf.d", name+".conf")); return err == nil }
	test, reload := []string{"payments", "Payments.Example.TEST", "-t"}, []string{"payments", site, "-s", "reload"}

	// In service, the recovery action is plain nginx.
	if out, err := run("nginx-recover", test...); err != nil {
		t.Fatalf("a test of the running site failed: %v\n%s", err, out)
	}
	if out, err := run("nginx-contain", "disable", "payments"); err != nil || serving("payments") || !serving("other") {
		t.Fatalf("containment: err=%v payments served=%t other served=%t\n%s", err, serving("payments"), serving("other"), out)
	}

	otherName, otherNameKey, _ := issue("elsewhere.example.test", at)
	wildcard, wildcardKey, _ := issue("*.example.test", at)
	noCRL, noCRLKey, _ := issue(site)
	for _, tc := range []struct {
		name      string
		cert, key []byte
		want      string
	}{
		{"the revoked certificate", oldCert, oldKey, "revoked or does not chain"},
		{"another name", otherName, otherNameKey, "not valid for " + site},
		{"another key", newCert, oldKey, "does not match the private key"},
		{"no CRL address", noCRL, noCRLKey, "names no CRL"},
	} {
		install(tc.cert, tc.key)
		if out, err := run("nginx-recover", test...); err == nil || !strings.Contains(out, "payments stays contained") || !strings.Contains(out, tc.want) || serving("payments") {
			t.Errorf("%s: err=%v served=%t\n%s\nwant the site to stay contained: %s", tc.name, err, serving("payments"), out, tc.want)
		}
	}

	// A good replacement that nginx itself refuses stays contained too.
	install(newCert, newKey)
	write("nginx-refuses", nil, 0o600)
	if out, err := run("nginx-recover", test...); err == nil || serving("payments") || !strings.Contains(out, "nginx rejected the restored configuration") {
		t.Fatalf("a configuration nginx refuses: err=%v served=%t\n%s", err, serving("payments"), out)
	}
	if err := os.Remove(path("nginx-refuses")); err != nil {
		t.Fatal(err)
	}
	if out, err := run("nginx-recover", test...); err != nil || !serving("payments") {
		t.Fatalf("recovery with the new certificate: err=%v served=%t\n%s", err, serving("payments"), out)
	}
	if out, err := run("nginx-recover", reload...); err != nil {
		t.Fatalf("reload: %v\n%s", err, out)
	}

	// A wildcard covers exactly one label.
	for name, covered := range map[string]bool{site: true, "a.payments.example.test": false, "example.test": false} {
		if out, err := run("nginx-contain", "disable", "payments"); err != nil {
			t.Fatalf("contain again: %v\n%s", err, out)
		}
		install(wildcard, wildcardKey)
		if out, err := run("nginx-recover", "payments", name, "-t"); (err == nil) != covered || serving("payments") != covered {
			t.Errorf("a wildcard for %s: err=%v served=%t, want covered=%t\n%s", name, err, serving("payments"), covered, out)
		}
	}
	calls, err := os.ReadFile(path("calls"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "-s reload") {
		t.Errorf("nginx was never reloaded:\n%s", calls)
	}
}
