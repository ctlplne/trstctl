// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/pluginhost"
)

const (
	certName = "web-prod"
	// defaultName mirrors the connector's fallback object name. Duplicated
	// rather than exported: the test asserts the shipped default is what an
	// operator gets, so reading it from the connector would make the assertion
	// vacuous.
	defaultName = "trstctl"
)

var (
	// #nosec G101 -- fabricated fixture credential; the test needs the shape, no value is real (CWE-798)
	testAPIKey            = []byte("pan-os-api-key-do-not-log")
	issuer                = newIssuer()
	sampleCert, sampleKey = serverCertificate("web.example.test")
)

func newIssuer() *certtest.Issuer {
	issuer, err := certtest.NewIssuer()
	if err != nil {
		panic(err)
	}
	return issuer
}

// serverCertificate issues a certificate, its issuer behind it, and its key.
func serverCertificate(name string) (chain, key []byte) {
	chain, key, err := issuer.Server(name)
	if err != nil {
		panic(err)
	}
	return chain, key
}

// deploy runs the real connector against the double and returns the error.
func deploy(t *testing.T, srv *paloaltotest.Server, apiKey []byte, dep connector.Deployment) error {
	t.Helper()
	c := paloalto.New(srv.URL(), apiKey)
	defer c.Close()
	_, err := connector.Run(context.Background(), c, connector.NewHTTPOps(srv.Client()), dep)
	return err
}

// The acceptance: a renewed credential lands in the named PAN-OS certificate
// object as one key pair import, the certificate, its issuer and the protected
// key in one file.
func TestDeployImportsCertificateAndKey(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	if err := deploy(t, srv, testAPIKey, connector.NewDeployment(certName, sampleCert, sampleKey)); err != nil {
		t.Fatalf("deploy: %v", err)
	}

	obj, ok := srv.Object(certName)
	if !ok {
		t.Fatalf("no certificate object imported under %q", certName)
	}
	if !bytes.Equal(bytes.TrimSpace(obj.CertPEM), bytes.TrimSpace(sampleCert)) {
		t.Errorf("imported certificate = %q, want %q", obj.CertPEM, sampleCert)
	}
	if !bytes.Equal(obj.KeyPEM, sampleKey) {
		t.Error("imported private key does not match the deployed key")
	}
	imports := srv.Imports()
	if len(imports) != 1 || imports[0].Category != "keypair" || imports[0].Name != certName {
		t.Fatalf("imports = %+v, want one keypair import", imports)
	}
	file := imports[0].File
	if !bytes.HasPrefix(file, sampleCert) || !bytes.Contains(file, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) ||
		bytes.Contains(file, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Error("the file must hold the certificate, its issuer and then the protected key")
	}
	if len(imports[0].Passphrase) < 24 {
		t.Error("the key was not protected with a long passphrase")
	}
}

// Every import has a passphrase of its own.
func TestEveryImportHasItsOwnPassphrase(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()
	for i := 0; i < 2; i++ {
		if err := deploy(t, srv, testAPIKey, connector.NewDeployment(certName, sampleCert, sampleKey)); err != nil {
			t.Fatalf("deploy: %v", err)
		}
	}
	if imports := srv.Imports(); len(imports) != 2 || bytes.Equal(imports[0].Passphrase, imports[1].Passphrase) {
		t.Fatal("two imports used one passphrase")
	}
}

// A chain out of order or a key of another certificate is refused before
// anything is sent.
func TestDeployRefusesAWrongChainOrKeyBeforeSendingIt(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()
	leafEnd := bytes.Index(sampleCert, []byte("-----END CERTIFICATE-----")) + len("-----END CERTIFICATE-----\n")
	swapped := append(append([]byte(nil), sampleCert[leafEnd:]...), sampleCert[:leafEnd]...)
	_, otherKey := serverCertificate("other.example.test")
	for name, dep := range map[string]connector.Deployment{
		"issuer before the leaf": connector.NewDeployment(certName, swapped, sampleKey),
		"key of another":         connector.NewDeployment(certName, sampleCert, otherKey),
		"not a certificate":      connector.NewDeployment(certName, []byte("this is not a certificate"), sampleKey),
	} {
		if err := deploy(t, srv, testAPIKey, dep); err == nil {
			t.Errorf("%s: deployed", name)
		}
	}
	if len(srv.Queries()) != 0 {
		t.Errorf("%d requests reached the firewall", len(srv.Queries()))
	}
}

// An empty target deploys to the documented default object name, so an operator
// who names nothing still gets a predictable object rather than a rejected call.
func TestDeployUsesDefaultObjectNameForEmptyTarget(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	if err := deploy(t, srv, testAPIKey, connector.NewDeployment("", sampleCert, sampleKey)); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if _, ok := srv.Object(defaultName); !ok {
		t.Errorf("no object under the default name %q; imports=%+v", defaultName, srv.Imports())
	}
}

// With no key supplied (it may already live on the appliance, e.g. in an HSM)
// only the certificate is imported. The connector must not invent an empty
// private-key import, which the double would reject as a non-PEM body.
func TestDeployImportsCertificateOnlyWhenNoKeySupplied(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	if err := deploy(t, srv, testAPIKey, connector.NewDeployment(certName, sampleCert, nil)); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	obj, ok := srv.Object(certName)
	if !ok {
		t.Fatalf("no certificate object imported under %q", certName)
	}
	if len(obj.KeyPEM) != 0 {
		t.Error("a private key was imported despite none being supplied")
	}
	if imports := srv.Imports(); len(imports) != 1 || imports[0].Category != "certificate" || len(imports[0].Passphrase) != 0 {
		t.Errorf("imports = %+v, want one certificate import without a passphrase", imports)
	}
}

// Redeploying the same credential converges to the same firewall state: PAN-OS
// import overwrites the named object in place, so nothing accumulates.
func TestDeployIsIdempotent(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	dep := connector.NewDeployment(certName, sampleCert, sampleKey)
	for i := 0; i < 2; i++ {
		if err := deploy(t, srv, testAPIKey, dep); err != nil {
			t.Fatalf("deploy %d: %v", i, err)
		}
	}
	if n := srv.ObjectCount(); n != 1 {
		t.Errorf("certificate objects = %d after redeploy, want 1", n)
	}
	obj, _ := srv.Object(certName)
	if !bytes.Equal(bytes.TrimSpace(obj.CertPEM), bytes.TrimSpace(sampleCert)) {
		t.Errorf("after redeploy certificate = %q, want %q", obj.CertPEM, sampleCert)
	}
}

// A wrong API key must fail closed, and nothing may be imported. This is the
// case that most needs a faithful double: a permissive one would report success
// and leave paloalto advertised as working against a firewall that would refuse
// every call.
func TestDeployFailsOnWrongAPIKey(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	err := deploy(t, srv, []byte("wrong-key"), connector.NewDeployment(certName, sampleCert, sampleKey))
	if err == nil {
		t.Fatal("deploy with a wrong API key succeeded")
	}
	if _, ok := srv.Object(certName); ok {
		t.Error("an object was imported despite the API key being rejected")
	}
}

// A missing credential is rejected the same way. An empty key must not be
// mistaken for "no authentication required".
func TestDeployFailsOnMissingAPIKey(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	if err := deploy(t, srv, nil, connector.NewDeployment(certName, sampleCert, sampleKey)); err == nil {
		t.Fatal("deploy with no API key succeeded")
	}
	if _, ok := srv.Object(certName); ok {
		t.Error("an object was imported despite there being no API key")
	}
}

// PAN-OS reports some failures inside a 200 with <response status="error">, so a
// 2xx is necessary but not sufficient.
func TestDeployFailsWhenDeviceReportsErrorInsideA200(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()
	srv.InjectFailure(http.StatusOK, []byte(`<response status="error"><msg><line>refused</line></msg></response>`))

	if err := deploy(t, srv, testAPIKey, connector.NewDeployment(certName, sampleCert, sampleKey)); err == nil {
		t.Fatal("a PAN-OS status=\"error\" envelope inside a 200 was treated as success")
	}
	if _, ok := srv.Object(certName); ok {
		t.Error("an object was recorded for an import the device rejected")
	}
}

// A non-2xx from the device surfaces as an error, and the device's response body
// does not survive into it.
//
// This codebase drains and redacts response bodies on purpose: an appliance
// error body is attacker-influenced and routinely echoes the request, so a
// connector that quoted it into an error would carry the API key and the private
// key into logs, transcripts, and the outbox. The injected body here contains
// both, so the assertion is exact rather than incidental.
func TestNon2xxErrorRedactsTheDeviceResponseBody(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()

	leak := append([]byte("<response status=\"error\">import failed for key="), testAPIKey...)
	leak = append(leak, ' ')
	leak = append(leak, sampleKey...)
	leak = append(leak, []byte("</response>")...)
	srv.InjectFailure(http.StatusInternalServerError, leak)

	err := deploy(t, srv, testAPIKey, connector.NewDeployment(certName, sampleCert, sampleKey))
	if err == nil {
		t.Fatal("a 500 from the device was treated as success")
	}
	// Compared as bytes so the search itself does not copy credential material
	// into an immutable Go string (AN-8).
	msg := []byte(err.Error())
	if bytes.Contains(msg, testAPIKey) {
		t.Errorf("error leaked the API key: %q", msg)
	}
	if bytes.Contains(msg, sampleKey) {
		t.Errorf("error leaked private key material: %q", msg)
	}
	// The status is kept because an operator needs it to act; the body is not.
	if !bytes.Contains(msg, []byte("500")) {
		t.Errorf("error dropped the HTTP status an operator needs: %q", msg)
	}
	if !bytes.Contains(msg, []byte("redacted")) {
		t.Errorf("error does not state that the body was redacted: %q", msg)
	}
}

// The private key must not appear in ANY error the connector can produce. The
// key crosses the connector on every deploy, so this is swept across every
// failure mode rather than asserted on one path.
//
// The last case is the one that earns the word "any". Every other failure here
// lands on the certificate import, which returns before the key import is
// attempted — so without it, the error wrap around the key import (the only one
// with the private key in scope) is never executed, and a build that formatted
// dep.KeyPEM straight into it passes this test. That was a real hole; the
// device-scoped injection is what closes it.
func TestPrivateKeyNeverAppearsInAnyError(t *testing.T) {
	// A distinct key so a match cannot come from anywhere but the deployment.
	chain, secretKey := serverCertificate("secret.example.test")
	body := secretKey[bytes.IndexByte(secretKey, '\n')+1:][:40]
	secretAPIKey := []byte("ultra-secret-pan-os-api-key")
	echoed := append(append([]byte("failed: "), secretKey...), secretAPIKey...)

	cases := []struct {
		name string
		// apiKey the connector authenticates with.
		apiKey []byte
		cert   []byte
		// inject, when non-nil, is a 502 body returned for every request.
		inject []byte
		// injectOn, when non-empty, fails only that import category, letting the
		// earlier one land.
		injectOn string
	}{
		{name: "rejected credential", apiKey: secretAPIKey, cert: chain},
		{name: "error inside a 200", apiKey: testAPIKey, cert: []byte("not pem at all")},
		{name: "device 502 echoing the request", apiKey: testAPIKey, cert: chain, inject: echoed},
		{name: "key pair import rejected",
			apiKey: testAPIKey, cert: chain, inject: echoed, injectOn: "keypair"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := paloaltotest.New(testAPIKey)
			noKeyReads(t, srv)
			defer srv.Close()
			switch {
			case tc.injectOn != "":
				srv.InjectFailureFor(tc.injectOn, http.StatusBadGateway, tc.inject)
			case tc.inject != nil:
				srv.InjectFailure(http.StatusBadGateway, tc.inject)
			}

			err := deploy(t, srv, tc.apiKey, connector.NewDeployment(certName, tc.cert, secretKey))
			if err == nil {
				t.Fatal("expected a failure")
			}
			// Compared as bytes: turning key material into a string to search for
			// it would itself put the secret in an immutable, unwipeable Go string
			// (AN-8).
			msg := []byte(err.Error())
			if bytes.Contains(msg, secretKey) {
				t.Errorf("error leaked the private key: %q", msg)
			}
			// Even a fragment is a leak: PEM armor is public, the base64 payload
			// between the markers is the secret.
			if bytes.Contains(msg, body) {
				t.Errorf("error leaked private key material: %q", msg)
			}
			if bytes.Contains(msg, secretAPIKey) {
				t.Errorf("error leaked the API key: %q", msg)
			}
			// The object name is operator-facing context and is expected to
			// survive, so the redaction above is not passing by saying nothing.
			if !bytes.Contains(msg, []byte(certName)) {
				t.Errorf("error dropped the object name an operator needs: %q", msg)
			}
		})
	}
}

// A key pair import the firewall refuses fails the deploy, says which object it
// was, and leaves no certificate without its key behind.
func TestRefusedKeyPairImportLeavesNothingBehind(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()
	srv.InjectFailureFor("keypair", http.StatusBadGateway,
		[]byte(`<response status="error"><result><msg>key rejected</msg></result></response>`))

	err := deploy(t, srv, testAPIKey, connector.NewDeployment(certName, sampleCert, sampleKey))
	if err == nil {
		t.Fatal("a rejected key pair import was reported as a successful deploy")
	}
	if !strings.Contains(err.Error(), certName) {
		t.Errorf("error does not say which import failed: %q", err)
	}
	if _, ok := srv.Object(certName); ok {
		t.Error("a certificate object exists without its key")
	}
}

// Neither the API key nor the passphrase of a key file stands in a request
// address: a device and every proxy log addresses.
func TestNoSecretAppearsInARequestURL(t *testing.T) {
	srv := paloaltotest.New(testAPIKey)
	noKeyReads(t, srv)
	defer srv.Close()
	c := paloalto.New(srv.URL(), testAPIKey, paloalto.WithSSLTLSProfile("web-profile", "trstctl"))
	defer c.Close()

	dep := connector.NewDeployment(certName, sampleCert, sampleKey)
	if _, err := connector.Run(context.Background(), c, connector.NewHTTPOps(srv.Client()), dep); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	queries, imports := srv.Queries(), srv.Imports()
	// Guards the assertions below against passing because nothing was recorded.
	if len(queries) < 3 || len(imports) != 1 {
		t.Fatalf("recorded %d requests and %d imports", len(queries), len(imports))
	}
	for _, q := range queries {
		if bytes.Contains(q, testAPIKey) || bytes.Contains(q, imports[0].Passphrase) || bytes.Contains(q, []byte("PRIVATE")) {
			t.Error("a secret stands in a request address")
		}
	}
	for _, q := range queries {
		if bytes.Contains(q, []byte("type=import")) {
			t.Errorf("the import put its parameters in the address: %q", q)
		}
	}
}

// Least privilege: net.dial to the appliance host only — no fs, no exec, no
// other host.
func TestCapabilitiesAreLeastPrivilege(t *testing.T) {
	c := paloalto.New("https://fw.example", testAPIKey)
	defer c.Close()

	grant := c.Capabilities()
	if grant.Has(pluginhost.CapFSWrite) {
		t.Error("PAN-OS connector must not request fs.write")
	}
	if grant.Has(connector.CapExec) {
		t.Error("PAN-OS connector must not request process.exec")
	}
	if !grant.Has(pluginhost.CapNetDial) {
		t.Fatal("PAN-OS connector must request net.dial")
	}
	if !grant.Allows(pluginhost.CapNetDial, "fw.example") {
		t.Error("net.dial must allow the appliance host")
	}
	other, _ := http.NewRequest(http.MethodGet, "https://evil.example/", nil)
	if grant.Allows(pluginhost.CapNetDial, other.URL.Host) {
		t.Error("net.dial must be scoped to the appliance host, not any host")
	}
}

// The connector satisfies the shared conformance suite.
func TestPaloAltoConformance(t *testing.T) {
	c := paloalto.New("https://fw.example", testAPIKey)
	defer c.Close()

	rep := connector.Conformance(context.Background(), c)
	if !rep.OK() {
		for _, ch := range rep.Checks {
			if !ch.Passed {
				t.Errorf("conformance %q failed: %s", ch.Name, ch.Detail)
			}
		}
	}
}

// A PAN-OS target rolls back only when it names the SSL/TLS service profile to
// re-point and the admin whose changes the partial commit pushes (A44). A
// target without that configuration deploys in place and its rollback is
// refused as not configured, never reported as done.
func TestPaloAltoWithoutAProfileRefusesRollback(t *testing.T) {
	if !connector.CanRollback("paloalto") {
		t.Error("the rollback census no longer lists paloalto; it re-binds the SSL/TLS service profile")
	}
	var c connector.Connector = paloalto.New("https://fw.example", testAPIKey)
	defer c.(*paloalto.Connector).Close()
	_, err := connector.RunRollback(context.Background(), c, connector.NewHTTPOps(nil), connector.Rollback{
		Target: certName, PredecessorFingerprint: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
	})
	if !errors.Is(err, connector.ErrRollbackNotConfigured) {
		t.Errorf("RunRollback err = %v, want ErrRollbackNotConfigured", err)
	}
}

// noKeyReads fails the test when a request gets a private key in its answer: the
// sealed keys of every site stay on the firewall.
func noKeyReads(t *testing.T, srv *paloaltotest.Server) {
	t.Helper()
	srv.OnKeyRead(func(xpath string) { t.Errorf("a private key left the firewall with %s", xpath) })
}
