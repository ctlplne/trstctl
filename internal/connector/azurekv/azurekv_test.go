// SPDX-License-Identifier: BUSL-1.1

package azurekv_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/azurekv"
	"trstctl.com/trstctl/internal/connector/azurekv/azurekvtest"
	"trstctl.com/trstctl/internal/crypto/ctlog/ctlogtest"
	"trstctl.com/trstctl/internal/pluginhost"
)

const (
	token    = "eyJ0eXAaccess-token"
	certName = "web-prod"
)

var (
	sampleCert = []byte("-----BEGIN CERTIFICATE-----\nkv-leaf\n-----END CERTIFICATE-----\n")
	sampleKey  = []byte("-----BEGIN PRIVATE KEY-----\nkv-key\n-----END PRIVATE KEY-----\n")
)

// Deploy imports the renewed key+cert as a PEM bundle into the named vault
// certificate, authenticated with the bearer token.
func TestDeployImportsCertificate(t *testing.T) {
	srv := azurekvtest.New(token)
	defer srv.Close()

	c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte(token)))
	ops := connector.NewHTTPOps(srv.Client())

	if _, err := connector.Run(context.Background(), c, ops, connector.NewDeployment(certName, sampleCert, sampleKey)); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	got, ok := srv.Imported(certName)
	if !ok {
		t.Fatalf("nothing imported under %q", certName)
	}
	if !bytes.Contains(got.PEM, sampleKey) || !bytes.Contains(got.PEM, sampleCert) {
		t.Errorf("imported bundle missing key or cert: %q", got.PEM)
	}
	if got.ContentType != "application/x-pem-file" {
		t.Errorf("contentType = %q, want application/x-pem-file", got.ContentType)
	}
}

// A wrong bearer token is rejected by the vault; the deploy fails and nothing is
// imported.
func TestDeployFailsOnBadToken(t *testing.T) {
	srv := azurekvtest.New(token)
	defer srv.Close()

	c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte("wrong-token")))
	ops := connector.NewHTTPOps(srv.Client())
	if _, err := connector.Run(context.Background(), c, ops, connector.NewDeployment(certName, sampleCert, sampleKey)); err == nil {
		t.Fatal("expected deploy to fail on a bad token, got nil")
	}
	if _, ok := srv.Imported(certName); ok {
		t.Error("nothing should be imported when the token is rejected")
	}
}

func TestPreviewAuthenticatesWithoutImporting(t *testing.T) {
	srv := azurekvtest.New(token)
	defer srv.Close()

	c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte(token)))
	plan, err := connector.RunPreview(context.Background(), c, connector.NewHTTPOps(srv.Client()), certName)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if plan.Endpoint == "" || len(plan.WouldMutate) == 0 {
		t.Fatalf("preview plan = %+v, want provider resource and exact later effects", plan)
	}
	if srv.PreviewCalls() != 1 || srv.Calls() != 0 {
		t.Fatalf("preview calls=%d import calls=%d, want 1/0", srv.PreviewCalls(), srv.Calls())
	}
	if _, ok := srv.Imported(certName); ok {
		t.Fatal("effect-free preview imported a certificate")
	}
}

func TestPreviewRejectsBadTokenWithoutImporting(t *testing.T) {
	srv := azurekvtest.New(token)
	defer srv.Close()

	c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte("wrong-token")))
	if _, err := connector.RunPreview(context.Background(), c, connector.NewHTTPOps(srv.Client()), certName); err == nil {
		t.Fatal("preview passed with an invalid Azure token")
	}
	if srv.Calls() != 0 {
		t.Fatal("failed preview imported a certificate")
	}
}

// Reimporting the same credential to the same name converges to the same state.
func TestDeployIsIdempotent(t *testing.T) {
	srv := azurekvtest.New(token)
	defer srv.Close()

	c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte(token)))
	ops := connector.NewHTTPOps(srv.Client())
	dep := connector.NewDeployment(certName, sampleCert, sampleKey)
	for i := 0; i < 2; i++ {
		if _, err := connector.Run(context.Background(), c, ops, dep); err != nil {
			t.Fatalf("deploy %d: %v", i, err)
		}
	}
	got, ok := srv.Imported(certName)
	if !ok || !bytes.Contains(got.PEM, sampleCert) {
		t.Errorf("after redeploy: ok=%v", ok)
	}
}

// Least privilege: net.dial to the vault host only — no fs, no exec, no other
// host.
func TestCapabilitiesAreLeastPrivilege(t *testing.T) {
	c := azurekv.New("https://myvault.vault.azure.net", azurekv.StaticToken([]byte(token)))
	grant := c.Capabilities()
	if grant.Has(pluginhost.CapFSWrite) {
		t.Error("Key Vault connector must not request fs.write")
	}
	if grant.Has(connector.CapExec) {
		t.Error("Key Vault connector must not request process.exec")
	}
	if !grant.Has(pluginhost.CapNetDial) {
		t.Fatal("Key Vault connector must request net.dial")
	}
	if !grant.Allows(pluginhost.CapNetDial, "myvault.vault.azure.net") {
		t.Error("net.dial must allow the vault host")
	}
	other, _ := http.NewRequest(http.MethodGet, "https://evil.example/", nil)
	if grant.Allows(pluginhost.CapNetDial, other.URL.Host) {
		t.Error("net.dial must be scoped to the vault host, not any host")
	}
}

// The connector satisfies the shared connector conformance suite.
func TestAzureKVPassesConformance(t *testing.T) {
	c := azurekv.New("https://example.vault.azure.net", azurekv.StaticToken([]byte(token)))
	rep := connector.Conformance(context.Background(), c)
	if !rep.OK() {
		for _, ch := range rep.Checks {
			if !ch.Passed {
				t.Errorf("conformance %q failed: %s", ch.Name, ch.Detail)
			}
		}
	}
}

// refusingReads answers 403 to every read, as an identity that may only import
// certificates gets.
type refusingReads struct{ next http.RoundTripper }

func (r refusingReads) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet {
		return &http.Response{Request: req, StatusCode: http.StatusForbidden, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	return r.next.RoundTrip(req)
}

// A redelivery adds no second version when the vault already serves the
// certificate; when the vault serves another one, or will not say, it imports.
func TestRedeliveryImportsOnlyWhatTheVaultDoesNotServe(t *testing.T) {
	srv := azurekvtest.New(token)
	defer srv.Close()
	c := azurekv.New(srv.URL(), azurekv.StaticToken([]byte(token)))
	allowed := false
	deploy := func(client *http.Client, cn string, redelivery bool) {
		t.Helper()
		der, _, err := ctlogtest.IssueCert(cn, cn)
		if err != nil {
			t.Fatal(err)
		}
		dep := connector.NewDeployment(certName, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), sampleKey)
		dep.Redelivery = redelivery
		dep.SoftwareKeyAllowed = allowed
		for range 2 {
			if _, err := connector.Run(context.Background(), c, connector.NewHTTPOps(client), dep); err != nil {
				t.Fatal(err)
			}
			dep.Redelivery = true
		}
	}
	deploy(srv.Client(), "one.example.test", false)
	if got := len(srv.Versions(certName)); got != 1 {
		t.Fatalf("a redelivered import left %d versions, want 1", got)
	}
	deploy(srv.Client(), "two.example.test", true)
	if got := len(srv.Versions(certName)); got != 2 {
		t.Fatalf("a redelivery the vault never received left %d versions, want 2", got)
	}
	blind := srv.Client()
	blind.Transport = refusingReads{next: blind.Transport}
	// An identity that may only import cannot say where the key is held, so it
	// imports only where an administrator allowed a software key.
	allowed = true
	deploy(blind, "three.example.test", false)
	if got := len(srv.Versions(certName)); got != 4 {
		t.Fatalf("an import-only identity's redelivery left %d versions, want the import repeated", got)
	}
}
