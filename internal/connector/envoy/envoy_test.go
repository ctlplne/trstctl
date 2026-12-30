// SPDX-License-Identifier: BUSL-1.1

package envoy_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"trstctl.com/trstctl/internal/crypto/certtest"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/envoy"
	"trstctl.com/trstctl/internal/connector/envoy/envoytest"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/pluginhost"
)

var envoyCert, envoyKey = func() (certPEM, keyPEM []byte) {
	_, certPEM, keyPEM, err := certtest.PrivateCAServer("envoy.test")
	if err != nil {
		panic(err)
	}
	return certPEM, keyPEM
}()

var oldCert, oldKey = func() (certPEM, keyPEM []byte) {
	_, certPEM, keyPEM, err := certtest.PrivateCAServer("old.envoy.test")
	if err != nil {
		panic(err)
	}
	return certPEM, keyPEM
}()

func TestDeployPushesSDSSecretIdempotentlyThroughRegistry(t *testing.T) {
	stub := envoytest.New()
	defer stub.Close()
	registry := observ.NewRegistry()
	conn := envoy.New(stub.URL(), "server_cert", envoy.WithMetrics(registry))
	ops := connector.NewHTTPOps(stub.Client())
	dep := connector.NewDeployment("edge/envoy", envoyCert, envoyKey)
	payload, err := connector.EncodeDeploy(conn.Name(), dep)
	if err != nil {
		t.Fatalf("encode deploy: %v", err)
	}
	r := connector.NewRegistry(func(string) connector.Ops { return ops })
	r.Register(conn)

	if err := r.Handle(context.Background(), payload); err != nil {
		t.Fatalf("first deploy: %v", err)
	}
	assertCurrent(t, stub, "server_cert", dep)
	if got := stub.Puts(); got != 1 {
		t.Fatalf("PUT count after first deploy = %d, want 1", got)
	}

	if err := r.Handle(context.Background(), payload); err != nil {
		t.Fatalf("second deploy: %v", err)
	}
	assertCurrent(t, stub, "server_cert", dep)
	if got := stub.Puts(); got != 1 {
		t.Fatalf("PUT count after idempotent deploy = %d, want 1", got)
	}
	if paths := stub.Paths(); hasWorkloadPath(paths) {
		t.Fatalf("Envoy connector must push SDS config, not call the SPIFFE Workload API: %v", paths)
	}

	var metrics bytes.Buffer
	if err := registry.WriteProm(&metrics); err != nil {
		t.Fatalf("render metrics: %v", err)
	}
	text := metrics.String()
	if !strings.Contains(text, `trstctl_envoy_deployments_total{target="edge/envoy",result="deployed"} 1`) {
		t.Fatalf("missing deployed counter in metrics:\n%s", text)
	}
	if !strings.Contains(text, `trstctl_envoy_deployments_total{target="edge/envoy",result="noop"} 1`) {
		t.Fatalf("missing noop counter in metrics:\n%s", text)
	}
}

// The connector never reads the serving private key back, so it holds no
// predecessor key to push on a failed update. It reports that plainly, and a
// retry converges the endpoint on the new certificate.
func TestDeployFailureAfterRemoteApplyDoesNotNeedThePredecessorKey(t *testing.T) {
	stub := envoytest.New()
	defer stub.Close()
	stub.Seed("server_cert", connector.NewDeployment("edge/envoy", oldCert, oldKey))
	stub.FailNextPutAfterApply()
	conn := envoy.New(stub.URL(), "server_cert")
	dep := connector.NewDeployment("edge/envoy", envoyCert, envoyKey)

	_, err := connector.Run(context.Background(), conn, connector.NewHTTPOps(stub.Client()), dep)
	if err == nil || !strings.Contains(err.Error(), "not restored") {
		t.Fatalf("error = %v, want a failed update that says the previous secret is not restored", err)
	}
	if got := stub.Puts(); got != 1 {
		t.Fatalf("PUT count = %d, want only the failed update (no key-bearing rollback)", got)
	}
	if _, err := connector.Run(context.Background(), conn, connector.NewHTTPOps(stub.Client()), dep); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

// N0027: every SDS and TLS-posture call carries the bearer credential.
func TestEveryCallSendsTheBearerToken(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	posture := `{"minimum_version":"TLSv1.2","cipher_suites":["TLS_AES_128_GCM_SHA256"],"key_exchange_groups":["X25519"]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen[r.Method+" "+r.URL.Path] = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/sds/"):
			http.NotFound(w, r)
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(posture))
		case strings.HasPrefix(r.URL.Path, "/v1/tls-posture/"):
			body, _ := io.ReadAll(r.Body)
			posture = string(body)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	conn := envoy.New(srv.URL, "server_cert", envoy.WithBearerToken([]byte("sds-token-1")))
	defer conn.Close()
	ops := connector.NewHTTPOps(srv.Client())
	if _, err := connector.Run(context.Background(), conn, ops, connector.NewDeployment("edge/envoy", envoyCert, envoyKey)); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	registry := connector.NewRegistry(func(string) connector.Ops { return ops })
	registry.Register(conn)
	if err := registry.MarkTLSPostureCapable("envoy"); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ApplyTLSPosture(context.Background(), connector.TLSPostureMutation{
		RunID: "r", FindingID: "f", FindingKind: "protocol", TargetID: "t", TargetRevision: "1", Connector: "envoy",
		Target: "edge", TenantID: "tenant-1", Desired: connector.TLSPosture{MinimumVersion: connector.TLSVersion13, CipherSuites: []string{"TLS_AES_256_GCM_SHA384"}, KeyExchangeGroups: []string{"X25519MLKEM768", "X25519"}},
	}); err != nil {
		t.Fatalf("apply posture: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, call := range []string{"GET /v1/sds/secrets/server_cert", "PUT /v1/sds/secrets/server_cert", "GET /v1/tls-posture/edge", "PUT /v1/tls-posture/edge"} {
		if seen[call] != "Bearer sds-token-1" {
			t.Errorf("%s sent Authorization %q, want the bearer token", call, seen[call])
		}
	}
}

// N0027: verification compares the certificate only. An endpoint that never
// returns key material, or returns a different key, still verifies as a no-op,
// and the connector never fails because the key is absent.
func TestVerificationComparesCertificateOnlyAndToleratesNoKey(t *testing.T) {
	dep := connector.NewDeployment("edge/envoy", envoyCert, envoyKey)
	for name, keyField := range map[string]string{
		"no key field":      ``,
		"empty key":         `,"private_key":{"inline_bytes":""}`,
		"different key too": `,"private_key":{"inline_bytes":"` + base64.StdEncoding.EncodeToString(oldKey) + `"}`,
	} {
		puts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				puts++
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`{"resources":[{"@type":"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret","name":"server_cert","fingerprint":"` +
				dep.Fingerprint + `","tls_certificate":{"certificate_chain":{"inline_bytes":"` + base64.StdEncoding.EncodeToString(envoyCert) + `"}` + keyField + `}}]}`))
		}))
		conn := envoy.New(srv.URL, "server_cert")
		if _, err := connector.Run(context.Background(), conn, connector.NewHTTPOps(srv.Client()), dep); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if puts != 0 {
			t.Errorf("%s: %d PUTs, want a no-op for the same certificate", name, puts)
		}
		srv.Close()
	}
	// A different certificate is pushed.
	stub := envoytest.New()
	defer stub.Close()
	stub.Seed("server_cert", connector.NewDeployment("edge/envoy", oldCert, oldKey))
	if _, err := connector.Run(context.Background(), envoy.New(stub.URL(), "server_cert"), connector.NewHTTPOps(stub.Client()), dep); err != nil {
		t.Fatal(err)
	}
	assertCurrent(t, stub, "server_cert", dep)
}

// N0027: plain http is allowed only for loopback.
func TestPlainHTTPIsRefusedForNonLoopbackEndpoints(t *testing.T) {
	for _, endpoint := range []string{"http://192.0.2.10:9000", "http://sds.example.com", "http://[2001:db8::1]:9000", "ftp://127.0.0.1:1"} {
		if err := envoy.ValidateEndpointScheme(endpoint); err == nil {
			t.Errorf("%s accepted", endpoint)
		}
		conn := envoy.New(endpoint, "server_cert")
		_, err := connector.Run(context.Background(), conn, connector.NewHTTPOps(http.DefaultClient), connector.NewDeployment("t", envoyCert, envoyKey))
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("%s deploy = %v, want an https refusal before any request", endpoint, err)
		}
	}
	for _, endpoint := range []string{"https://sds.example.com", "http://127.0.0.1:9000", "http://127.9.9.9:1", "http://[::1]:9000", "http://localhost:9000"} {
		if err := envoy.ValidateEndpointScheme(endpoint); err != nil {
			t.Errorf("%s refused: %v", endpoint, err)
		}
	}
}

// An SDS management plane can echo the submitted secret on failure. The
// connector must drain that body without promoting the private key into an
// immutable error string.
func TestDeployRedactsSDSFailureBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			http.NotFound(w, r)
		case http.MethodPut:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(bytes.Join([][]byte{envoyCert, envoyKey}, []byte("|")))
		default:
			t.Fatalf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()

	conn := envoy.New(srv.URL, "server_cert")
	_, err := connector.Run(context.Background(), conn, connector.NewHTTPOps(srv.Client()), connector.NewDeployment("edge/envoy", envoyCert, envoyKey))
	if err == nil {
		t.Fatal("deploy succeeded despite SDS failure")
	}
	for _, forbidden := range []string{string(envoyCert), string(envoyKey)} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("error %q leaked the SDS secret", err)
		}
	}
}

func TestTLSPostureMutationReadsBackProtocolCipherAndGroup(t *testing.T) {
	legacy := connector.TLSPosture{
		MinimumVersion:    "TLSv1.0",
		CipherSuites:      []string{"TLS_RSA_WITH_AES_128_CBC_SHA"},
		KeyExchangeGroups: []string{"secp256r1"},
	}
	emulator := envoytest.New()
	defer emulator.Close()
	emulator.SetPosture("edge-listener", legacy)
	conn := envoy.New(emulator.URL(), "server_cert")
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(emulator.Client()) })
	registry.Register(conn)
	if err := registry.MarkTLSPostureCapable("envoy"); err != nil {
		t.Fatal(err)
	}
	desired := connector.TLSPosture{
		MinimumVersion:    connector.TLSVersion13,
		CipherSuites:      []string{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"},
		KeyExchangeGroups: []string{"receiver-native-group", "X25519"},
	}
	receipt, err := registry.ApplyTLSPosture(context.Background(), connector.TLSPostureMutation{
		RunID: "run-1", FindingID: "protocol-finding", FindingKind: "protocol",
		TargetID: "target-1", TargetRevision: "revision-1", Connector: "envoy",
		Target: "edge-listener", TenantID: "tenant-1", Desired: desired,
	})
	if err != nil {
		t.Fatalf("ApplyTLSPosture: %v", err)
	}
	if !receipt.Applied || !connector.EqualTLSPosture(receipt.Previous, legacy) || !connector.EqualTLSPosture(receipt.Observed, desired) {
		t.Fatalf("receipt = %#v, want exact prior and observed desired posture", receipt)
	}
	if got := emulator.Posture("edge-listener"); !connector.EqualTLSPosture(got, desired) {
		t.Fatalf("emulator posture = %#v, want %#v", got, desired)
	}
	if got := emulator.PosturePuts(); got != 1 {
		t.Fatalf("PUT count = %d, want one mutation", got)
	}
	noop, err := registry.ApplyTLSPosture(context.Background(), connector.TLSPostureMutation{
		RunID: "run-2", FindingID: "cipher-finding", FindingKind: "cipher",
		TargetID: "target-1", TargetRevision: "revision-1", Connector: "envoy",
		Target: "edge-listener", TenantID: "tenant-1", Desired: desired,
	})
	if err != nil {
		t.Fatalf("idempotent ApplyTLSPosture: %v", err)
	}
	if noop.Applied || emulator.PosturePuts() != 1 {
		t.Fatalf("idempotent receipt=%#v PUTs=%d, want no receiver mutation", noop, emulator.PosturePuts())
	}
}

func TestTLSPostureMutationRollsBackAndVerifiesReceiverMismatch(t *testing.T) {
	legacy := connector.TLSPosture{
		MinimumVersion:    "TLSv1.1",
		CipherSuites:      []string{"TLS_RSA_WITH_AES_128_CBC_SHA"},
		KeyExchangeGroups: []string{"secp256r1"},
	}
	emulator := envoytest.New()
	defer emulator.Close()
	emulator.SetPosture("edge-listener", legacy)
	emulator.MismatchNextPostureApply()
	conn := envoy.New(emulator.URL(), "server_cert")
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(emulator.Client()) })
	registry.Register(conn)
	if err := registry.MarkTLSPostureCapable("envoy"); err != nil {
		t.Fatal(err)
	}
	_, err := registry.ApplyTLSPosture(context.Background(), connector.TLSPostureMutation{
		RunID: "run-rollback", FindingID: "cipher-finding", FindingKind: "cipher",
		TargetID: "target-1", TargetRevision: "revision-1", Connector: "envoy",
		Target: "edge-listener", TenantID: "tenant-1",
		Desired: connector.TLSPosture{
			MinimumVersion:    connector.TLSVersion13,
			CipherSuites:      []string{"TLS_AES_256_GCM_SHA384"},
			KeyExchangeGroups: []string{"receiver-native-group", "X25519"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "rollback verified") {
		t.Fatalf("error = %v, want verified rollback", err)
	}
	if got := emulator.Posture("edge-listener"); !connector.EqualTLSPosture(got, legacy) {
		t.Fatalf("post-failure posture = %#v, want exact legacy rollback %#v", got, legacy)
	}
	if got := emulator.PosturePuts(); got != 2 {
		t.Fatalf("PUT count = %d, want mismatched update plus rollback", got)
	}
}

func TestCapabilitiesAreLeastPrivilege(t *testing.T) {
	stub := envoytest.New()
	defer stub.Close()
	conn := envoy.New(stub.URL(), "server_cert")
	grant := conn.Capabilities()
	if !grant.Has(pluginhost.CapNetDial) {
		t.Fatal("Envoy SDS push connector must request net.dial")
	}
	if grant.Has(pluginhost.CapFSRead) || grant.Has(pluginhost.CapFSWrite) {
		t.Fatal("Envoy SDS push connector must not request file capabilities")
	}
	if grant.Has(connector.CapExec) {
		t.Fatal("Envoy SDS push connector must not request process.exec")
	}
	other, _ := http.NewRequest(http.MethodPut, "https://spiffe-workload.example/SPIFFEWorkloadAPI/FetchX509SVID", nil)
	if grant.Allows(pluginhost.CapNetDial, other.URL.Host) {
		t.Fatal("Envoy SDS push connector must scope net.dial to its configured SDS endpoint")
	}
}

// assertCurrent checks the double holds exactly the deployed material under
// name: the same fingerprint the control plane computed and the same PEM bytes.
func assertCurrent(t *testing.T, stub *envoytest.Server, name string, dep connector.Deployment) {
	t.Helper()
	got, ok := stub.Secret(name)
	if !ok {
		t.Fatalf("secret %q not stored", name)
	}
	if got.Name != name {
		t.Fatalf("secret name = %q, want %q", got.Name, name)
	}
	if got.Fingerprint != dep.Fingerprint {
		t.Fatalf("fingerprint = %q, want %q", got.Fingerprint, dep.Fingerprint)
	}
	if !bytes.Equal(got.CertPEM, dep.CertPEM) {
		t.Fatal("stored certificate does not match deployed PEM")
	}
	if !bytes.Equal(got.KeyPEM, dep.KeyPEM) {
		t.Fatal("stored private key does not match deployed PEM")
	}
}

func hasWorkloadPath(paths []string) bool {
	for _, p := range paths {
		if strings.Contains(p, "SPIFFEWorkloadAPI") || strings.Contains(p, "FetchX509SVID") {
			return true
		}
	}
	return false
}

// A reply from an arbitrary HTTP health endpoint is not a Secret read.
func TestPreviewRequiresTheNamedCertificateMetadata(t *testing.T) {
	const kind = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret"
	fp := connector.CertificateFingerprint(envoyCert)
	resource := func(typ, name, fingerprint string) string {
		return `{"@type":"` + typ + `","name":"` + name + `","fingerprint":"` + fingerprint + `"}`
	}
	valid := resource(kind, "edge", fp)
	for _, tc := range []struct {
		name, items string
		ready       bool
	}{
		{"certificate metadata alone", valid, true},
		{"missing resource", "", false},
		{"wrong name", resource(kind, "another", fp), false},
		{"wrong type", resource("other", "edge", fp), false},
		{"no fingerprint", resource(kind, "edge", ""), false},
		{"malformed fingerprint", resource(kind, "edge", strings.Repeat("z", 64)), false},
		{"two resources", valid + "," + valid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := envoy.New("http://127.0.0.1:19090", "edge")
			operations := &secretPreviewOps{body: `{"resources":[` + tc.items + `]}`}
			_, err := connector.RunPreview(t.Context(), c, operations, "edge")
			if (err == nil) != tc.ready || operations.reads != 1 {
				t.Fatalf("preview ready=%v reads=%d", err == nil, operations.reads)
			}
		})
	}
}

type secretPreviewOps struct {
	connector.Ops
	body  string
	reads int
}

func (o *secretPreviewOps) Request(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.Path != "/v1/sds/secrets/edge" {
		return nil, io.ErrUnexpectedEOF
	}
	o.reads++
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(o.body))}, nil
}
