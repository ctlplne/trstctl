//go:build trstctl_dodproof

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/protocols/spiffe"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/tools/dodcensus/proof"
)

const (
	dodPQCTenant = "d0d00000-0000-4000-8000-000000000501"
)

// Each proof launches the exact full cmd/trstctl artifact and owns its process
// cleanup. No proof constructs Deps, a connector registry, protocol server,
// licensed signer, SPIFFE issuer, or migration service.
func TestDODPureMLDSALeafProductionAssembly(t *testing.T) {
	dodPQCSelection(t, "pqc_end_to_end.pure_mldsa_leaf_stock_clients")
	dodRunPureMLDSAProof(t)
}

func TestDODHybridSVIDProductionAssembly(t *testing.T) {
	dodPQCSelection(t, "pqc_end_to_end.multikey_spiffe_hybrid_svid")
	dodRunMultiKeySPIFFEProof(t)
}

func TestDODAutomatedTLSRolloutProductionAssembly(t *testing.T) {
	dodPQCSelection(t, "pqc_end_to_end.automated_rollout_tls_findings")
	dodRunAutomatedTLSRolloutProof(t)
}

func dodPQCSelection(t *testing.T, allowed ...string) string {
	t.Helper()
	only := proof.OnlyExpectation(t)
	if only == "" {
		return ""
	}
	for _, id := range allowed {
		if only == id {
			return only
		}
	}
	t.Fatalf("DOD-CENSUS: PQC runtime received unrelated expectation %q", only)
	return ""
}

type dodPQCRuntime struct {
	baseURL string
	token   string
	// keygenAdmin may turn control-plane key generation on for the tenant.
	keygenAdmin string
	// agentAdmin may enroll agents and grant relay roles.
	agentAdmin string
	caFile     string
	client     *http.Client
	cfg        *config.Config
	root       string
	env        []string
	// controlLogs returns the launched control plane's combined output.
	controlLogs func() string
}

func dodStartPQCRuntime(t *testing.T, id string, configure func(*config.Config, string, *proof.ExternalSubstrate)) (*dodPQCRuntime, *proof.ShippedProcess, *proof.ExternalSubstrate) {
	t.Helper()
	external := proof.StartCommand(t, id)
	root := t.TempDir()
	licenseFile, trustedPublicKey := dodRightSizeLicense(t, root)
	control := proof.BuildShippedProcess(t, id, trustedPublicKey)
	postgresPort := dodFreePort(t)
	st, postgresDSN, closeStore, err := server.DODOpenBundledStore(context.Background(), filepath.Join(root, "postgres"), postgresPort)
	if err != nil {
		t.Fatal(err)
	}
	_ = st
	t.Cleanup(closeStore)

	serverPort := dodFreePort(t)
	cfg := config.Default()
	cfg.Server.Addr = "127.0.0.1:" + strconv.Itoa(serverPort)
	cfg.Server.TLS.Mode = config.TLSDisabled
	cfg.Server.TLS.AllowPlaintextDev = true
	cfg.Postgres.Mode = config.PostgresExternal
	cfg.Postgres.DSN = postgresDSN
	cfg.NATS.Mode = config.NATSEmbedded
	cfg.NATS.StoreDir = filepath.Join(root, "nats")
	cfg.License.File = licenseFile
	cfg.Migrate.Auto = true
	cfg.RateLimit.Enabled = false
	cfg.Telemetry.Enabled = false
	cfg.Audit.SigningKeyFile = filepath.Join(root, "audit-signing-key.pem")
	cfg.Secrets.EnableAPI = true
	cfg.Secrets.KEKFile = filepath.Join(root, "secrets-kek.bin")
	signerRuntimeDir, err := os.MkdirTemp("/tmp", "trstctl-pqc-dod-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(signerRuntimeDir) })
	cfg.Signer.Socket = filepath.Join(signerRuntimeDir, "signer.sock")
	cfg.Signer.KeyStoreDir = filepath.Join(root, "signer-keys")
	cfg.Signer.AuthSecretFile = filepath.Join(root, "signer-auth.bin")
	cfg.Signer.AllowInsecureDevNonLinux = true
	cfg.CA.CertFile = filepath.Join(root, "issuing-ca.pem")
	if configure != nil {
		configure(cfg, root, external)
	}
	configFile := dodRightSizeWriteConfig(t, root, cfg)
	env := dodRightSizeProcessEnv(configFile)
	token := dodPQCBootstrapToken(t, control, root, env)
	// Every admin command runs before the control plane starts: the embedded
	// event store has one writer, so a command beside the running server is
	// refused.
	keygenAdmin := control.CreateToken(root, env, "token", "create",
		"--tenant", dodPQCTenant, "--subject", "dod-pqc-keygen-admin", "--scopes", "access:write")
	if keygenAdmin == "" {
		t.Fatal("key generation authority token was not created")
	}
	agentAdmin := control.CreateToken(root, env, "token", "create",
		"--tenant", dodPQCTenant, "--subject", "dod-pqc-agent-admin",
		"--scopes", "agents:read,agents:write,agents:relay.grant")
	if agentAdmin == "" {
		t.Fatal("agent administration token was not created")
	}
	dodProvisionSignerVerdictTrust(t, control, root, env, cfg)
	control.Start(root, env)
	t.Cleanup(control.Stop)
	// The proof reports only what the shipped route answered; the process's own
	// log says what it was doing. Keep its tail on any failure.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("control plane log tail:\n%s", dodPQCLogTail(control.Logs(), 16<<10))
		}
	})
	baseURL := "http://127.0.0.1:" + strconv.Itoa(serverPort)
	client := &http.Client{Timeout: 15 * time.Second}
	dodRightSizeWaitHealthy(t, client, baseURL, control)
	return &dodPQCRuntime{
		baseURL: baseURL, token: token, keygenAdmin: keygenAdmin, agentAdmin: agentAdmin, caFile: cfg.CA.CertFile,
		client: client, cfg: cfg, root: root, env: env, controlLogs: control.Logs,
	}, control, external
}

func dodPQCBootstrapToken(t *testing.T, control *proof.ShippedProcess, directory string, env []string) string {
	t.Helper()
	scopes := strings.Join([]string{
		"certs:read", "certs:request", "certs:issue", "issuers:read",
		"connectors:read", "connectors:write", "discovery:read", "discovery:write", "risk:read",
		// A host_configs scan reads files on the control-plane host.
		"egress:private",
	}, ",")
	token := control.CreateToken(directory, env, "token", "create", "--tenant", dodPQCTenant,
		"--tenant-name", "DoD PQC", "--subject", "dod-pqc-operator", "--scopes", scopes)
	if token == "" {
		t.Fatal("bootstrap returned an empty PQC API token")
	}
	return token
}

func dodRunPureMLDSAProof(t *testing.T) {
	runtime, control, external := dodStartPQCRuntime(t, "pqc_end_to_end.pure_mldsa_leaf_stock_clients", func(cfg *config.Config, _ string, _ *proof.ExternalSubstrate) {
		cfg.Protocols.EST = config.ProtocolToggle{Enabled: true, TenantID: dodPQCTenant}
	})
	csrResponse := dodPQCExternalJSON(t, runtime.client, external.Endpoint(), http.MethodGet, "/dod/csr", nil)
	var csr struct {
		DER []byte `json:"csr_der_b64"`
	}
	if err := json.Unmarshal(csrResponse, &csr); err != nil || len(csr.DER) == 0 {
		t.Fatalf("decode stock OpenSSL ML-DSA CSR: %v body=%s", err, csrResponse)
	}
	requestBody := []byte(base64.StdEncoding.EncodeToString(csr.DER))
	request, err := http.NewRequest(http.MethodPost, runtime.baseURL+"/.well-known/est/simpleenroll", bytes.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/pkcs10")
	request.Header.Set("Authorization", "Bearer "+runtime.token)
	session := proof.StartResponse(t, "pqc_end_to_end.pure_mldsa_leaf_stock_clients", control.Do(request))
	if session.StatusCode() != http.StatusOK {
		t.Fatalf("pure ML-DSA EST status=%d body=%s", session.StatusCode(), session.ResponseBody())
	}
	pkcs7DER, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(session.ResponseBody())))
	if err != nil || len(pkcs7DER) == 0 {
		t.Fatalf("decode EST PKCS7: %v", err)
	}
	caPEM, err := os.ReadFile(runtime.caFile)
	if err != nil {
		t.Fatal(err)
	}
	report := dodPQCExternalJSON(t, runtime.client, external.Endpoint(), http.MethodPost, "/dod/verify", map[string]any{
		"mode": "pure_mldsa_leaf", "csr_der_b64": csr.DER,
		"est_pkcs7_der_b64": pkcs7DER, "ca_pem": string(caPEM),
	})
	dodPQCCompleteSession(t, session, external, report, []byte("OpenSSL-ML-DSA-65|RFC9881|RFC7030"))
}

func dodRunMultiKeySPIFFEProof(t *testing.T) {
	runtime, control, external := dodStartPQCRuntime(t, "pqc_end_to_end.multikey_spiffe_hybrid_svid", func(cfg *config.Config, root string, _ *proof.ExternalSubstrate) {
		cfg.Protocols.SPIFFE = config.SPIFFEProtocol{
			Enabled: true, HybridSVIDs: true, ServeLocalWorkloads: true, TenantID: dodPQCTenant, TrustDomain: "pqc.dod.test",
			SocketPath: dodPQCLocalSocketPath(t),
		}
	})
	consentCtx, cancelConsent := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancelConsent()
	if err := dodPQCEnableKeyGeneration(consentCtx, runtime.client, runtime.baseURL, runtime.keygenAdmin, 500*time.Millisecond); err != nil {
		// Say what the control plane was doing: a consent that times out is a
		// server that was busy, and only its own log names with what.
		t.Fatalf("%v\ncontrol plane log tail:\n%s", err, dodPQCLogTail(control.Logs(), 16<<10))
	}
	dodPQCWaitForSocket(t, runtime.cfg.Protocols.SPIFFE.SocketPath)
	connection, err := grpc.NewClient("unix://"+runtime.cfg.Protocols.SPIFFE.SocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(spiffe.SecurityHeaderKey, spiffe.SecurityHeaderValue))
	stream, err := workloadpb.NewSpiffeWorkloadAPIClient(connection).FetchX509SVID(ctx, &workloadpb.X509SVIDRequest{})
	if err != nil {
		t.Fatal(err)
	}
	response, err := stream.Recv()
	if err != nil || len(response.GetSvids()) != 2 {
		t.Fatalf("hybrid X509SVIDResponse entries=%d err=%v", len(response.GetSvids()), err)
	}
	bundleCtx, bundleCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer bundleCancel()
	bundleCtx = metadata.NewOutgoingContext(bundleCtx, metadata.Pairs(spiffe.SecurityHeaderKey, spiffe.SecurityHeaderValue))
	bundleStream, err := workloadpb.NewSpiffeWorkloadAPIClient(connection).FetchX509Bundles(bundleCtx, &workloadpb.X509BundlesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	bundleResponse, err := bundleStream.Recv()
	if err != nil {
		t.Fatalf("receive trust-domain bundle: %v", err)
	}
	if len(bundleResponse.GetBundles()) != 1 {
		t.Fatalf("trust-domain bundle entries=%d", len(bundleResponse.GetBundles()))
	}
	trustedBundle := bundleResponse.GetBundles()[runtime.cfg.Protocols.SPIFFE.TrustDomain]
	if len(trustedBundle) == 0 {
		t.Fatal("trust-domain bundle is empty")
	}
	svids := make([]map[string]any, 0, 2)
	for _, svid := range response.GetSvids() {
		svids = append(svids, map[string]any{
			"spiffe_id": svid.GetSpiffeId(), "hint": svid.GetHint(),
			"certificate_der_b64": svid.GetX509Svid(), "private_key_der_b64": svid.GetX509SvidKey(),
			"bundle_der_b64": svid.GetBundle(),
		})
	}
	report := dodPQCExternalJSON(t, runtime.client, external.Endpoint(), http.MethodPost, "/dod/verify", map[string]any{
		"mode": "multikey_spiffe", "trust_bundle_der_b64": trustedBundle, "svids": svids,
	})
	for _, svid := range response.GetSvids() {
		secret.Wipe(svid.X509SvidKey)
		svid.X509SvidKey = nil
	}
	editions, err := http.NewRequest(http.MethodGet, runtime.baseURL+"/v1/editions", nil)
	if err != nil {
		t.Fatal(err)
	}
	session := proof.StartResponse(t, "pqc_end_to_end.multikey_spiffe_hybrid_svid", control.Do(editions))
	if session.StatusCode() != http.StatusOK {
		t.Fatalf("edition anchor status=%d body=%s", session.StatusCode(), session.ResponseBody())
	}
	dodPQCCompleteSession(t, session, external, report, []byte("SPIFFE-Workload-API|classical+ML-DSA-65"))
}

func dodPQCEnableKeyGeneration(ctx context.Context, client *http.Client, baseURL, token string, delay time.Duration) error {
	const path = "/api/v1/tenant/key-generation"
	const idempotencyKey = "dod-pqc-keygen-consent"
	body := []byte(`{"enabled":true,"reason":"Issue the two local Workload API SVIDs in this proof"}`)
	for attempt := 0; attempt < 8; attempt++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Idempotency-Key", idempotencyKey)
		response, err := client.Do(request)
		if err != nil {
			var timeout net.Error
			if ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() || attempt == 7 {
				return fmt.Errorf("key generation consent request: %w", err)
			}
			if err := dodPQCWaitForConsentRetry(ctx, delay); err != nil {
				return fmt.Errorf("key generation consent deadline: %w", err)
			}
			continue
		}
		responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		_ = response.Body.Close()
		if readErr != nil {
			return fmt.Errorf("key generation consent response: %w", readErr)
		}
		if response.StatusCode == http.StatusOK {
			return nil
		}
		var problem struct {
			Status int    `json:"status"`
			Detail string `json:"detail"`
		}
		if response.StatusCode != http.StatusServiceUnavailable || json.Unmarshal(responseBody, &problem) != nil ||
			problem.Status != http.StatusServiceUnavailable || !strings.Contains(problem.Detail, "datastore was busy") {
			return fmt.Errorf("key generation consent returned %d: %s", response.StatusCode, responseBody)
		}
		if attempt == 7 {
			return errors.New("key generation consent datastore remained busy after bounded retries")
		}
		if err := dodPQCWaitForConsentRetry(ctx, delay); err != nil {
			return fmt.Errorf("key generation consent deadline: %w", err)
		}
	}
	return errors.New("key generation consent did not complete")
}

func dodPQCWaitForConsentRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func TestPQCKeyGenerationConsentRetriesBoundedBackpressure(t *testing.T) {
	const busy = `{"status":503,"detail":"the request was bounded by its deadline while the datastore was busy — retry"}`
	for _, tc := range []struct {
		name     string
		codes    []int
		wantCall int32
		wantOK   bool
	}{
		{name: "recovers with same idempotency key", codes: []int{503, 503, 200}, wantCall: 3, wantOK: true},
		{name: "persistent backpressure remains red", codes: []int{503}, wantCall: 8},
		{name: "authorization failure remains red", codes: []int{403}, wantCall: 1},
		{name: "different service failure remains red", codes: []int{503, 200}, wantCall: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPut || r.URL.Path != "/api/v1/tenant/key-generation" ||
					r.Header.Get("Idempotency-Key") != "dod-pqc-keygen-consent" || r.Header.Get("Authorization") != "Bearer scoped-token" {
					t.Error("consent retry changed its route or authorization")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, []byte(`{"enabled":true,"reason":"Issue the two local Workload API SVIDs in this proof"}`)) {
					t.Error("consent retry changed its payload")
				}
				index := int(calls.Add(1)) - 1
				code := tc.codes[min(index, len(tc.codes)-1)]
				responseBody := ""
				if code == http.StatusServiceUnavailable {
					if tc.name == "different service failure remains red" {
						responseBody = `{"status":503,"detail":"maintenance"}`
					} else {
						responseBody = busy
					}
				}
				return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(responseBody)), Request: r}, nil
			})}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := dodPQCEnableKeyGeneration(ctx, client, "http://local.test", "scoped-token", 0)
			if (err == nil) != tc.wantOK || calls.Load() != tc.wantCall {
				t.Fatalf("bounded consent retry result: calls=%d err=%v", calls.Load(), err)
			}
		})
	}
}

func TestPQCKeyGenerationConsentRetriesBoundedRequestTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name         string
		timeoutCount int32
		otherError   error
		wantCalls    int32
		wantOK       bool
	}{
		{name: "transient timeout keeps the same request", timeoutCount: 2, wantCalls: 3, wantOK: true},
		{name: "persistent timeout remains red", timeoutCount: 8, wantCalls: 8},
		{name: "other transport failure remains red", otherError: errors.New("transport unavailable"), wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPut || r.URL.Path != "/api/v1/tenant/key-generation" ||
					r.Header.Get("Idempotency-Key") != "dod-pqc-keygen-consent" || r.Header.Get("Authorization") != "Bearer scoped-token" {
					t.Error("consent retry changed its route or authorization")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, []byte(`{"enabled":true,"reason":"Issue the two local Workload API SVIDs in this proof"}`)) {
					t.Error("consent retry changed its payload")
				}
				index := calls.Add(1)
				if tc.otherError != nil {
					return nil, tc.otherError
				}
				if index <= tc.timeoutCount {
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
			})}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := dodPQCEnableKeyGeneration(ctx, client, "http://local.test", "scoped-token", 0)
			if (err == nil) != tc.wantOK || calls.Load() != tc.wantCalls {
				t.Fatalf("bounded consent retry result: calls=%d err=%v", calls.Load(), err)
			}
		})
	}
}

func dodRunAutomatedTLSRolloutProof(t *testing.T) {
	var hostConfig string
	runtime, control, external := dodStartPQCRuntime(t, "pqc_end_to_end.automated_rollout_tls_findings", func(cfg *config.Config, root string, external *proof.ExternalSubstrate) {
		hostConfig = filepath.Join(root, "envoy-tls.conf")
		cfg.CBOM.HostRoots = []string{root}
		if err := os.WriteFile(hostConfig, []byte("ssl_protocols TLSv1 TLSv1.3;\nssl_ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA:TLS_AES_256_GCM_SHA384;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.Connectors.Enabled = []string{"envoy"}
		cfg.Connectors.AllowPrivateCIDRs = []string{"127.0.0.0/8"}
		cfg.Connectors.AllowInsecureHTTP = true
		cfg.AgentChannel.Enabled = true
		cfg.AgentChannel.Addr = "127.0.0.1:" + strconv.Itoa(dodFreePort(t))
		cfg.AgentChannel.PublicAddress = cfg.AgentChannel.Addr
		cfg.AgentChannel.HTTPRenewalAddr = "127.0.0.1:" + strconv.Itoa(dodFreePort(t))
		cfg.AgentChannel.ServerName = "agent.trstctl.local"
		cfg.AgentChannel.CACertFile = filepath.Join(root, "agent-ca.crt")
		cfg.AgentChannel.ClaimableJobKinds = []string{"pqc.posture", "pqc.posture.rollback"}
		_ = external
	})
	bridge := dodRightSizeLoopbackBridge(t, external.Endpoint())
	listenerBody := dodPQCExternalJSON(t, runtime.client, external.Endpoint(), http.MethodGet, "/dod/listener", nil)
	var listener struct {
		Port int `json:"port"`
	}
	if err := json.Unmarshal(listenerBody, &listener); err != nil || listener.Port < 1 || listener.Port > 65535 {
		t.Fatalf("decode external TLS listener: %v body=%s", err, listenerBody)
	}
	externalURL, err := url.Parse(external.Endpoint())
	if err != nil || externalURL.Hostname() == "" {
		t.Fatalf("invalid external PQC endpoint: %v", err)
	}
	verifyAddress := net.JoinHostPort(externalURL.Hostname(), strconv.Itoa(listener.Port))
	relayID := dodStartPQCNetworkRelay(t, runtime, control, bridge, verifyAddress)
	targetBody := dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, runtime.token,
		http.MethodPost, "/api/v1/connectors/targets", "dod-pqc-target", map[string]any{
			"name": "edge-listener", "connector": "envoy",
			"config": map[string]any{"endpoint": bridge, "secret_name": "edge-cert", "vantage": "network", "required_agent_id": relayID,
				"verify_address": verifyAddress, "verify_server_name": "edge.example.test"},
		}, http.StatusCreated)
	var target struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(targetBody, &target); err != nil || target.ID == "" {
		t.Fatalf("decode Envoy target: %v body=%s", err, targetBody)
	}
	scanBody := dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, runtime.token,
		http.MethodPost, "/api/v1/cbom/scans", "dod-pqc-scan", map[string]any{
			"host_configs": []string{hostConfig},
		}, http.StatusCreated)
	var scan struct {
		Report struct {
			Findings int `json:"findings"`
			Failed   int `json:"failed"`
		} `json:"report"`
	}
	if err := json.Unmarshal(scanBody, &scan); err != nil {
		t.Fatalf("decode CBOM scan report: %v body=%s", err, scanBody)
	}
	if scan.Report.Findings != 4 || scan.Report.Failed != 0 {
		t.Fatalf("CBOM scan report=%+v, want all four host findings persisted without partial failure; body=%s; shipped_logs=%s", scan.Report, scanBody, control.Logs())
	}
	var inventory struct {
		Items []struct {
			ID          string `json:"id"`
			Protocol    string `json:"protocol"`
			Cipher      string `json:"cipher"`
			OutOfPolicy bool   `json:"out_of_policy"`
		} `json:"items"`
	}
	var inventoryBody []byte
	inventoryDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(inventoryDeadline) {
		inventoryBody = dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, runtime.token,
			http.MethodGet, "/api/v1/cbom/assets", "", nil, http.StatusOK)
		inventory.Items = nil
		if err := json.Unmarshal(inventoryBody, &inventory); err != nil {
			t.Fatalf("decode CBOM inventory: %v body=%s", err, inventoryBody)
		}
		applicable := 0
		for _, item := range inventory.Items {
			if item.OutOfPolicy && (item.Protocol != "" || item.Cipher != "") {
				applicable++
			}
		}
		if applicable >= 2 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	desired := map[string]any{
		"minimum_version":     "TLSv1.3",
		"cipher_suites":       []string{},
		"key_exchange_groups": []string{"X25519MLKEM768", "X25519"},
	}
	assetIDs := []string{}
	bindings := []map[string]any{}
	selected := []map[string]any{}
	for _, item := range inventory.Items {
		if !item.OutOfPolicy || (item.Protocol == "" && item.Cipher == "") {
			continue
		}
		kind := "cipher"
		if item.Protocol != "" {
			kind = "protocol"
		}
		assetIDs = append(assetIDs, item.ID)
		bindings = append(bindings, map[string]any{"asset_id": item.ID, "target_id": target.ID, "desired": desired})
		selected = append(selected, map[string]any{"asset_id": item.ID, "finding_kind": kind})
	}
	if len(assetIDs) != 2 {
		t.Fatalf("applicable TLS finding count=%d, want exact protocol+cipher; inventory=%s; shipped_logs=%s", len(assetIDs), inventoryBody, control.Logs())
	}
	startBody := dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, runtime.token,
		http.MethodPost, "/api/v1/pqc/migrations", "dod-pqc-rollout", map[string]any{
			"asset_ids": assetIDs, "target_algorithm": "ML-DSA-65", "protocol": "acme",
			"rollback_on_failure": true, "tls_bindings": bindings,
		}, http.StatusAccepted)
	var started struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(startBody, &started); err != nil || started.RunID == "" {
		t.Fatalf("decode PQC rollout start: %v body=%s", err, startBody)
	}
	applied := dodPQCWaitProgress(t, runtime, started.RunID, func(progress map[string]any) bool {
		return number(progress["total"]) == 2 && number(progress["applied"]) == 2 && number(progress["queued"]) == 0 && number(progress["failed"]) == 0
	})
	cbomRequest, err := http.NewRequest(http.MethodGet, runtime.baseURL+"/api/v1/cbom/assets", nil)
	if err != nil {
		t.Fatal(err)
	}
	cbomRequest.Header.Set("Authorization", "Bearer "+runtime.token)
	session := proof.StartResponse(t, "pqc_end_to_end.automated_rollout_tls_findings", control.Do(cbomRequest))
	if session.StatusCode() != http.StatusOK {
		t.Fatalf("migrated CBOM status=%d body=%s", session.StatusCode(), session.ResponseBody())
	}
	var migrated struct {
		Items []struct {
			ID          string `json:"id"`
			Protocol    string `json:"protocol"`
			Cipher      string `json:"cipher"`
			OutOfPolicy bool   `json:"out_of_policy"`
		} `json:"items"`
	}
	if err := json.Unmarshal(session.ResponseBody(), &migrated); err != nil {
		t.Fatalf("decode migrated CBOM: %v body=%s", err, session.ResponseBody())
	}
	migratedByID := make(map[string]struct {
		Protocol    string
		Cipher      string
		OutOfPolicy bool
	}, len(migrated.Items))
	for _, item := range migrated.Items {
		migratedByID[item.ID] = struct {
			Protocol    string
			Cipher      string
			OutOfPolicy bool
		}{Protocol: item.Protocol, Cipher: item.Cipher, OutOfPolicy: item.OutOfPolicy}
	}
	protocolMigrated, cipherMigrated := false, false
	for _, item := range migrated.Items {
		if !item.OutOfPolicy && item.Protocol == "TLSv1.3" {
			protocolMigrated = true
		}
		if !item.OutOfPolicy && strings.Contains(item.Cipher, "TLS_AES_256_GCM_SHA384") {
			cipherMigrated = true
		}
	}
	for _, assetID := range assetIDs {
		if item, ok := migratedByID[assetID]; ok && item.OutOfPolicy {
			t.Fatalf("selected finding %s remained out of policy after applied progress: %+v", assetID, item)
		}
	}
	if !protocolMigrated || !cipherMigrated {
		t.Fatalf("migrated inventory lacks canonical TLSv1.3+cipher facts: %s", session.ResponseBody())
	}
	dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, runtime.token,
		http.MethodPost, "/api/v1/pqc/migrations/"+started.RunID+"/rollback", "dod-pqc-rollback", map[string]any{
			"asset_ids": assetIDs, "reason": "DoD exact rollback",
		}, http.StatusAccepted)
	rolledBack := dodPQCWaitProgress(t, runtime, started.RunID, func(progress map[string]any) bool {
		return number(progress["total"]) == 2 && number(progress["rolled_back"]) == 2 && number(progress["queued"]) == 0
	})
	legacy := map[string]any{
		"minimum_version":     "TLSv1.0",
		"cipher_suites":       []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
		"key_exchange_groups": []string{"secp256r1"},
	}
	report := dodPQCExternalJSON(t, runtime.client, external.Endpoint(), http.MethodPost, "/dod/verify", map[string]any{
		"mode": "automated_tls_rollout", "selected_findings": selected,
		"applied_progress": applied, "rollback_progress": rolledBack,
		"desired": desired, "legacy": legacy,
	})
	dodPQCCompleteSession(t, session, external, report, []byte("CBOM|sealed-outbox|Envoy-readback|exact-rollback"))
}

func dodStartPQCNetworkRelay(t *testing.T, runtime *dodPQCRuntime, control *proof.ShippedProcess, bridge, verifyAddress string) string {
	t.Helper()
	const agentName = "dod-pqc-network-relay"
	adminToken := runtime.agentAdmin
	issued := dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, adminToken,
		http.MethodPost, "/api/v1/agents/enrollment-tokens", "dod-pqc-network-enrollment",
		map[string]any{"allowed_identity": agentName, "roles": []string{"network"}}, http.StatusCreated)
	var response struct {
		Token json.RawMessage `json:"token"`
	}
	if err := json.Unmarshal(issued, &response); err != nil || len(response.Token) < 3 || response.Token[0] != '"' {
		t.Fatalf("decode network enrollment response: %v", err)
	}
	bootstrapFile := filepath.Join(runtime.root, "network-bootstrap-token")
	if err := os.WriteFile(bootstrapFile, response.Token[1:len(response.Token)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range issued {
		issued[i] = 0
	}
	bridgeURL, err := url.Parse(bridge)
	if err != nil || bridgeURL.Scheme != "http" || bridgeURL.Host == "" {
		t.Fatalf("invalid network relay bridge: %v", err)
	}
	verifyHost, verifyPort, err := net.SplitHostPort(verifyAddress)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := net.LookupIP(verifyHost)
	if err != nil || len(addresses) == 0 {
		t.Fatalf("resolve external TLS listener: %v", err)
	}
	allowed := []string{bridgeURL.Host}
	for _, address := range addresses {
		allowed = append(allowed, net.JoinHostPort(address.String(), verifyPort))
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(runtime.root, "trstctl-agent"), "./cmd/trstctl-agent")
	build.Dir = repoRoot
	output, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf("build shipped network relay: %v: %s", err, output)
	}
	logFile, err := os.Create(filepath.Join(runtime.root, "network-relay.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	agent := exec.Command(filepath.Join(runtime.root, "trstctl-agent"),
		"--enroll-url", runtime.baseURL,
		"--bootstrap-token-file", bootstrapFile,
		"--allow-insecure-loopback-enrollment",
		"--ca-bundle", runtime.cfg.AgentChannel.CACertFile,
		"--server", runtime.cfg.AgentChannel.Addr,
		"--server-name", runtime.cfg.AgentChannel.ServerName,
		"--name", agentName,
		"--key", filepath.Join(runtime.root, "network-agent.key"),
		"--cert", filepath.Join(runtime.root, "network-agent.crt"),
		"--relay-claim", "--relay-poll-every", "100ms",
		"--relay-egress-allow", strings.Join(allowed, ","))
	agent.Dir = runtime.root
	agent.Stdout, agent.Stderr = logFile, logFile
	if err := agent.Start(); err != nil {
		t.Fatalf("start shipped network relay: %v", err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill()
		_ = agent.Wait()
	})
	var observed []byte
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		observed = dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, adminToken,
			http.MethodGet, "/api/v1/agents", "", nil, http.StatusOK)
		var fleet struct {
			Agents []struct {
				ID       string   `json:"id"`
				Name     string   `json:"name"`
				Roles    []string `json:"roles"`
				Presence struct {
					Online bool `json:"online"`
				} `json:"presence"`
			} `json:"agents"`
		}
		if err := json.Unmarshal(observed, &fleet); err != nil {
			t.Fatalf("decode network relay list: %v body=%s", err, observed)
		}
		for _, candidate := range fleet.Agents {
			if candidate.Name == agentName && candidate.Presence.Online && len(candidate.Roles) == 1 && candidate.Roles[0] == "network" {
				return candidate.ID
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	logBytes, _ := os.ReadFile(filepath.Join(runtime.root, "network-relay.log"))
	t.Fatalf("shipped network relay did not become online: bootstrap_timeout=%t role_refused=%t claims_paused=%t fleet_bytes=%d agent_signals=%v control_signals=%v",
		strings.Contains(string(logBytes), "timeout awaiting response headers"),
		strings.Contains(string(logBytes), "relay work will not be claimed"),
		strings.Contains(string(logBytes), "job claims paused"), len(observed),
		dodPQCDiagnosticSignals(string(logBytes)), dodPQCDiagnosticSignals(control.Logs()))
	return ""
}

func dodPQCDiagnosticSignals(logs string) []string {
	redact := regexp.MustCompile(`[A-Za-z0-9_+/=-]{20,}`)
	var signals []string
	for _, line := range strings.Split(logs, "\n") {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "error") && !strings.Contains(lower, "timeout") &&
			!strings.Contains(lower, "enroll") && !strings.Contains(lower, "warn") {
			continue
		}
		line = redact.ReplaceAllString(line, "[redacted]")
		if len(line) > 180 {
			line = line[:180]
		}
		signals = append(signals, line)
	}
	if len(signals) > 8 {
		return signals[len(signals)-8:]
	}
	return signals
}

func dodPQCWaitProgress(t *testing.T, runtime *dodPQCRuntime, runID string, accept func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	var last []byte
	for time.Now().Before(deadline) {
		last = dodRightSizeAPIRequest(t, runtime.client, runtime.baseURL, runtime.token,
			http.MethodGet, "/api/v1/pqc/migrations/"+runID, "", nil, http.StatusOK)
		var progress map[string]any
		if json.Unmarshal(last, &progress) == nil && accept(progress) {
			return progress
		}
		time.Sleep(150 * time.Millisecond)
	}
	// A progress poll every 150 ms writes one successful http_request line each,
	// which fills a bounded tail within seconds and hides what the server and
	// the relay were doing. Print both logs without the successful requests.
	relayLog, _ := os.ReadFile(filepath.Join(runtime.root, "network-relay.log"))
	t.Fatalf("PQC progress did not converge: %s\ncontrol plane log (without successful requests):\n%s\nnetwork relay log:\n%s",
		last, dodPQCLogTail(runtime.controlLogs(), 16<<10), dodPQCLogTail(string(relayLog), 8<<10))
	return nil
}

// dodPQCLogTail returns the last limit bytes of logs with the structured
// access-log lines of successful requests removed. Errors, warnings and every
// non-request line stay.
func dodPQCLogTail(logs string, limit int) string {
	kept := make([]string, 0, 64)
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `"msg":"http_request"`) && strings.Contains(line, `"level":"INFO"`) &&
			(strings.Contains(line, `"status":200,`) || strings.Contains(line, `"status":201,`) || strings.Contains(line, `"status":202,`)) {
			continue
		}
		kept = append(kept, line)
	}
	out := strings.Join(kept, "\n")
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func TestPQCLogTailDropsSuccessfulRequestsOnly(t *testing.T) {
	logs := strings.Join([]string{
		`{"level":"INFO","msg":"http_request","status":200,"route":"/api/"}`,
		`{"level":"WARN","msg":"outbox delivery failed","destination":"x"}`,
		`{"level":"ERROR","msg":"http_request","status":503,"route":"/api/"}`,
		`{"level":"INFO","msg":"http_request","status":499,"route":"/api/"}`,
		`plain startup line`,
	}, "\n")
	got := dodPQCLogTail(logs, 1<<10)
	if strings.Contains(got, `"status":200`) || !strings.Contains(got, "outbox delivery failed") ||
		!strings.Contains(got, `"status":503`) || !strings.Contains(got, `"status":499`) || !strings.Contains(got, "plain startup line") {
		t.Fatalf("filtered tail = %q", got)
	}
	if tail := dodPQCLogTail(strings.Repeat("a", 100), 10); len(tail) != 10 {
		t.Fatalf("limit not applied: %d", len(tail))
	}
}

func number(value any) int {
	switch n := value.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return -1
	}
}

func dodPQCExternalJSON(t *testing.T, client *http.Client, endpoint, method, path string, value any) []byte {
	t.Helper()
	var body io.Reader
	var raw []byte
	if value != nil {
		var err error
		raw, err = json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	request, err := http.NewRequest(method, endpoint+path, body)
	if err != nil {
		secret.Wipe(raw)
		t.Fatal(err)
	}
	if value != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	secret.Wipe(raw)
	if err != nil {
		t.Fatalf("external PQC %s %s: %v", method, path, err)
	}
	defer func() { _ = response.Body.Close() }()
	result, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("external PQC %s %s status=%d body=%s", method, path, response.StatusCode, result)
	}
	return result
}

func dodPQCWaitForSocket(t *testing.T, socket string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("SPIFFE Workload API socket %q did not become ready", socket)
}

// dodPQCLocalSocketPath keeps the Workload API socket on the shipped
// runtime's local filesystem. The proof root is a parent-owned Docker Desktop
// bind mount so receipts survive the container, but that mount cannot reliably
// carry a Linux Unix-domain socket. Production also defaults the Workload API
// socket to /tmp, so this preserves the deployed topology while isolating
// concurrent proof processes.
func dodPQCLocalSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "trstctl-dod-pqc-spiffe-")
	if err != nil {
		t.Fatalf("create runtime-local PQC SPIFFE socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "workload.sock")
}

func dodPQCCompleteSession(t *testing.T, session *proof.Session, external *proof.ExternalSubstrate, report, clientIdentity []byte) {
	t.Helper()
	readback := dodPQCExternalJSON(t, &http.Client{Timeout: 10 * time.Second}, external.Endpoint(), http.MethodGet, "/dod/readback", nil)
	if !bytes.Equal(report, readback) {
		t.Fatal("independent PQC verifier readback differs from accepted report")
	}
	contract, err := os.ReadFile("../../tools/dodcensus/contracts/pqc-interop-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	executionReceipt := external.StopAndReceipt()
	session.Complete(proof.IndependentInterop(proof.IndependentInteropProbe{
		ClientIdentity: clientIdentity, Transcript: append(append([]byte(nil), report...), contract...),
		IndependentVerifier: readback, ExecutionReceipt: executionReceipt,
	}))
}
