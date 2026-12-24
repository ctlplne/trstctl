// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

const (
	resRequests = "cert-manager.io/v1/certificaterequests"
	resEvents   = "v1/events"
	staleToken  = "stale-token-value"                                // #nosec G101 -- synthetic token of this test (CWE-798)
	goodToken   = "good-token-value"                                 // #nosec G101 -- synthetic token of this test (CWE-798)
	tokenSecret = "trstctl-agents/trstctl-cert-manager-issuer/token" // #nosec G101 -- the name of a Secret, not its value (CWE-798)
)

func within(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func readyOf(obj map[string]any) map[string]any {
	status, _ := obj["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, raw := range conds {
		if cond, _ := raw.(map[string]any); cond["type"] == "Ready" {
			return cond
		}
	}
	return nil
}

// A control plane that refuses the issuer token used to leave every object silent: the
// issuer read Ready, the waiting request had no message and the log had no line. Now each
// says that the token is refused and names the Secret, the log says it once, the control
// plane is told the reason, and a replaced token is found without waiting for a back-off.
func TestRunNamesARefusedIssuerTokenAndRecoversWhenItIsReplaced(t *testing.T) {
	oldPoll := tokenPoll
	tokenPoll = 100 * time.Millisecond
	t.Cleanup(func() { tokenPoll = oldPoll })

	ca, err := mtls.NewCA("token fixture CA")
	if err != nil {
		t.Fatal(err)
	}
	var attempts sync.Map
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+goodToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var body struct {
			CSR string `json:"csr_pem"`
			TTL int64  `json:"ttl_seconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		block, _ := pem.Decode([]byte(body.CSR))
		chain, err := ca.SignClientCSR(block.Bytes, time.Duration(body.TTL)*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		attempts.Store(r.Header.Get("Idempotency-Key"), true)
		_ = json.NewEncoder(w).Encode(map[string]string{"certificate": string(chain)})
	}))
	t.Cleanup(control.Close)
	signerURL := control.URL + "/api/v1/ca/authorities/a1/issue"
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(staleToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	api := newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets, resRequests, resEvents)
	kube := httptest.NewServer(api.handler())
	t.Cleanup(kube.Close)
	signer := NewHTTPSigner(signerURL, control.Client(), WithBearerTokenFile(tokenFile))
	controller, err := NewIssuerController(New(kube.URL, "tok", "apps", kube.Client()), signer, DefaultIssuerGroup, signerURL)
	if err != nil {
		t.Fatal(err)
	}
	var logMu sync.Mutex
	var logged []string
	controller.WithTokenSecret(tokenSecret).WithLogger(func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logged = append(logged, fmt.Sprintf(format, args...))
	})
	var reportMu sync.Mutex
	var report ControllerPostureReport
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- controller.Run(ctx, RunOptions{ClusterID: "sha256:" + strings.Repeat("a", 64), ReportEvery: time.Hour, Resync: time.Hour,
			Report: func(_ context.Context, r ControllerPostureReport) error {
				reportMu.Lock()
				defer reportMu.Unlock()
				report = r
				return nil
			}})
	}()
	t.Cleanup(func() { cancel(); <-done })

	api.seed(resClusterIssuers, map[string]any{"metadata": map[string]any{"name": "platform"}, "spec": map[string]any{"signerURL": signerURL}})
	key, err := mtls.GenerateAgentKey("web.apps.svc")
	if err != nil {
		t.Fatal(err)
	}
	der, err := key.CSR()
	if err != nil {
		t.Fatal(err)
	}
	ref := map[string]any{"name": "platform", "kind": "ClusterIssuer", "group": DefaultIssuerGroup}
	api.seed(resRequests, map[string]any{
		"metadata": map[string]any{"name": "web-1", "namespace": "apps"},
		"spec":     map[string]any{"request": base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), "issuerRef": ref},
		"status":   map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True"}}},
	})
	api.seed(resCertificates, map[string]any{
		"metadata": map[string]any{"name": "web", "namespace": "apps"},
		"spec":     map[string]any{"secretName": "web-tls", "dnsNames": []any{"web.apps.svc"}, "issuerRef": ref},
	})

	within(t, 20*time.Second, "the issuer, the request and the Certificate name the refused token", func() bool {
		issuer, _ := api.get(resClusterIssuers, "", "platform")
		request, _ := api.get(resRequests, "apps", "web-1")
		certificate, _ := api.get(resCertificates, "apps", "web")
		return readyOf(issuer)["reason"] == tokenRefusedReason && readyOf(request)["message"] != nil && readyOf(certificate)["reason"] == tokenRefusedReason
	})
	issuer, _ := api.get(resClusterIssuers, "", "platform")
	request, _ := api.get(resRequests, "apps", "web-1")
	certificate, _ := api.get(resCertificates, "apps", "web")
	if ready := readyOf(issuer); ready["status"] != "False" || !strings.Contains(fmt.Sprint(ready["message"]), tokenSecret) || !strings.Contains(fmt.Sprint(ready["message"]), "--scopes certs:issue") {
		t.Fatalf("issuer Ready = %v", ready)
	}
	// A token problem is retryable: the request is pending, never failed.
	if ready := readyOf(request); ready["status"] != "False" || ready["reason"] != "Pending" || !strings.Contains(fmt.Sprint(ready["message"]), tokenSecret) {
		t.Fatalf("request Ready = %v", ready)
	}
	if status, _ := request["status"].(map[string]any); status["failureTime"] != nil {
		t.Fatalf("a refused token marked the request failed: %v", status)
	}
	if ready := readyOf(certificate); !strings.Contains(fmt.Sprint(ready["message"]), tokenSecret) {
		t.Fatalf("Certificate Ready = %v", ready)
	}
	within(t, 5*time.Second, "an event names the refused token", func() bool {
		events, _ := json.Marshal(api.listObjects(resEvents))
		return strings.Contains(string(events), tokenRefusedReason)
	})
	within(t, 5*time.Second, "the control plane is told the reason", func() bool {
		reportMu.Lock()
		defer reportMu.Unlock()
		return len(report.CertificateRequests.Resources) == 1 && report.CertificateRequests.Resources[0].Reason == tokenRefusedPosture &&
			len(report.NativeCertificates.Resources) == 1 && report.NativeCertificates.Resources[0].Reason == tokenRefusedPosture
	})

	// Several attempts later there is still one line, and no line holds the token.
	time.Sleep(2500 * time.Millisecond)
	logMu.Lock()
	refusals := 0
	for _, line := range logged {
		if strings.Contains(line, "refused the issuer token") {
			refusals++
		}
		if strings.Contains(line, staleToken) || strings.Contains(line, goodToken) {
			t.Fatalf("the log holds the token: %q", line)
		}
	}
	logMu.Unlock()
	if refusals != 1 {
		t.Fatalf("%d log lines about the refused token, want 1: %q", refusals, logged)
	}

	if err := os.WriteFile(tokenFile, []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	within(t, 10*time.Second, "everything is ready after the token is replaced", func() bool {
		issuer, _ := api.get(resClusterIssuers, "", "platform")
		request, _ := api.get(resRequests, "apps", "web-1")
		certificate, _ := api.get(resCertificates, "apps", "web")
		return readyOf(issuer)["status"] == "True" && readyOf(request)["status"] == "True" && readyOf(certificate)["status"] == "True"
	})
	logMu.Lock()
	defer logMu.Unlock()
	accepted := 0
	for _, line := range logged {
		if strings.Contains(line, "accepts the issuer token again") {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("%d log lines about the repaired token, want 1: %q", accepted, logged)
	}
}

// A Certificate whose issuer does not exist, or cannot sign, said nothing: kubectl describe
// showed an empty status and no events. Its Ready condition now names the issuer that it
// asks for, one event says so once, and nothing is signed.
func TestCertificateNamesAnIssuerThatIsMissingOrCannotSign(t *testing.T) {
	api := newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets, resEvents)
	kube := httptest.NewServer(api.handler())
	t.Cleanup(kube.Close)
	var signed int
	controller, err := NewIssuerController(New(kube.URL, "tok", "apps", kube.Client()), SignerFunc(func(context.Context, []byte, time.Duration) ([]byte, error) {
		signed++
		return nil, fmt.Errorf("must not sign")
	}), DefaultIssuerGroup, runSignerURL)
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	controller.WithLogger(func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	api.seed(resClusterIssuers, map[string]any{
		"metadata": map[string]any{"name": "brief"}, "spec": map[string]any{"signerURL": runSignerURL, "ttlSeconds": 30},
	})
	certificate := func(name, issuer string) {
		api.seed(resCertificates, map[string]any{
			"metadata": map[string]any{"name": name, "namespace": "apps"},
			"spec": map[string]any{"secretName": name + "-tls", "dnsNames": []any{name + ".apps.svc"},
				"issuerRef": map[string]any{"name": issuer, "kind": "ClusterIssuer", "group": DefaultIssuerGroup}},
		})
	}
	certificate("missing", "nowhere")
	certificate("short", "brief")
	for range 2 {
		_, _ = controller.Reconcile(context.Background(), "apps")
	}

	missing, _ := api.get(resCertificates, "apps", "missing")
	if ready := readyOf(missing); ready["status"] != "False" || ready["reason"] != "IssuerNotFound" || !strings.Contains(fmt.Sprint(ready["message"]), `ClusterIssuer nowhere`) {
		t.Fatalf("missing issuer: Ready = %v", ready)
	}
	short, _ := api.get(resCertificates, "apps", "short")
	if ready := readyOf(short); ready["reason"] != "IssuerNotReady" || !strings.Contains(fmt.Sprint(ready["message"]), "TTLTooShort") || !strings.Contains(fmt.Sprint(ready["message"]), "Use 600 or more") {
		t.Fatalf("issuer with a lifetime that is too short: Ready = %v", ready)
	}
	if signed != 0 {
		t.Fatalf("%d certificates were signed through issuers that cannot sign", signed)
	}
	events := api.listObjects(resEvents)
	if len(events) != 2 {
		t.Fatalf("%d events after two passes, want one for each Certificate: %v", len(events), events)
	}
	for _, event := range events {
		involved, _ := event["involvedObject"].(map[string]any)
		if event["type"] != "Warning" || involved["kind"] != "Certificate" || involved["namespace"] != "apps" {
			t.Fatalf("event = %v", event)
		}
	}
	if len(logged) != 2 {
		t.Fatalf("log = %q, want one line for each Certificate", logged)
	}
}

// A Certificate whose Secret the controller may not use is tried again every few seconds,
// not after a back-off that grows to minutes, and its message says so.
func TestSecretAccessDeniedRetriesSoonAndSaysSo(t *testing.T) {
	message := func(cause error) string { return retryNote(cause) }
	if got := message(&secretAccessError{}); !strings.Contains(got, "every 15 seconds") {
		t.Fatalf("access denied note = %q", got)
	}
	if got := message(fmt.Errorf("sign: boom")); !strings.Contains(got, "up to 5 minutes") {
		t.Fatalf("transient note = %q", got)
	}
	if got := message(permanent(fmt.Errorf("bad spec"))); !strings.Contains(got, "when you change") {
		t.Fatalf("permanent note = %q", got)
	}
	// The generic back-off here is an hour; the Certificate comes back within a second.
	oldRetry := accessRetry
	accessRetry = 20 * time.Millisecond
	t.Cleanup(func() { accessRetry = oldRetry })
	rt := &controllerRuntime{queue: newWorkQueue(time.Hour, time.Hour)}
	rt.retry(keyCertificate+"apps/web", fmt.Errorf("wrapped: %w", &secretAccessError{}))
	key := make(chan string, 1)
	go func() { k, _ := rt.queue.get(); key <- k }()
	select {
	case got := <-key:
		if got != keyCertificate+"apps/web" {
			t.Fatalf("queued %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the Certificate was not tried again soon")
	}
	rt.queue.shutDown()
}

// A 401 is about the token, a 403 about what the token may do: the second repeats what the
// control plane said, so that nobody replaces a token that an access rule refuses.
func TestARefusalSaysWhetherTheTokenOrItsRightsAreTheCause(t *testing.T) {
	var logged []string
	health := &tokenHealth{source: tokenSecret, logf: func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }}
	refuse := func(status int, body string) string {
		t.Helper()
		health.observe(&SignerStatusError{Status: status, Detail: signerErrorContext([]byte(body), "")}, "finger")
		message, refused := health.state()
		if !refused {
			t.Fatalf("status %d is not kept as a refusal", status)
		}
		return message
	}
	if got := refuse(http.StatusUnauthorized, `{"title":"Unauthorized","detail":"unauthorized"}`); !strings.Contains(got, "wrong, expired or revoked") || !strings.Contains(got, tokenSecret) {
		t.Errorf("a refused token reads %q", got)
	}
	got := refuse(http.StatusForbidden, `{"title":"Forbidden","status":403,"detail":"denied by ABAC: no signing at night."}`)
	if !strings.Contains(got, "status 403: denied by ABAC: no signing at night)") || strings.Contains(got, "expired") || strings.Contains(got, "{") {
		t.Errorf("a request that an access rule refuses reads %q", got)
	}
	health.observe(errors.New("connection refused"), "finger")
	if _, refused := health.state(); !refused {
		t.Error("no answer from the control plane cleared the refusal")
	}
	health.observe(&SignerStatusError{Status: http.StatusUnprocessableEntity}, "finger")
	if _, refused := health.state(); refused {
		t.Error("an answer about the request itself did not clear the refusal of the token")
	}
	if len(logged) != 3 {
		t.Errorf("logged %d lines for three changes: %q", len(logged), logged)
	}
}

// The refusal that a Secret read or create gets from the cluster is the one that must come back
// by itself: a Role that an administrator adds later has to be found without a change to the
// Certificate.
func TestSecretPreflightRefusalIsRetriedOnTheAccessTimer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"kind":"Status","code":403}`, http.StatusForbidden)
	}))
	defer server.Close()
	refusal := NewSecretDestination(New(server.URL, "tok", "apps", server.Client()), "payments", "web-tls").Preflight(context.Background())
	if !errors.Is(refusal, ErrSecretAccessDenied) {
		t.Fatalf("Preflight = %v, want a refused Secret", refusal)
	}
	var invalid permanentError
	if errors.As(refusal, &invalid) {
		t.Fatal("a Secret refusal is marked as one that only a change to the Certificate can repair")
	}
	oldRetry := accessRetry
	accessRetry = 20 * time.Millisecond
	t.Cleanup(func() { accessRetry = oldRetry })
	rt := &controllerRuntime{queue: newWorkQueue(time.Hour, time.Hour)}
	rt.retry(keyCertificate+"payments/web", refusal)
	key := make(chan string, 1)
	go func() { k, _ := rt.queue.get(); key <- k }()
	select {
	case <-key:
	case <-time.After(2 * time.Second):
		t.Fatal("the Certificate was not tried again soon")
	}
	rt.queue.shutDown()
}
