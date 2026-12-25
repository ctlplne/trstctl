// SPDX-License-Identifier: BUSL-1.1

package k8s_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/k8s"
)

type profileCall struct {
	path, profile, idempotencyKey string
}

// ruleSigner is a signer of the control plane that signs with a real CA, records the rule that
// each request names, and refuses a request with the given status and sentence when refusal is set.
func ruleSigner(t *testing.T, calls *[]profileCall, refusalStatus int, refusal string) *k8s.HTTPSigner {
	t.Helper()
	_, ca := caSigner(t)
	return k8s.NewHTTPSigner(testIssuerSignerURL, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		var body struct {
			CSR     string `json:"csr_pem"`
			Profile string `json:"profile_name"`
		}
		_ = json.Unmarshal(raw, &body)
		*calls = append(*calls, profileCall{path: req.URL.Path, profile: body.Profile, idempotencyKey: req.Header.Get("Idempotency-Key")})
		if strings.HasSuffix(req.URL.Path, "/evaluate") {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"allowed":true}`)),
				Header: make(http.Header), Request: req}, nil
		}
		if refusalStatus != 0 {
			return &http.Response{StatusCode: refusalStatus, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"detail":%q}`, refusal))),
				Header: make(http.Header), Request: req}, nil
		}
		block, _ := pem.Decode([]byte(body.CSR))
		chain, err := ca.SignClientCSR(block.Bytes, time.Hour)
		if err != nil {
			return nil, err
		}
		answer, _ := json.Marshal(map[string]string{"certificate_pem": string(chain)})
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(string(answer))),
			Header: make(http.Header), Request: req}, nil
	})})
}

func issueCalls(calls []profileCall) []profileCall {
	var out []profileCall
	for _, c := range calls {
		if !strings.HasSuffix(c.path, "/evaluate") {
			out = append(out, c)
		}
	}
	return out
}

// spec.profileName on an issuer is sent as profile_name for a cert-manager request and for a
// Kubernetes request, and it is part of the idempotency key: the same request under another rule
// is another issuance.
func TestIssuerProfileNameIsSentOnEveryPath(t *testing.T) {
	for _, rule := range []string{"cluster-leaf", ""} {
		var calls []profileCall
		api := newFakeIssuerAPI()
		issuer := trstctlClusterIssuer("trstctl")
		if rule != "" {
			issuer["spec"].(map[string]any)["profileName"] = rule
		}
		api.clusterIssuers = []map[string]any{issuer}
		request := certRequest("with-rule", "trstctl", "trstctl.com", false)
		request["spec"].(map[string]any)["request"] = csrRequestField(t)
		api.certificateRequests = []map[string]any{approveCertRequest(request)}
		csr := kubernetesCSR("native-with-rule", "trstctl.com/trstctl", true)
		csr["spec"].(map[string]any)["request"] = csrDERRequestField(t)
		api.kubernetesCSRs = []map[string]any{csr}
		srv := httptest.NewServer(api.handler())
		controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), ruleSigner(t, &calls, 0, ""), "trstctl.com")
		if _, err := controller.Reconcile(context.Background(), "apps"); err != nil {
			srv.Close()
			t.Fatal(err)
		}
		srv.Close()
		issued := issueCalls(calls)
		if len(issued) != 2 {
			t.Fatalf("rule %q: %d signer calls, want one for the cert-manager request and one for the Kubernetes request: %+v", rule, len(issued), calls)
		}
		for _, c := range issued {
			if c.profile != rule {
				t.Fatalf("rule %q: a request named the rule %q", rule, c.profile)
			}
		}
	}
}

// A refusal by the rule shows in the Certificate with the rule's own words, and the message says
// what makes the controller ask again.
func TestARuleRefusalIsShownAndNotRetried(t *testing.T) {
	var calls []profileCall
	const sentence = "certificate profile does not permit DNS SAN www.example.org (allowed suffixes: svc)"
	api := newFakeIssuerAPI()
	issuer := trstctlClusterIssuer("trstctl")
	issuer["spec"].(map[string]any)["profileName"] = "trial-svc"
	api.clusterIssuers = []map[string]any{issuer}
	api.certificates = []map[string]any{trstctlCertificate("web", "apps", "web-tls")}
	srv := httptest.NewServer(api.handler())
	defer srv.Close()
	controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), ruleSigner(t, &calls, http.StatusUnprocessableEntity, sentence), "trstctl.com")
	_, _ = controller.Reconcile(context.Background(), "apps")
	if got := issueCalls(calls); len(got) != 1 || got[0].profile != "trial-svc" {
		t.Fatalf("signer calls = %+v; want one under the rule trial-svc", calls)
	}
	status, _ := api.certificateStatus["web"]["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	var message string
	for _, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Ready" {
			message = fmt.Sprint(m["message"])
		}
	}
	if !strings.Contains(message, sentence) || !strings.Contains(message, "when you change this Certificate, and at its regular check") {
		t.Fatalf("Ready message = %q; want the rule's sentence and when the controller asks again", message)
	}
}
