// SPDX-License-Identifier: BUSL-1.1

package k8s_test

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/k8s"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A token that may not issue cannot ask the CA to judge a request either. The control plane
// answers 403, not 401, and the agent keeps the answer: it names the missing permission, the
// request stays pending, and nothing is approved or signed.
func TestATokenWithoutTheRightToIssueIsNamedByWhatItLacks(t *testing.T) {
	id, err := mtls.GenerateAgentKey("web.apps.example.test")
	if err != nil {
		t.Fatal(err)
	}
	der, err := id.CSR()
	if err != nil {
		t.Fatal(err)
	}
	csr := kubernetesCSR("needs-issue", "trstctl.com/trstctl", false)
	csr["spec"].(map[string]any)["request"] = base64.StdEncoding.EncodeToString(der)
	api := newFakeIssuerAPI()
	api.clusterIssuers = []map[string]any{trstctlClusterIssuer("trstctl")}
	api.kubernetesCSRs = []map[string]any{csr}
	server := httptest.NewServer(api.handler())
	t.Cleanup(server.Close)

	var asked int
	signer := k8s.NewHTTPSigner(testIssuerSignerURL, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		asked++
		body := `{"title":"Forbidden","status":403,"detail":"forbidden: requires certs:issue for this resource. Ask your administrator to review your account role or API token scopes."}`
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}, nil
	})})
	controller := testIssuerController(t, k8s.New(server.URL, "tok", "apps", server.Client()), signer, "trstctl.com").WithCSRApprover(signer)
	_, err = controller.Reconcile(context.Background(), "apps")
	if err == nil {
		t.Fatal("a request that the CA could not judge was reported as done")
	}
	for _, want := range []string{"403", "requires certs:issue"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the answer %q does not name %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "401") || strings.Contains(strings.ToLower(err.Error()), "unauthorized") {
		t.Errorf("the answer %q calls a token that may not issue unauthorized", err)
	}
	if asked != 1 || api.kubernetesCSRApproval["needs-issue"] != nil || api.kubernetesCSRStatus["needs-issue"] != nil {
		t.Errorf("asked %d times; approval %v, status %v; want one question and the request still pending", asked, api.kubernetesCSRApproval["needs-issue"], api.kubernetesCSRStatus["needs-issue"])
	}
}
