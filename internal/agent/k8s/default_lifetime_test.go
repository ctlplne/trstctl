// SPDX-License-Identifier: BUSL-1.1

package k8s_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/k8s"
)

type signerCall struct {
	query string
	ttl   float64
}

// capturedSigner is a signer of the control plane that records what the agent asked for.
func capturedSigner(calls *[]signerCall) *k8s.HTTPSigner {
	return k8s.NewHTTPSigner(testIssuerSignerURL, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		var body struct {
			TTLSeconds float64 `json:"ttl_seconds"`
		}
		_ = json.Unmarshal(raw, &body)
		*calls = append(*calls, signerCall{query: req.URL.RawQuery, ttl: body.TTLSeconds})
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(`{"certificate_pem":"issued"}`)),
			Header: make(http.Header), Request: req}, nil
	})})
}

// A request that names no duration tells the control plane so, and the control plane then lets
// the default_validity of its profile decide; the agent's 24 hours are only the fallback that an
// older control plane signs for. A request that names a duration asks for exactly that.
func TestARequestWithoutADurationLetsTheProfileDecideTheLifetime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		duration  any
		cap       float64
		wantQuery string
		wantTTL   float64
	}{
		{name: "no duration", wantQuery: "ttl_is_default=true", wantTTL: 86400},
		{name: "no duration under a cap", cap: 1800, wantQuery: "ttl_is_default=true&ttl_max_seconds=1800", wantTTL: 1800},
		{name: "a duration of 2h", duration: "2h", wantQuery: "", wantTTL: 7200},
		{name: "a duration of 24h", duration: "24h", wantQuery: "", wantTTL: 86400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeIssuerAPI()
			issuer := trstctlClusterIssuer("trstctl")
			if tc.cap > 0 {
				issuer["spec"].(map[string]any)["ttlSeconds"] = tc.cap
			}
			api.clusterIssuers = []map[string]any{issuer}
			request := certRequest("lifetime", "trstctl", "trstctl.com", false)
			request["spec"].(map[string]any)["request"] = csrRequestField(t)
			if tc.duration != nil {
				request["spec"].(map[string]any)["duration"] = tc.duration
			}
			api.certificateRequests = []map[string]any{approveCertRequest(request)}
			var calls []signerCall
			srv := httptest.NewServer(api.handler())
			defer srv.Close()
			controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), capturedSigner(&calls), "trstctl.com")
			if _, err := controller.Reconcile(context.Background(), "apps"); err != nil {
				t.Fatal(err)
			}
			if len(calls) != 1 || calls[0].query != tc.wantQuery || calls[0].ttl != tc.wantTTL {
				t.Fatalf("signer calls %+v; want one with query %q and ttl_seconds %v", calls, tc.wantQuery, tc.wantTTL)
			}
		})
	}
}

// The same rule holds for a Kubernetes CertificateSigningRequest.
func TestACertificateSigningRequestWithoutExpirationSecondsLetsTheProfileDecide(t *testing.T) {
	for _, tc := range []struct {
		name      string
		seconds   any
		wantQuery string
		wantTTL   float64
	}{
		{name: "none", wantQuery: "ttl_is_default=true", wantTTL: 86400},
		{name: "named", seconds: float64(7200), wantQuery: "", wantTTL: 7200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeIssuerAPI()
			api.clusterIssuers = []map[string]any{trstctlClusterIssuer("trstctl")}
			csr := kubernetesCSR("native-lifetime", "trstctl.com/trstctl", true)
			csr["spec"].(map[string]any)["request"] = csrDERRequestField(t)
			if tc.seconds != nil {
				csr["spec"].(map[string]any)["expirationSeconds"] = tc.seconds
			}
			api.kubernetesCSRs = []map[string]any{csr}
			var calls []signerCall
			srv := httptest.NewServer(api.handler())
			defer srv.Close()
			controller := testIssuerController(t, k8s.New(srv.URL, "tok", "apps", srv.Client()), capturedSigner(&calls), "trstctl.com")
			if _, err := controller.Reconcile(context.Background(), "apps"); err != nil {
				t.Fatal(err)
			}
			if len(calls) != 1 || calls[0].query != tc.wantQuery || calls[0].ttl != tc.wantTTL {
				t.Fatalf("signer calls %+v; want one with query %q and ttl_seconds %v", calls, tc.wantQuery, tc.wantTTL)
			}
		})
	}
}
