// SPDX-License-Identifier: BUSL-1.1

package k8s_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/k8s"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestHTTPSignerRejectsMalformedSuccessResponses(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{name: "malformed-json", body: "{", want: "decode signer response"},
		{name: "empty-json", body: `{}`, want: "missing certificate"},
		{name: "empty-certificate", body: `{"certificate":"  \n"}`, want: "missing certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := k8s.NewHTTPSigner("https://trstctl.example/sign", httpClientReturning(http.StatusOK, tc.body))
			_, err := signer.Sign(context.Background(), []byte("csr-der"), time.Hour)
			if err == nil {
				t.Fatal("Sign succeeded on a malformed successful response")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q missing %q", err, tc.want)
			}
		})
	}
}

func TestHTTPSignerPostsServedIssuanceCSRAndAcceptsCertificatePEM(t *testing.T) {
	httpClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if got := req.Header.Get("Authorization"); got != "Bearer trst-token" {
			t.Fatalf("Authorization = %q, want bearer token header", got)
		}
		if got := req.Header.Get("Idempotency-Key"); !strings.HasPrefix(got, "k8s-cert-manager-") {
			t.Fatalf("Idempotency-Key = %q, want stable cert-manager key", got)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		if len(body) != 2 {
			t.Fatalf("request = %v; the control plane refuses fields other than csr_pem, ttl_seconds and usages", body)
		}
		if !strings.Contains(body["csr_pem"].(string), "BEGIN CERTIFICATE REQUEST") {
			t.Fatalf("request csr_pem = %q, want a PEM CSR for served issuance routes", body["csr_pem"])
		}
		if body["ttl_seconds"] != float64(7200) {
			t.Fatalf("request ttl_seconds = %v, want 7200", body["ttl_seconds"])
		}
		return &http.Response{
			StatusCode: http.StatusCreated,
			Body:       io.NopCloser(strings.NewReader(`{"certificate_pem":"-----BEGIN CERTIFICATE-----\nserved\n-----END CERTIFICATE-----\n"}`)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	})}
	signer := k8s.NewHTTPSigner("https://trstctl.example/api/v1/ca/authorities/root/issue", httpClient, k8s.WithBearerToken([]byte("trst-token")))
	cert, err := signer.Sign(context.Background(), []byte("csr-der"), 2*time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !strings.Contains(string(cert), "BEGIN CERTIFICATE") {
		t.Fatalf("certificate = %q, want served certificate_pem response", cert)
	}
}

func TestHTTPSignerLifetimeIsRequiredAndPartOfIdempotency(t *testing.T) {
	var keys []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		keys = append(keys, req.Header.Get("Idempotency-Key"))
		return &http.Response{StatusCode: http.StatusCreated,
			Body:   io.NopCloser(strings.NewReader(`{"certificate_pem":"issued"}`)),
			Header: make(http.Header), Request: req}, nil
	})}
	signer := k8s.NewHTTPSigner("https://trstctl.example/api/v1/ca/authorities/root/issue", client)
	for _, ttl := range []time.Duration{time.Hour, time.Hour, 2 * time.Hour} {
		if _, err := signer.Sign(context.Background(), []byte("same-csr"), ttl); err != nil {
			t.Fatal(err)
		}
	}
	otherAuthority := k8s.NewHTTPSigner("https://trstctl.example/api/v1/ca/authorities/other/issue", client)
	if _, err := otherAuthority.Sign(context.Background(), []byte("same-csr"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 4 || keys[0] != keys[1] || keys[0] == keys[2] || keys[0] == keys[3] {
		t.Fatalf("idempotency keys did not bind authority, CSR, and lifetime: %v", keys)
	}
	for _, ttl := range []time.Duration{0, -time.Second, time.Millisecond} {
		if _, err := signer.Sign(context.Background(), []byte("same-csr"), ttl); err == nil {
			t.Fatalf("accepted invalid lifetime %s", ttl)
		}
	}
	if len(keys) != 4 {
		t.Fatalf("invalid lifetime reached the issuance endpoint: %d requests", len(keys))
	}
}

func TestHTTPSignerRejectsReadErrors(t *testing.T) {
	signer := k8s.NewHTTPSigner("https://trstctl.example/sign", &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       readErrorCloser{err: errors.New("body truncated")},
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	})
	_, err := signer.Sign(context.Background(), []byte("csr-der"), time.Hour)
	if err == nil {
		t.Fatal("Sign succeeded when reading the response body failed")
	}
	if !strings.Contains(err.Error(), "read signer response") || !strings.Contains(err.Error(), "body truncated") {
		t.Fatalf("error %q did not surface the read failure", err)
	}
}

func TestHTTPSignerNon2xxIncludesBoundedResponseContext(t *testing.T) {
	body := strings.Repeat("x", 600) + "tail"
	signer := k8s.NewHTTPSigner("https://trstctl.example/sign", httpClientReturning(http.StatusBadGateway, body))
	_, err := signer.Sign(context.Background(), []byte("csr-der"), time.Hour)
	if err == nil {
		t.Fatal("Sign succeeded on a non-2xx signer response")
	}
	if !strings.Contains(err.Error(), "status 502") || !strings.Contains(err.Error(), "(truncated)") {
		t.Fatalf("error %q should include status and bounded response context", err)
	}
	if strings.Contains(err.Error(), "tail") {
		t.Fatalf("error %q included unbounded response tail", err)
	}
}

func httpClientReturning(status int, body string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	})}
}

type readErrorCloser struct {
	err error
}

func (r readErrorCloser) Read([]byte) (int, error) { return 0, r.err }
func (r readErrorCloser) Close() error             { return nil }

// The controller runs for months and its API token for 90 days. A new token in the mounted
// Secret takes effect at once, and the control plane's word that one ends is passed on.
func TestHTTPSignerFollowsItsTokenFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	write := func(token string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	end := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	var sent []string
	httpClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		sent = append(sent, req.Header.Get("Authorization"))
		header := make(http.Header)
		if req.Header.Get("Authorization") == "Bearer first" {
			header.Set("Trstctl-Token-Expires", end.Format(time.RFC3339))
		}
		return &http.Response{StatusCode: http.StatusCreated, Header: header, Request: req,
			Body: io.NopCloser(strings.NewReader(`{"certificate_pem":"-----BEGIN CERTIFICATE-----\nserved\n-----END CERTIFICATE-----\n"}`))}, nil
	})}
	var ends []time.Time
	signer := k8s.NewHTTPSigner("https://trstctl.example/issue", httpClient, k8s.WithBearerTokenFile(file), k8s.WithTokenEnd(func(at time.Time) { ends = append(ends, at) }))
	sign := func() error {
		_, err := signer.Sign(t.Context(), []byte("csr-der"), time.Hour)
		return err
	}
	for _, token := range []string{"first", "second"} {
		write(token)
		if err := sign(); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 2 || sent[0] != "Bearer first" || sent[1] != "Bearer second" {
		t.Errorf("the requests carried %q, want each token as it was in the file", sent)
	}
	if len(ends) != 1 || !ends[0].Equal(end) {
		t.Errorf("reported ends %v, want only the first token's, %s", ends, end)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := sign(); err == nil || len(sent) != 2 {
		t.Errorf("without its token file the signer sent a request: %v", err)
	}
}
