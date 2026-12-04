// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type c0418Transport func(*http.Request) (*http.Response, error)

func (f c0418Transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// C0418: an artifact resolution reply larger than an inbound SAMLResponse is
// refused instead of buffered whole.
func TestC0418ArtifactResolutionReplyIsBounded(t *testing.T) {
	cfg := artifactConfig(artifactIdPMetadata(t, true))
	cfg.NewArtifactResolver = func(string) (*http.Client, error) {
		return &http.Client{Transport: c0418Transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{},
				Body: io.NopCloser(io.LimitReader(zeros{}, 64<<20))}, nil
		})}, nil
	}
	sp, err := NewServiceProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://app.example.test/auth/saml/acs?SAMLart=AAQAAA", nil)
	_, err = sp.VerifyResponse(req, []string{"request-1"})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("an oversized artifact reply = %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
