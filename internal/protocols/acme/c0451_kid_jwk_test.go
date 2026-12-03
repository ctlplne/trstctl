// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// C0451: a JWS whose protected header carries both kid and jwk is malformed
// (RFC 8555 section 6.2); it must be refused before any handler reads the
// unverified jwk member.
func TestC0451RejectsJWSWithBothKidAndJWK(t *testing.T) {
	s := New(nil, AcceptAll{})
	protected, _ := json.Marshal(map[string]any{
		"alg": "ES256", "kid": "https://ca.test/acme/acct/1",
		"jwk":   map[string]string{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
		"nonce": "n", "url": "https://ca.test/acme/new-account",
	})
	body, _ := json.Marshal(map[string]string{
		"protected": base64.RawURLEncoding.EncodeToString(protected),
		"payload":   "e30",
		"signature": base64.RawURLEncoding.EncodeToString([]byte("sig")),
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/acme/new-account", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/jose+json")
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "malformed") {
		t.Fatalf("kid+jwk JWS = %d %s, want 400 malformed", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "both jwk and kid") {
		t.Fatalf("rejection not from the kid+jwk guard: %s", rec.Body.String())
	}
}
