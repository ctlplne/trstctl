// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLogoutResponseEnforcesDecodedBudgetBeforeValidation(t *testing.T) {
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(bytes.Repeat([]byte("x"), maxLogoutMessageBytes+1)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/auth/saml/slo?SAMLResponse="+
		url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes())), nil)
	provider := &ServiceProvider{slo: true}
	if err := provider.VerifyLogoutResponse(request, "request-id"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("decoded logout budget error = %v, want size refusal before validation", err)
	}
}

func TestLogoutResponseEnforcesEncodedBudgetBeforeInflation(t *testing.T) {
	data := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), maxLogoutMessageBytes+3))
	request := httptest.NewRequest("GET", "/auth/saml/slo?SAMLResponse="+url.QueryEscape(data), nil)
	provider := &ServiceProvider{slo: true}
	if err := provider.VerifyLogoutResponse(request, "request-id"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("encoded logout budget error = %v, want size refusal before inflation", err)
	}
}
