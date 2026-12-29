// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// A device that presents a client certificate the enrollment CA did not issue
// is refused in the handshake. The operator reads it in the enrollment
// failures, with step, cause and remedy.
func TestServedESTMTLSUnknownClientCertificateIsRecorded(t *testing.T) {
	s := newESTMTLSScope(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	stranger, key, csr := newSCEPClient(t, "stranger.est.test")
	leaf := s.present(t, stranger, key)
	if _, err := leaf.client.Post(s.base+"simplereenroll", "application/pkcs10", nil); err == nil {
		t.Fatal("a certificate the enrollment CA did not issue completed the handshake")
	}
	_ = csr
	reader := seedScopedToken(t, s.h.store, servedTestTenant, "certs:read")
	deadline := time.Now().Add(30 * time.Second)
	for {
		code, body := secretsReq(t, s.h, http.MethodGet, "/api/v1/enrollment/diagnostics", reader, nil)
		var list api.EnrollmentDiagnosticList
		if code != http.StatusOK || json.Unmarshal(body, &list) != nil {
			t.Fatalf("read diagnostics: HTTP %d", code)
		}
		for _, row := range list.Items {
			if row.Protocol == "est" && row.Step == "account" && row.Cause == "client_cert_rejected" &&
				row.Actionable && row.IdentityRef == "client-certificate:unknown_issuer" && row.Remediation != "" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the refused client certificate left no enrollment failure: %+v", list.Items)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// A flood of refused certificates writes a bounded number of records.
func TestHandshakeRefusalLimiterBoundsWhatARefusalWrites(t *testing.T) {
	now := time.Unix(1_000, 0)
	l := newHandshakeRefusalLimiter(func() time.Time { return now })
	allowed := 0
	for i := 0; i < 100; i++ {
		if l.allow("198.51.100.7") {
			allowed++
		}
	}
	if allowed != handshakeRefusalsPerSource {
		t.Fatalf("one source got %d records, want %d", allowed, handshakeRefusalsPerSource)
	}
	allowed = 0
	for i := 0; i < 1000; i++ {
		if l.allow(string(rune('A'+i%26)) + time.Duration(i).String()) {
			allowed++
		}
	}
	if allowed > handshakeRefusalsPerWindow {
		t.Fatalf("all sources got %d records in one window, want at most %d", allowed, handshakeRefusalsPerWindow)
	}
	now = now.Add(2 * handshakeRefusalWindow)
	if !l.allow("198.51.100.7") {
		t.Fatal("the limit did not reset after its window")
	}
}
