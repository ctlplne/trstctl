// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A misspelled transition field (csr_pem for subject_csr_pem) is refused with
// 400 naming it, before the Idempotency-Key is recorded, so the corrected
// request with the same key still runs (blind trial 5).
func TestServedTransitionRefusesAnUnknownFieldBeforeRecordingTheKey(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "field-author", "owners:write", "identities:write", "identities:read", "certs:issue", "certs:read")
	owner := servedCreateID(t, h, writer, "field-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "field-owner"})
	const subject = "field.example.test"
	identity := servedCreateID(t, h, writer, "field-identity", "/api/v1/identities", map[string]any{"name": subject, "kind": "x509", "owner_id": owner})
	csr := string(subjectCSR(t, subject))
	path := "/api/v1/identities/" + identity + "/transitions"
	const key = "field-issue"
	code, raw := secretsReqKey(t, h, http.MethodPost, path, writer, key, map[string]any{"to": "issued", "reason": "first certificate", "csr_pem": csr})
	if code != http.StatusBadRequest || !bytes.Contains(raw, []byte("csr_pem")) {
		t.Fatalf("misspelled field = %d %s, want 400 naming csr_pem", code, raw)
	}
	if code, raw := secretsReq(t, h, http.MethodPost, path+"/preview", writer, map[string]any{"to": "issued", "reason": "first certificate", "csr_pem": csr}); code != http.StatusBadRequest {
		t.Fatalf("preview with a misspelled field = %d %s, want 400", code, raw)
	}
	code, raw = secretsReqKey(t, h, http.MethodPost, path, writer, key, map[string]any{"to": "issued", "reason": "first certificate", "subject_csr_pem": csr})
	if code != http.StatusOK {
		t.Fatalf("corrected request with the same Idempotency-Key = %d %s, want 200", code, raw)
	}
}
