// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// reviewedErasure reviews one subject erasure and returns the request the
// erase route accepts: the same subject and reason with the review's
// fingerprint (C0116).
func reviewedErasure(t *testing.T, ts *httptest.Server, token string, body map[string]string) map[string]string {
	t.Helper()
	code, raw := doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures/preview", token, "", body)
	var review struct {
		RequestFingerprint string `json:"request_fingerprint"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &review) != nil || review.RequestFingerprint == "" {
		t.Fatalf("review subject erasure: status=%d body=%s", code, raw)
	}
	out := map[string]string{"reviewed_fingerprint": review.RequestFingerprint}
	for k, v := range body {
		out[k] = v
	}
	return out
}
