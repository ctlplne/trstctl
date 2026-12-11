// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedOperatorCanIdentifyMissingCertificatePermission(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "operator-with-inventory-role", "discovery:read")
	for _, language := range []string{"en-US", "es-ES"} {
		code, raw := servedMutationRequestWithHeaders(t, h, http.MethodGet, "/api/v1/certificates", reader, map[string]string{"Accept-Language": language}, nil)
		var denial struct {
			Code, Detail string
			Required     string `json:"required_permission"`
		}
		if code != http.StatusForbidden || json.Unmarshal(raw, &denial) != nil || denial.Code != "problem.auth.permission_required" || denial.Required != "certs:read" {
			t.Fatalf("%s operator could not identify the required permission, HTTP %d", language, code)
		}
		word := "administrator"
		if language == "es-ES" {
			word = "administrador"
		}
		if !strings.Contains(denial.Detail, word) {
			t.Fatalf("%s recovery instruction missing", language)
		}
	}
	authorized := seedScopedTokenSubject(t, h.store, h.tenant, "operator-with-certificate-read", "certs:read")
	if code, _ := doBearer(t, h.ts, http.MethodGet, "/api/v1/certificates", authorized, "", nil); code != http.StatusOK {
		t.Fatalf("authorized inventory reader HTTP %d", code)
	}
}
