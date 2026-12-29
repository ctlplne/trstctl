// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/profile"
)

// The same HTTP refusal protects the enrollment listener in each case.
// The authenticated operator must be able to choose the right repair.
func TestServedESTSeparatesProfileSelectionFromNameAndAccess(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{
		EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	issuer := seedScopedToken(t, h.store, h.tenant, "certs:issue")
	url := h.ts.URL + "/.well-known/est/simpleenroll"
	read := func() []api.EnrollmentDiagnostic {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/enrollment/diagnostics", reader, nil)
		var list api.EnrollmentDiagnosticList
		if status != http.StatusOK || json.Unmarshal(body, &list) != nil {
			t.Fatalf("list diagnostics: HTTP %d", status)
		}
		return list.Items
	}
	// This is the console's no-body connection check. Keep the challenge
	// and its audit evidence without inventing a rejected client certificate.
	probe := func() {
		t.Helper()
		resp, err := h.ts.Client().Post(url, "application/pkcs10", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = readAllClose(resp)
		if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer ") {
			t.Fatal("connection check must get the Bearer challenge")
		}
	}
	probe()
	if !h.hasEvent(t, "protocol.est.est-enroll") {
		t.Error("the connection check must remain in the audit log")
	}
	if got := read(); len(got) != 0 {
		t.Errorf("empty challenge created a device failure: %+v", got)
	}
	const host = "meter.devices.example.test"
	_, csr := estScopeCSR(t, host, []string{host})
	estEnroll(t, h.ts.Client(), url, "", csr, http.StatusUnauthorized)
	estEnroll(t, h.ts.Client(), url, "bad-key", csr, http.StatusUnauthorized)
	estEnroll(t, h.ts.Client(), url, reader, csr, http.StatusForbidden)
	estEnroll(t, h.ts.Client(), url, "different-bad-key", csr, http.StatusUnauthorized)
	storeServerTestProfile(t, h.store, h.tenant, "devices", profile.CertificateProfile{
		Name: "devices", AllowedProtocols: []string{"est"}, AllowedDNSSuffixes: []string{"devices.example.test"},
		MaxValidity: profile.Duration(4 * time.Hour),
	})
	_, outside := estScopeCSR(t, "outside.example.test", []string{"outside.example.test"})
	estEnroll(t, h.ts.Client(), url, issuer, outside, http.StatusForbidden)
	storeServerTestProfile(t, h.store, h.tenant, "other", profile.CertificateProfile{
		Name: "other", AllowedProtocols: []string{"est"}, MaxValidity: profile.Duration(12 * time.Hour),
	})
	estEnroll(t, h.ts.Client(), url, issuer, csr, http.StatusForbidden)
	probe()
	want := map[string]struct{ identity, action string }{
		"est_key_required":         {"principal:unauthorized", "certs:issue"},
		"est_key_rejected":         {"principal:unauthorized", "access key"},
		"est_scope_denied":         {"principal:unauthorized", "certs:issue"},
		"name_not_permitted":       {"dns:outside.example.test", "DNS suffixes"},
		"profile_binding_required": {"dns:" + host, "ca.default_profile"},
	}
	for _, d := range read() {
		w, ok := want[d.Cause]
		count := int64(1)
		if d.Cause == "est_key_rejected" {
			count = 2
		}
		if !ok || d.Count != count || d.IdentityRef != w.identity || !strings.Contains(d.Remediation, w.action) ||
			d.Protocol != "est" || d.OperationRef == "" || d.EndpointRef == "" || !d.Actionable ||
			strings.Contains(d.Summary+d.Remediation, "bad-key") {
			t.Errorf("unexpected diagnosis: %+v", d)
		}
		delete(want, d.Cause)
	}
	if len(want) != 0 {
		t.Errorf("missing distinct EST causes: %v", want)
	}
}
