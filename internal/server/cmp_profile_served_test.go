// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/tenantnames"
)

func cmpDurableCounts(t *testing.T, h *servedHarness) [3]uint64 {
	t.Helper()
	head, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	counts := [3]uint64{head}
	err = h.store.SystemPool().QueryRow(t.Context(), `
		SELECT (SELECT count(*) FROM outbox WHERE tenant_id = $1),
		       (SELECT count(*) FROM idempotency_keys WHERE tenant_id = $1)`, h.tenant).Scan(&counts[1], &counts[2])
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func cmpProfileCheck(t *testing.T, h *servedHarness, token string, ready bool, name, hint string) {
	t.Helper()
	before := cmpDurableCounts(t, h)
	code, body := secretsReq(t, h, http.MethodPost, "/api/v1/protocols/cmp/qualification", token, nil)
	if after := cmpDurableCounts(t, h); before != after {
		t.Errorf("read changed event, outbox or idempotency counts: %v to %v", before, after)
	}
	var result api.CMPQualification
	if code != http.StatusOK || json.Unmarshal(body, &result) != nil || !result.EffectFree ||
		len(result.Checks) != 8 || len(result.PreviewSignerCalls)+len(result.PreviewExternalEffects)+len(result.PreviewWrites) != 0 {
		t.Fatalf("expected a read-only CMP qualification, got HTTP %d: %s", code, body)
	}
	for _, check := range result.Checks {
		if check.ID == "profile-policy" {
			if result.Ready != ready || check.Passed != ready || result.Profile != name ||
				!strings.Contains(check.Recovery, hint) {
				t.Errorf("expected ready=%t, profile=%q, guidance containing %q, got ready=%t profile=%q check=%+v", ready, name, hint, result.Ready, result.Profile, check)
			}
			return
		}
	}
	t.Fatal("missing CMP profile check")
}

func TestServedCMPQualificationTracksTenantProfiles(t *testing.T) {
	cert, _, _ := newSCEPClient(t, "cmp-device")
	h := newOperatingServedHarness(t, config.Protocols{
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, cert),
	})
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	cmpProfileCheck(t, h, reader, true, "default", "")
	storeServerTestProfile(t, h.store, h.tenant, "mobile", profile.CertificateProfile{Name: "mobile", AllowedProtocols: []string{"est"}})
	cmpProfileCheck(t, h, reader, false, "mobile", "permit CMP")
	storeServerTestProfile(t, h.store, h.tenant, "mobile", profile.CertificateProfile{Name: "mobile", AllowedProtocols: []string{"cmp"}})
	cmpProfileCheck(t, h, reader, true, "mobile", "")
	registerServedTenantID(t, h, "22222222-2222-4222-8222-222222222222", "second organization")
	cmpProfileCheck(t, h, reader, false, "mobile", "DNS namespace")
	storeServerTestProfile(t, h.store, h.tenant, "second", profile.CertificateProfile{Name: "second", AllowedProtocols: []string{"cmp"}})
	cmpProfileCheck(t, h, reader, false, "default", "ca.default_profile")
	if h.hasEvent(t, "certificate.recorded") {
		t.Fatal("a qualification issued a certificate")
	}
}

func TestServedCMPQualificationAndIssuanceEnforceExplicitProfile(t *testing.T) {
	cert, key, csr := newSCEPClient(t, "cmp-operator.devices.example.test")
	protocols := config.Protocols{
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, cert),
	}
	const name = "private-cmp-device-profile"
	h := newOperatingServedHarness(t, protocols, func(d *Deps) {
		d.DefaultProfile = name
		d.TenantDNSNamespaces = tenantnames.Grants{servedTestTenant: {"devices.example.test"}}
	})
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	mount := newCMPQualificationSource(h.srv, protocols, h.tenant)
	other := mount.read(t.Context(), "11111111-1111-4111-8111-123456789abc")
	if other.Served || other.Configured || other.TenantBound || other.ProfileReady || other.ProfileName == name || other.ClientTrustAnchorCount != 0 {
		t.Errorf("another tenant can see private CMP configuration: %+v", other)
	}
	const otherTenant = "22222222-2222-4222-8222-222222222222"
	registerServedTenantID(t, h, otherTenant, "unrelated CMP tenant")
	otherReader := seedScopedToken(t, h.store, otherTenant, "certs:read")
	code, body := secretsReq(t, h, http.MethodPost, "/api/v1/protocols/cmp/qualification", otherReader, nil)
	var blocked api.CMPQualification
	if code != http.StatusOK || json.Unmarshal(body, &blocked) != nil || blocked.Ready ||
		bytes.Contains(body, []byte(name)) || bytes.Contains(body, []byte(h.tenant)) || blocked.ClientTrustAnchorCount != 0 {
		t.Errorf("other tenant must receive an isolated blocked answer, got HTTP %d: %s", code, body)
	}
	cmpProfileCheck(t, h, reader, false, name, "active")
	exchange := func(txn, cause string) {
		t.Helper()
		req, err := crypto.BuildCMPRequest(csr, cert, key, []byte(txn), []byte("nonce-"+txn))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.ts.Client().Post(h.ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(req))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := readAllClose(resp)
		if cause == "" {
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("approved protocol policy failed: HTTP %d %s", resp.StatusCode, body)
			}
			leaf, err := crypto.ParseCMPResponse(body)
			if err != nil || crypto.VerifyLeafSignedByCA(leaf, caCertDER(t, h.caPEM)) != nil {
				t.Fatal("expected a verified CMP certificate")
			}
			return
		}
		if _, err := crypto.ParseCMPResponse(body); err == nil || resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("cmp: enrollment refused")) || h.hasEvent(t, "certificate.recorded") {
			t.Errorf("expected a generic refusal in a CMP error message and no certificate for %s, got HTTP %d", cause, resp.StatusCode)
		}
		cmpDiagnostic(t, h, reader, cause, "")
	}
	storeServerTestProfile(t, h.store, h.tenant, name, profile.CertificateProfile{Name: name, AllowedProtocols: []string{"est"}})
	cmpProfileCheck(t, h, reader, false, name, "permit CMP")
	exchange("cmp-not-permitted", "profile_refused")
	storeServerTestProfile(t, h.store, h.tenant, name, profile.CertificateProfile{Name: name, AllowedProtocols: []string{"cmp"}, RequiresApproval: true})
	cmpProfileCheck(t, h, reader, false, name, "approval")
	exchange("cmp-needs-approval", "cmp_approval_required")
	storeServerTestProfile(t, h.store, h.tenant, name, profile.CertificateProfile{Name: name, AllowedProtocols: []string{"cmp"}})
	cmpProfileCheck(t, h, reader, true, name, "")
	exchange("cmp-permitted", "")
}

func cmpDiagnostic(t *testing.T, h *servedHarness, token, cause, hint string) {
	t.Helper()
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/enrollment/diagnostics", token, nil)
	var list api.EnrollmentDiagnosticList
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil {
		t.Fatalf("read CMP diagnostics: HTTP %d", code)
	}
	for _, row := range list.Items {
		if row.Protocol == "cmp" && row.Cause == cause && row.Actionable && row.OperationRef != "" && strings.Contains(row.Remediation, hint) {
			return
		}
	}
	t.Errorf("no actionable %s diagnosis with guidance %q, got %+v", cause, hint, list.Items)
}
