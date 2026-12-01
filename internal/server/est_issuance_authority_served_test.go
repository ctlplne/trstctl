// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

func TestServedESTRequiresIssuanceAuthority(t *testing.T) {
	h := newServedHarness(t, config.Protocols{
		EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	registerServedTenant(t, h, "EST issuance authority tenant")
	csr := newDeviceCSR(t, "authority-est.example.test")
	enroll := func(path, token string) int {
		t.Helper()
		body := base64.StdEncoding.EncodeToString(csr)
		req, err := http.NewRequest(http.MethodPost, h.ts.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/pkcs10")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = readAllClose(resp)
		return resp.StatusCode
	}
	requester := seedAPITokenWithScopes(t, h.store, h.tenant, []string{"certs:request"})
	for _, path := range []string{"/.well-known/est/simpleenroll", "/.well-known/est/simplereenroll"} {
		if got := enroll(path, requester); got != http.StatusForbidden {
			t.Fatalf("request authority enrollment at %s status=%d; want 403", path, got)
		}
	}
	if h.hasEvent(t, "certificate.recorded") {
		t.Fatal("certificate was recorded before issuance authority was established")
	}
	issuer := seedAPITokenWithScopes(t, h.store, h.tenant, []string{"certs:issue"})
	if got := enroll("/.well-known/est/simpleenroll", issuer); got != http.StatusOK {
		t.Fatalf("issuance authority enrollment status=%d; want 200", got)
	}
}

func TestServedESTAppliesIssuancePolicyAndApproval(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(*Deps)
		profile bool
	}{
		{name: "policy", prepare: func(d *Deps) {
			d.EnablePolicyGate = true
			d.PolicyModule = "package trstctl.policy\ndefault allow := false"
		}},
		{name: "ABAC", prepare: func(d *Deps) {
			d.EnableABAC = true
			d.ABACModule = "package trstctl.abac\ndefault deny := false\ndeny if { input.action == \"issue\" }"
		}},
		{name: "deployment approval", prepare: func(d *Deps) { d.RequireApproval = true }},
		{name: "profile approval", profile: true, prepare: func(d *Deps) { d.DefaultProfile = "est-reviewed" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newServedHarness(t, config.Protocols{
				EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
			}, tc.prepare)
			registerServedTenant(t, h, "EST policy tenant")
			if tc.profile {
				_, err := h.store.CreateProfileVersion(t.Context(), store.ProfileRecord{
					TenantID: h.tenant, Name: "est-reviewed", CreatedBy: "est-policy-fixture",
					Spec: json.RawMessage(`{"allowed_key_algorithms":["ECDSA"],"allowed_protocols":["est"],"max_validity":"24h","requires_approval":true}`),
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			token := seedAPITokenWithScopes(t, h.store, h.tenant, []string{"certs:issue"})
			csr := newDeviceCSR(t, "policy-est.example.test")
			body := base64.StdEncoding.EncodeToString(csr)
			req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/.well-known/est/simpleenroll", bytes.NewBufferString(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/pkcs10")
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := h.ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = readAllClose(resp)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("enrollment status=%d; want 403", resp.StatusCode)
			}
			if h.hasEvent(t, "certificate.recorded") {
				t.Fatal("certificate recorded without an issuance decision")
			}
			if tc.name == "ABAC" && !h.hasEvent(t, "policy.abac.decision") {
				t.Fatal("ABAC decision was not recorded")
			}
		})
	}
}

func TestESTProfileApprovalCheckedAtSigningProfileRead(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	for _, upstream := range []string{"", "configured-upstream"} {
		name := "est-signing-profile"
		if upstream != "" {
			name += "-upstream"
		}
		storeServerTestProfile(t, h.store, h.tenant, name, profile.CertificateProfile{
			Name: name, RequiresApproval: true, UpstreamExternalCA: upstream,
		})
		info, err := crypto.InspectCSR(newDeviceCSR(t, "approval-est.example.test"))
		if err != nil {
			t.Fatal(err)
		}
		issuer := &protocolIssuer{store: h.store, log: h.log}
		if _, _, err := issuer.enforceProfile(t.Context(), h.tenant, "est", name, info,
			[]string{"approval-est.example.test"}, time.Hour); err == nil || !strings.Contains(err.Error(), "exact approval intent") {
			t.Fatalf("EST signing profile approval decision for %q = %v", name, err)
		}
	}
}
