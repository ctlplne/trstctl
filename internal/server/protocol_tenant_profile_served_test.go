// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/profile"
)

// An operator creates the tenant's only certificate profile after startup.
// Inspect the issued certificate itself, including the backdated interval.
func TestServedESTUsesSoleActiveTenantProfile(t *testing.T) {
	h := newServedHarness(t, config.Protocols{
		EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	registerServedTenant(t, h, "Tenant profile enrollment")
	editor := seedScopedToken(t, h.store, h.tenant, "profiles:read", "profiles:write")
	status, _ := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", editor, map[string]any{
		"name": "lab-devices", "spec": map[string]any{
			"allowed_protocols": []string{"est"}, "allowed_dns_suffixes": []string{"devices.example.test"},
			"max_validity": "8h", "allowed_key_algorithms": []string{"ECDSA"},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create device profile: HTTP %d", status)
	}
	issuer := seedScopedToken(t, h.store, h.tenant, "certs:issue")
	for _, op := range []string{"simpleenroll", "simplereenroll"} {
		t.Run(op, func(t *testing.T) {
			name := "sensor.devices.example.test"
			csr := newDeviceCSR(t, name)
			url := h.ts.URL + "/.well-known/est/" + op
			der := estEnroll(t, h.ts.Client(), url, issuer, csr, http.StatusOK)
			if err := crypto.VerifyLeafSignedByCA(der, caCertDER(t, h.caPEM)); err != nil {
				t.Fatal(err)
			}
			info, err := certinfo.Inspect(der)
			if err != nil || info.CommonName != name {
				t.Fatalf("expected requested device certificate, inspection error %v", err)
			}
			if validity := info.NotAfter.Sub(info.NotBefore); validity != 8*time.Hour {
				t.Fatalf("signed device certificate validity %s, tenant profile permits 8h", validity)
			}
			t.Logf("verified platform issuer, subject and signed validity %s", info.NotAfter.Sub(info.NotBefore))
			if replay := estEnroll(t, h.ts.Client(), url, issuer, csr, http.StatusOK); !bytes.Equal(replay, der) {
				t.Fatal("repeated enrollment returned a different certificate")
			}
		})
	}
	// A second version of the same profile is still one active choice.
	storeServerTestProfile(t, h.store, h.tenant, "lab-devices", profile.CertificateProfile{
		Name: "lab-devices", AllowedProtocols: []string{"est"}, AllowedDNSSuffixes: []string{"devices.example.test"},
		MaxValidity: profile.Duration(4 * time.Hour),
	})
	url := h.ts.URL + "/.well-known/est/simpleenroll"
	der := estEnroll(t, h.ts.Client(), url, issuer, newDeviceCSR(t, "updated.devices.example.test"), http.StatusOK)
	info, err := certinfo.Inspect(der)
	if err != nil || info.NotAfter.Sub(info.NotBefore) != 4*time.Hour {
		t.Fatalf("new enrollment must use the current revision, signed validity %s, error %v", info.NotAfter.Sub(info.NotBefore), err)
	}
	// A new operator-created profile must not silently change the decision
	// by sorting first. A fresh enrollment needs an explicit binding.
	storeServerTestProfile(t, h.store, h.tenant, "another", profile.CertificateProfile{
		Name: "another", AllowedProtocols: []string{"est"}, MaxValidity: profile.Duration(12 * time.Hour),
	})
	estEnroll(t, h.ts.Client(), url, issuer,
		newDeviceCSR(t, "meter.devices.example.test"), http.StatusForbidden)
}

func TestTenantEnrollmentProfileRequiresExplicitIssuerAndHonorsBindings(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	issuer := h.srv.newProtocolIssuer()
	storeServerTestProfile(t, h.store, h.tenant, "outsourced", profile.CertificateProfile{
		Name: "outsourced", UpstreamExternalCA: "enterprise-ca", AllowedProtocols: []string{"est"},
	})
	csr := newDeviceCSR(t, "profile.devices.example.test")
	if _, err := issuer.IssueProtocolLeaf(t.Context(), h.tenant, "est", "unbound", csr, 24*time.Hour); !errors.Is(err, errProtocolProfileBinding) {
		t.Fatalf("unbound external issuer requires an explicit choice, got %v", err)
	}
	storeServerTestProfile(t, h.store, h.tenant, "bound", profile.CertificateProfile{
		Name: "bound", MaxValidity: profile.Duration(6 * time.Hour), AllowedProtocols: []string{"est"},
	})
	issuer.defaultProfile = "bound"
	leaf, err := issuer.IssueProtocolLeaf(t.Context(), h.tenant, "est", "bound", csr, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil || info.NotAfter.Sub(info.NotBefore) != 6*time.Hour {
		t.Fatalf("explicit deployment profile signed validity %s, inspection error %v", info.NotAfter.Sub(info.NotBefore), err)
	}
}

func TestTenantEnrollmentProfileAppliesToSharedProtocolSigner(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	storeServerTestProfile(t, h.store, h.tenant, "devices", profile.CertificateProfile{
		Name: "devices", AllowedProtocols: []string{"est", "scep", "cmp", "acme"},
		AllowedDNSSuffixes: []string{"devices.example.test"}, MaxValidity: profile.Duration(8 * time.Hour),
	})
	issuer := h.srv.newProtocolIssuer()
	for _, protocol := range []string{"est", "cmp", "scep", "acme"} {
		t.Run(protocol, func(t *testing.T) {
			csr := newDeviceCSR(t, protocol+".devices.example.test")
			leaf, err := issuer.IssueProtocolLeaf(t.Context(), h.tenant, protocol, "lab-device-"+protocol, csr, 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			info, err := certinfo.Inspect(leaf)
			if err != nil || info.NotAfter.Sub(info.NotBefore) != 8*time.Hour {
				t.Fatalf("signed validity = %s, want tenant maximum 8h, error %v", info.NotAfter.Sub(info.NotBefore), err)
			}
			if err := crypto.VerifyLeafSignedByCA(leaf, caCertDER(t, h.caPEM)); err != nil {
				t.Fatal(err)
			}
			other := newDeviceCSR(t, protocol+".other.example.test")
			_, err = issuer.IssueProtocolLeaf(t.Context(), h.tenant, protocol, "other-device-"+protocol, other, 24*time.Hour)
			if err == nil || !strings.Contains(err.Error(), "does not permit DNS SAN") {
				t.Fatalf("unexpected tenant name policy result: %v", err)
			}
		})
	}
}

func TestServedACMEPlanShowsTenantProfileSelection(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{
		ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read")
	getPlan := func() api.ACMEOperatorPlan {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/acme/operator-plan", token, nil)
		var plan api.ACMEOperatorPlan
		if status != http.StatusOK || json.Unmarshal(body, &plan) != nil {
			t.Fatalf("read ACME operator plan: HTTP %d", status)
		}
		return plan
	}
	if plan := getPlan(); !plan.Ready || !plan.IssuingProfileReady || plan.IssuingProfile != "" {
		t.Fatal("empty tenant must report the built-in platform policy")
	}
	for i, name := range []string{"workloads", "websites"} {
		storeServerTestProfile(t, h.store, h.tenant, name, profile.CertificateProfile{
			Name: name, MaxValidity: profile.Duration(8 * time.Hour), AllowedProtocols: []string{"acme"},
		})
		plan := getPlan()
		if i == 0 {
			if !plan.Ready || !plan.IssuingProfileReady || plan.IssuingProfile != name {
				t.Fatalf("only active ACME profile = %q, ready = %t, want %q", plan.IssuingProfile, plan.Ready, name)
			}
			continue
		}
		if plan.Ready || plan.IssuingProfileReady || plan.IssuingProfile != "" ||
			!strings.Contains(strings.Join(plan.RecoverySteps, " "), "ca.default_profile") {
			t.Fatal("ambiguous profile selection must explain how to bind the intended profile")
		}
	}
}
