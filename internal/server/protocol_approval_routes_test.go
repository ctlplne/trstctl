// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/profile"
)

// A transport challenge authorizes a device or DNS name. It cannot approve
// one certificate. Recheck the selected policy even if the issuer route is
// unchanged since the request was accepted.
func TestProtocolSigningRequiresApprovalOnEveryRoute(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	issuer := &protocolIssuer{store: h.store, log: h.log}
	const host = "approval-device.example.test"
	info, err := crypto.InspectCSR(newDeviceCSR(t, host))
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"est", "cmp", "scep", "acme"} {
		for _, route := range []enrollmentRoute{{}, {external: "configured-upstream"}, {managed: "55555555-5555-4555-8555-555555555555"}} {
			name := "review-" + protocol
			if route.external != "" {
				name += "-external"
			}
			if route.managed != "" {
				name += "-managed"
			}
			t.Run(name, func(t *testing.T) {
				spec := profile.CertificateProfile{
					Name: name, AllowedProtocols: []string{protocol},
					UpstreamExternalCA: route.external, ManagedCAID: route.managed,
				}
				storeServerTestProfile(t, h.store, h.tenant, name, spec)
				check := func() error {
					_, _, err := issuer.enforceRoutedProfile(t.Context(), h.tenant, protocol, name, info, []string{host}, time.Hour, &route)
					return err
				}
				if err := check(); err != nil {
					t.Fatalf("otherwise permitted profile refused: %v", err)
				}
				spec.RequiresApproval = true
				storeServerTestProfile(t, h.store, h.tenant, name, spec)
				if err := check(); !errors.Is(err, profile.ErrApprovalRequired) {
					t.Fatalf("signing decision without human approval = %v", err)
				}
			})
		}
	}
}

// The account and device authenticate successfully. The issuer still has to
// refuse the request before any certificate is recorded.
func TestServedProtocolApprovalRequired(t *testing.T) {
	const rule = "operator-reviewed"
	t.Run("acme", func(t *testing.T) {
		hmacKey := bytes.Repeat([]byte{0x45}, 32)
		h := newOperatingServedHarness(t, config.Protocols{
			ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
			ACMEEAB: config.ACMEExternalAccountBinding{Required: true, Keys: []config.ACMEExternalAccountBindingKey{
				{KeyID: "device", HMACKey: hmacKey, Profile: rule},
			}},
		}, func(d *Deps) { d.DefaultProfile = rule })
		storeServerTestProfile(t, h.store, h.tenant, rule, profile.CertificateProfile{
			Name: rule, ACMEAuthMode: profile.ACMEAuthModeTrustAuthenticated,
			MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{"acme"}, RequiresApproval: true,
		})
		token := seedScopedToken(t, h.store, h.tenant, string(authz.IssuersRead))
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/acme/operator-plan", token, nil)
		var plan api.ACMEOperatorPlan
		if code != http.StatusOK || json.Unmarshal(body, &plan) != nil || plan.Ready || plan.IssuingProfileReady ||
			plan.IssuingProfile != rule || !strings.Contains(strings.Join(plan.Blockers, " "), "approval") || len(plan.RecoverySteps) == 0 {
			t.Errorf("the operator needs an approval blocker and recovery steps, got HTTP %d", code)
		}
		account, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(account.Destroy)
		driver, err := acmekey.NewDriverWithDigestSigner(h.ts.URL+"/directory", nil, h.ts.Client(), account)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(driver.Destroy)
		const host = "review.example.test"
		subject, err := crypto.GenerateHostSubjectKey(host, []string{host})
		if err != nil {
			t.Fatal(err)
		}
		defer subject.Destroy()
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		_, err = driver.WithExternalAccountBinding("device", hmacKey).WithProfile(rule).IssueChain(ctx,
			acmekey.OrderRequest{TenantID: h.tenant, DNSNames: []string{host}, CSR: subject.CSRDER})
		if err == nil || !strings.Contains(err.Error(), "unauthorized") || !strings.Contains(err.Error(), "approval") ||
			strings.Contains(err.Error(), "serverInternal") || h.hasEvent(t, "certificate.recorded") {
			t.Fatal("ACME must refuse issuance with a non-retryable approval error and no certificate")
		}
		assertProtocolApprovalDiagnostic(t, h, "acme")
	})
	t.Run("scep", func(t *testing.T) {
		const device = "device-review-1"
		intune, challenge := servedSCEPIntuneChallenge(t, device)
		h := newOperatingServedHarness(t, config.Protocols{
			SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}, SCEPIntuneChallenge: intune,
		}, func(d *Deps) { d.DefaultProfile = rule })
		storeServerTestProfile(t, h.store, h.tenant, rule, profile.CertificateProfile{
			Name: rule, AllowedProtocols: []string{"scep"}, RequiresApproval: true,
		})
		res, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
		if err != nil {
			t.Fatal(err)
		}
		chain, err := readAllClose(res)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatal("SCEP trust chain unavailable")
		}
		cert, key, csr := newSCEPClientWithChallenge(t, device, challenge)
		request, err := crypto.BuildSCEPRequest(csr, cert, key, scepRARecipient(t, chain), "review-scep-1")
		if err != nil {
			t.Fatal(err)
		}
		res, err = h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(request))
		if err != nil {
			t.Fatal(err)
		}
		body, err := readAllClose(res)
		if err != nil || res.StatusCode != http.StatusForbidden || string(body) != "scep: enrollment refused\n" || h.hasEvent(t, "certificate.recorded") {
			t.Fatalf("SCEP must refuse without a certificate or private details, got HTTP %d", res.StatusCode)
		}
		assertProtocolApprovalDiagnostic(t, h, "scep")
	})
}

func assertProtocolApprovalDiagnostic(t *testing.T, h *servedHarness, protocol string) {
	t.Helper()
	token := seedScopedToken(t, h.store, h.tenant, "certs:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/enrollment/diagnostics", token, nil)
	var list api.EnrollmentDiagnosticList
	if status != http.StatusOK || json.Unmarshal(body, &list) != nil {
		t.Fatalf("diagnostics returned HTTP %d", status)
	}
	for _, entry := range list.Items {
		if string(entry.Protocol) == protocol && entry.Cause == "approval_required" && entry.Actionable &&
			entry.OperationRef != "" && strings.Contains(entry.Remediation, "approval") {
			return
		}
	}
	t.Fatalf("no actionable approval refusal for %s", protocol)
}
