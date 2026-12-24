// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/protocols/cmp"
)

func newEnrollmentHierarchy(t *testing.T, h *servedHarness, usages ...string) (servedCAAuthority, servedCAAuthority) {
	t.Helper()
	if len(usages) == 0 {
		usages = []string{"serverAuth"}
	}
	ctx := t.Context()
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "ca-enroll-operator", []string{"issuers:write", "issuers:read", "certs:issue", "identities:write"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "ca-enroll-approver", []string{"issuers:write", "issuers:read", "certs:issue"})

	rootSpec := map[string]any{
		"common_name": "Device root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"devices.example.test"}, "extended_key_usages": usages,
		"signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "enroll-root-ceremony")
	approveCACeremony(t, h, approver, rootCeremony.ID, 1, "enroll-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "enroll-root-create")
	interSpec := map[string]any{
		"common_name": "Device issuing intermediate", "ttl_seconds": int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"devices.example.test"}, "extended_key_usages": usages,
		"signature_algorithm": "ecdsa-p256",
	}

	interCeremony := createCACeremony(t, h, operator, "create_intermediate", root.ID, interSpec, 1, "enroll-inter-ceremony")
	approveCACeremony(t, h, approver, interCeremony.ID, 1, "enroll-inter-approval")
	inter := createIntermediateCA(t, h, operator, interCeremony.ID, root.ID, interSpec, "enroll-inter-create")

	return root, inter
}

// An active issuer edit must stay pending until another operator approves
// the exact proposal. Confirm both versions, including the selected issuer.
func changeEnrollmentIssuer(t *testing.T, h *servedHarness, editor, name string, version int, previous, selected string, spec map[string]any) {
	t.Helper()
	check := func(want int, id string) {
		t.Helper()
		active, err := h.store.GetActiveProfile(t.Context(), h.tenant, name)
		if err != nil || active.Version != want {
			t.Fatalf("profile %s active version %d, want %d: %v", name, active.Version, want, err)
		}
		var rule struct {
			Managed string `json:"managed_ca_id"`
		}
		if err := json.Unmarshal(active.Spec, &rule); err != nil || rule.Managed != id {
			t.Fatalf("unexpected issuer in %s version %d: %v", name, want, err)
		}
	}
	status, proposal := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", editor, map[string]any{"name": name, "spec": spec})
	if version == 1 {
		if status != http.StatusCreated {
			t.Fatalf("create enrollment profile: %d", status)
		}
	} else {
		if status != http.StatusAccepted {
			t.Fatalf("issuer edit must wait for independent approval: %d", status)
		}
		check(version-1, previous)
		reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "issuer-reviewer", "profiles:write", "profiles:read", "issuers:read", "issuers:write")
		approveServedProfileChange(t, h, reviewer, proposal)
	}
	check(version, selected)
}

func TestServedESTExplicitManagedIssuer(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}, func(d *Deps) { d.DefaultProfile = "tenant-devices" })
	root, inter := newEnrollmentHierarchy(t, h)
	editor := seedScopedToken(t, h.store, h.tenant, "profiles:write", "profiles:read", "issuers:read", "issuers:write")
	device := seedScopedToken(t, h.store, h.tenant, "certs:issue")
	create := func(name, field string) int {
		status, _ := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", editor, map[string]any{
			"name": name, "spec": map[string]any{"allowed_protocols": []string{"est"}, "allowed_dns_suffixes": []string{"devices.example.test"}, "max_validity": "8h", "allowed_ekus": []string{"serverAuth"}, field: inter.ID},
		})
		return status
	}
	if status := create("lab-external", "upstream_external_ca"); status != http.StatusUnprocessableEntity {
		t.Fatalf("managed CA in external registry field = %d", status)
	}
	admin := editor
	editor = seedScopedToken(t, h.store, h.tenant, "profiles:write", "profiles:read")
	if status := create("unauthorized-devices", "managed_ca_id"); status != http.StatusForbidden {
		t.Fatalf("profile editor without issuer authorization = %d", status)
	}
	editor = admin
	if status := create("tenant-devices", "managed_ca_id"); status != http.StatusCreated {
		t.Fatalf("choose tenant intermediate for EST: HTTP %d", status)
	}
	ca := caCertDER(t, []byte(inter.CertificatePEM))
	response, err := h.ts.Client().Get(h.ts.URL + "/.well-known/est/cacerts")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := readAllClose(response)
	bundle, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(body)))
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("CA trust response = %d, %v", response.StatusCode, err)
	}
	issuers, err := crypto.CertsFromPKCS7(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var matchedIssuer, matchedRoot bool
	for _, der := range issuers {
		if bytes.Equal(der, caCertDER(t, h.caPEM)) {
			t.Fatal("trust bundle included unrelated platform CA")
		}
		matchedIssuer = matchedIssuer || bytes.Equal(der, ca)
		matchedRoot = matchedRoot || bytes.Equal(der, caCertDER(t, []byte(root.CertificatePEM)))
	}
	if !matchedIssuer || !matchedRoot {
		t.Errorf("trust bundle omitted a certificate, issuer=%t root=%t", matchedIssuer, matchedRoot)
	}
	var first []byte
	for _, op := range []string{"simpleenroll", "simplereenroll"} {
		t.Run(op, func(t *testing.T) {
			name := "sensor.devices.example.test"
			csr := newDeviceCSR(t, name)
			url := h.ts.URL + "/.well-known/est/" + op
			der := estEnroll(t, h.ts.Client(), url, device, csr, http.StatusOK)
			if op == "simpleenroll" {
				first = der
			}
			if err := crypto.VerifyLeafSignedByCA(der, ca); err != nil {
				t.Fatalf("enrollment did not use selected issuer: %v; served by platform=%t", err, crypto.VerifyLeafSignedByCA(der, caCertDER(t, h.caPEM)) == nil)
			}
			info, err := certinfo.Inspect(der)
			if err != nil || info.CommonName != name || info.NotAfter.Sub(info.NotBefore) != 8*time.Hour {
				t.Fatalf("device profile did not apply: validity %s, error %v", info.NotAfter.Sub(info.NotBefore), err)
			}
			if got := estEnroll(t, h.ts.Client(), url, device, csr, http.StatusOK); !bytes.Equal(got, der) {
				t.Fatal("repeated enrollment changed certificate")
			}
		})
	}

	if len(first) == 0 {
		t.Fatal("missing original issued leaf")
	}
	// An operator has since activated a platform profile. Revocation still
	// belongs to the original private CA, even with a different selection.
	changeEnrollmentIssuer(t, h, editor, "tenant-devices", 2, inter.ID, "", map[string]any{"allowed_protocols": []string{"est"}, "max_validity": "8h"})
	limited := seedScopedToken(t, h.store, h.tenant, "profiles:read", "profiles:write")
	restore := map[string]any{"expected_active_version": 2, "reason": "Restore the prior private issuer for managed devices"}
	if code, _ := secretsReq(t, h, http.MethodPost, "/api/v1/profiles/tenant-devices/versions/1/restore", limited, restore); code != http.StatusForbidden {
		t.Fatalf("profile editor without issuer authorization restored the managed selection: %d", code)
	}
	info, err := certinfo.Inspect(first)
	if err != nil {
		t.Fatal(err)
	}
	row, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, info.SHA256Fingerprint)
	if err != nil || row.EnrollmentProtocol != "est" {
		t.Fatalf("ledger row protocol = %s, %v", row.EnrollmentProtocol, err)
	}
	if authority, err := h.srv.certificateRevocationAuthority(ctx, row); err != nil || authority != inter.ID {
		t.Errorf("revocation lost original managed authority: id=%q error=%v", authority, err)
	}
	signer := h.srv.newProtocolIssuer()
	if err := signer.RevokeProtocolLeaf(ctx, h.tenant, "est", info.SHA256Fingerprint, info.SerialNumber, 1, first); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatalf("publish: %v", err)
	}
	resp, err := h.ts.Client().Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + inter.ID)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := readAllClose(resp)
	crl, err := crypto.ParseCRL(list, ca)
	if err != nil || resp.StatusCode != http.StatusOK || !protoContains(crl.RevokedSerials, info.SerialNumber) {
		t.Fatalf("managed list status=%d, serial present=%v error=%v", resp.StatusCode, protoContains(crl.RevokedSerials, info.SerialNumber), err)
	}
	if _, found, err := h.store.LookupIssuedCert(ctx, h.tenant, IssuingCAID(), info.SerialNumber); err != nil || found {
		t.Fatalf("managed serial appeared on platform ledger: found=%t error=%v", found, err)
	}
}

// Exercise both deployed protocols over their HTTP mounts. The registration
// authority protects the protocol exchange. Only the selected CA signs leaves.
func TestServedSCEPAndCMPManagedEnrollment(t *testing.T) {
	const device = "sensor.devices.example.test"
	challengeSigner, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(challengeSigner.Destroy)
	anchor, err := crypto.SelfSignedCACert(challengeSigner, "Device enrollment authority", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.SCEPIntuneChallenge{TrustAnchorsDER: [][]byte{anchor}}
	challenge := func(nonce string, dns ...string) string {
		now := time.Now().UTC()
		return signedServedIntuneChallenge(t, challengeSigner, map[string]any{
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": nonce, "device_name": device, "san_dns": dns,
		})
	}
	cmpClient, cmpKey, cmpCSR := newSCEPClient(t, "client.devices.example.test")
	h := newOperatingServedHarness(t, config.Protocols{
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}, SCEPIntuneChallenge: cfg,
		CMP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}, CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, cmpClient),
	}, func(d *Deps) { d.DefaultProfile = "managed-devices" })
	_, inter := newEnrollmentHierarchy(t, h)
	ca := caCertDER(t, []byte(inter.CertificatePEM))
	admin := seedScopedToken(t, h.store, h.tenant, "profiles:read", "profiles:write", "issuers:read", "issuers:write")
	code, _ := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", admin, map[string]any{
		"name": "managed-devices", "spec": map[string]any{"allowed_protocols": []string{"scep", "cmp"}, "managed_ca_id": inter.ID,
			"max_validity": "8h", "allowed_dns_suffixes": []string{"devices.example.test"}, "allowed_ekus": []string{"serverAuth"}},
	})
	if code != http.StatusCreated {
		t.Fatalf("profile status = %d", code)
	}
	verify := func(t *testing.T, der []byte) {
		t.Helper()
		if err := crypto.VerifyLeafSignedByCA(der, ca); err != nil {
			t.Fatalf("wrong device issuer: %v", err)
		}
		info, err := certinfo.Inspect(der)
		if err != nil || info.NotAfter.Sub(info.NotBefore) != 8*time.Hour {
			t.Fatalf("device validity %s, error %v", info.NotAfter.Sub(info.NotBefore), err)
		}
		assertServedRequesterCustody(t, h, der)
	}
	t.Run("scep", func(t *testing.T) {
		res, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
		if err != nil {
			t.Fatal(err)
		}
		bundle, _ := readAllClose(res)
		chain, err := crypto.CertsFromPKCS7(bundle)
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, issuer := range chain {
			found = found || bytes.Equal(issuer, ca)
		}
		if !found {
			t.Error("SCEP client trust response lacks selected issuer")
		}
		cert, key, csr := newSCEPClientWithChallenge(t, device, challenge("first-device-request"))
		req, err := crypto.BuildSCEPRequest(csr, cert, key, scepRARecipient(t, bundle), "managed-scep-1")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(req))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := readAllClose(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("enrollment status %d", resp.StatusCode)
		}
		leaf, err := crypto.ParseSCEPResponse(body, cert, key)
		if err != nil {
			t.Fatal(err)
		}
		verify(t, leaf)
		owner := assignDeviceOwner(t, h, leaf, "ManagedScep")
		// The device generates a new key and authenticates with its first
		// certificate plus a new, independently validated MDM challenge.
		_, newKey, nextCSR := newSCEPClientWithChallenge(t, device, challenge("renew-device-request"))
		defer clear(newKey)
		next, err := crypto.BuildSCEPRenewalRequest(nextCSR, leaf, key, scepRARecipient(t, bundle), "managed-scep-2")
		if err != nil {
			t.Fatal(err)
		}
		out, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(next))
		if err != nil {
			t.Fatal(err)
		}
		reply, _ := readAllClose(out)
		if out.StatusCode != http.StatusOK {
			t.Fatalf("SCEP renewal: %d", out.StatusCode)
		}
		renewed, err := crypto.ParseSCEPResponse(reply, leaf, key)
		if err != nil || bytes.Equal(renewed, leaf) {
			t.Fatalf("SCEP renewal did not return a new certificate: %v", err)
		}
		verify(t, renewed)
		checkDeviceOwner(t, h, renewed, owner)
		// sscep 0.10.0 signs with its prior certificate but sends PKCSReq
		// even with -K and -O. Exercise another key change and a handoff.
		handedOff := assignDeviceOwner(t, h, renewed, "ManagedSuccessor")
		_, thirdKey, thirdCSR := newSCEPClientWithChallenge(t, device, challenge("renew-legacy"))
		defer clear(thirdKey)
		legacy, err := crypto.BuildSCEPRequest(thirdCSR, renewed, newKey, scepRARecipient(t, bundle), "managed-scep-3")
		if err != nil {
			t.Fatal(err)
		}
		legacyRes, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(legacy))
		if err != nil {
			t.Fatal(err)
		}
		legacyBody, _ := readAllClose(legacyRes)
		if legacyRes.StatusCode != http.StatusOK {
			t.Fatalf("signed PKCSReq with fresh challenge: %d", legacyRes.StatusCode)
		}
		third, err := crypto.ParseSCEPResponse(legacyBody, renewed, newKey)
		if err != nil || bytes.Equal(renewed, third) {
			t.Fatalf("signed PKCSReq replacement: %v", err)
		}
		verify(t, third)
		checkDeviceOwner(t, h, third, handedOff)
		checkDeviceOwner(t, h, leaf, owner)
		refuse := func(label string, signer, signerKey []byte, dns []string) {
			t.Helper()
			_, wrongKey, wrongCSR := newSCEPClientWithChallengeDNS(t, device, challenge(label, dns...), dns)
			defer clear(wrongKey)
			build := crypto.BuildSCEPRenewalRequest
			if label == "revoked-legacy" {
				build = crypto.BuildSCEPRequest
			}
			wrong, err := build(wrongCSR, signer, signerKey, scepRARecipient(t, bundle), label)
			if err != nil {
				t.Fatal(err)
			}
			refused, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(wrong))
			if err != nil {
				t.Fatal(err)
			}
			reason, _ := readAllClose(refused)
			if refused.StatusCode != http.StatusForbidden || string(reason) != "scep: enrollment refused\n" {
				t.Errorf("%s: wanted refusal, got HTTP %d", label, refused.StatusCode)
			}
		}
		// All cases have fresh MDM challenges matching their CSR. None may use that
		// challenge to renew as an unproven or no longer trusted identity.
		refuse("bootstrap-signer", cert, key, nil)
		refuse("extra-name", leaf, key, []string{"other.devices.example.test"})
		info, err := certinfo.Inspect(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.srv.newProtocolIssuer().RevokeProtocolLeaf(context.Background(), h.tenant, "scep", info.SHA256Fingerprint, info.SerialNumber, 1, leaf); err != nil {
			t.Fatal(err)
		}
		refuse("revoked-device", leaf, key, nil)
		refuse("revoked-legacy", leaf, key, nil)
		checkDeviceOwner(t, h, renewed, handedOff)
	})
	t.Run("cmp", func(t *testing.T) {
		req, err := crypto.BuildCMPRequest(cmpCSR, cmpClient, cmpKey, []byte("managed-cmp"), []byte("nonce-1234567890"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.ts.Client().Post(h.ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(req))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := readAllClose(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("enrollment status %d", resp.StatusCode)
		}
		leaf, err := crypto.ParseCMPResponse(body)
		if err != nil {
			t.Fatal(err)
		}
		verify(t, leaf)
		// The administrator explicitly trusts the private CA for protection.
		// Present the original device leaf to protect the next p10cr.
		sp := &servedProtocols{}
		if err := h.srv.buildServedCMP(config.Protocols{CMP: config.ProtocolToggle{Enabled: true, TenantID: h.tenant},
			CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, ca)}, h.tenant, h.srv.newProtocolIssuer(), nil, sp); err != nil {
			t.Fatal(err)
		}
		handler := tenantCtxHandler(sp.cmp, func(ctx context.Context) context.Context { return cmp.WithTenant(ctx, h.tenant) })
		renew := func(txn string, want int) []byte {
			t.Helper()
			_, nextCSR := estScopeCSR(t, "client.devices.example.test", nil)
			msg, err := crypto.BuildCMPRequest(nextCSR, leaf, cmpKey, []byte(txn), []byte("nonce-managed-"+txn))
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/cmp", bytes.NewReader(msg)))
			// A refusal is a CMP error message in an HTTP 200 answer.
			if rec.Code != http.StatusOK {
				t.Fatalf("CMP renewal status %d, want %d", rec.Code, http.StatusOK)
			}
			if want != http.StatusOK {
				if _, err := crypto.ParseCMPResponse(rec.Body.Bytes()); err == nil {
					t.Fatal("CMP renewal was not refused")
				}
				return nil
			}
			renewed, err := crypto.ParseCMPResponse(rec.Body.Bytes())
			if err != nil || bytes.Equal(renewed, leaf) {
				t.Fatalf("CMP renewal did not return a new certificate: %v", err)
			}
			return renewed
		}
		owner := assignDeviceOwner(t, h, leaf, "ManagedCmp")
		renewed := renew("managed-cmp-2", http.StatusOK)
		verify(t, renewed)
		checkDeviceOwner(t, h, renewed, owner)
		info, err := certinfo.Inspect(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.srv.newProtocolIssuer().RevokeProtocolLeaf(t.Context(), h.tenant, "cmp", info.SHA256Fingerprint, info.SerialNumber, 1, leaf); err != nil {
			t.Fatal(err)
		}
		renew("managed-cmp-3", http.StatusForbidden)
	})
}

// The dedicated EST listener authenticates the device by its current
// certificate. It must not let an existing device change issuer with the
// profile, even when the original TLS connection is still open.
func TestServedESTMTLSManagedIssuer(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}, func(d *Deps) { d.DefaultProfile = "managed-mtls" })
	_, inter := newEnrollmentHierarchy(t, h, "clientAuth")
	editor := seedScopedToken(t, h.store, h.tenant, "profiles:write", "profiles:read", "issuers:read", "issuers:write")
	setIssuer := func(version int, previous, id string) {
		t.Helper()
		spec := map[string]any{"allowed_protocols": []string{"est"}, "allowed_dns_suffixes": []string{"devices.example.test"}, "max_validity": "8h", "allowed_ekus": []string{"clientAuth"}}
		if id != "" {
			spec["managed_ca_id"] = id
		}
		changeEnrollmentIssuer(t, h, editor, "managed-mtls", version, previous, id, spec)
	}
	setIssuer(1, "", inter.ID)
	s := startESTMTLSScope(t, h)
	leaf := s.enroll(t, "est.devices.example.test")
	owner := assignDeviceOwner(t, h, leaf.der, "ManagedEst")
	issuer := caCertDER(t, []byte(inter.CertificatePEM))
	if err := crypto.VerifyLeafSignedByCA(leaf.der, issuer); err != nil {
		t.Fatalf("initial: %v", err)
	}
	renew := func() {
		t.Helper()
		der := estEnroll(t, leaf.client, s.base+"simplereenroll", "", renewalCSR(t, leaf), http.StatusOK)
		checkDeviceOwner(t, h, der, owner)
		if err := crypto.VerifyLeafSignedByCA(der, issuer); err != nil || bytes.Equal(leaf.der, der) {
			t.Fatalf("expected new leaf from original issuer: %v", err)
		}
	}
	renew()
	setIssuer(2, inter.ID, "")
	s.refusedRenewal(t, "profile no longer selects this device issuer", leaf, h.tenant)
	setIssuer(3, "", inter.ID)
	renew()
	if err := h.srv.newProtocolIssuer().RevokeProtocolLeaf(t.Context(), h.tenant, "est", leaf.info.SHA256Fingerprint, leaf.info.SerialNumber, 1, leaf.der); err != nil {
		t.Fatal(err)
	}
	s.refusedRenewal(t, "revoked managed EST device", leaf, h.tenant)
}

// A non-existent, unbound or withdrawn issuer cannot authorize an
// enrollment. Count durable issuances as well as checking HTTP results.
func TestServedManagedEnrollmentStopsWithIssuer(t *testing.T) {
	ctx := t.Context()
	const profileName = "device-enroll"
	h := newOperatingServedHarness(t, config.Protocols{
		EST:  config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	}, func(d *Deps) { d.DefaultProfile = profileName })
	_, inter := newEnrollmentHierarchy(t, h)
	editor := seedScopedToken(t, h.store, h.tenant, "profiles:read", "profiles:write", "issuers:read", "issuers:write")
	device := seedScopedToken(t, h.store, h.tenant, "certs:issue")
	bind := func(id string, want int) {
		t.Helper()
		code, _ := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", editor, map[string]any{
			"name": profileName, "spec": map[string]any{"allowed_protocols": []string{"est", "scep"}, "managed_ca_id": id, "max_validity": "8h", "allowed_dns_suffixes": []string{"devices.example.test"}, "allowed_ekus": []string{"serverAuth"}},
		})
		if code != want {
			t.Fatalf("activate profile HTTP %d, want %d", code, want)
		}
	}
	bind("ab2d1d32-10d9-4607-9895-949cdef66634", http.StatusUnprocessableEntity)
	bind(inter.ID, http.StatusCreated)
	census := &estMTLSScope{h: h}
	before := census.issuance(t, h.tenant)
	csr := newDeviceCSR(t, "checkout.devices.example.test")
	issuer := h.srv.newProtocolIssuer()
	issuer.defaultProfile = ""
	if _, err := issuer.IssueProtocolLeaf(ctx, h.tenant, "est", "implicit-device", csr, 8*time.Hour); err == nil {
		t.Fatal("selected a private issuer implicitly")
	}
	census.nothingIssuedSince(t, "implicit issuer selection", before, h.tenant)
	url := h.ts.URL + "/.well-known/est/simpleenroll"
	der := estEnroll(t, h.ts.Client(), url, device, csr, http.StatusOK)
	if err := crypto.VerifyLeafSignedByCA(der, caCertDER(t, []byte(inter.CertificatePEM))); err != nil {
		t.Fatal(err)
	}
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "withdraw-device-issuer", []string{"issuers:write", "issuers:read", "certs:issue", "identities:write"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "approve-withdrawal", []string{"issuers:write", "issuers:read", "certs:issue"})
	ceremony := startCARevokeCeremony(t, h, operator, inter.ID, "key_compromise", "withdraw-enrollment-ca")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "approve-enrollment-withdrawal")
	if code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/revoke", operator, "withdraw-device-issuer", map[string]any{"ceremony_id": ceremony.ID, "reason": "key_compromise"}); code != http.StatusOK {
		t.Fatalf("issuer withdrawal status %d", code)
	}
	before = census.issuance(t, h.tenant)
	bind(inter.ID, http.StatusUnprocessableEntity)
	for _, path := range []string{"/.well-known/est/cacerts", "/scep?operation=GetCACert"} {
		resp, err := h.ts.Client().Get(h.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = readAllClose(resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s returned HTTP %d after issuer withdrawal", path, resp.StatusCode)
		}
	}
	estEnroll(t, h.ts.Client(), url, device, csr, http.StatusForbidden)
	estEnroll(t, h.ts.Client(), url, device, newDeviceCSR(t, "another.devices.example.test"), http.StatusForbidden)
	census.nothingIssuedSince(t, "withdrawn managed issuer", before, h.tenant)
}
