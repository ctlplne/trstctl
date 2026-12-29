// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/store"
)

// TestServedESTEndToEnd is the EXC-WIRE-02 / INTEROP-008 acceptance proof for EST: the
// SERVED EST endpoint (RFC 7030, mounted on the binary's handler at /.well-known/est/)
// authenticates a Bearer API token, accepts a base64 PKCS#10 simpleenroll, mints the
// leaf through the out-of-process signer (AN-4), and returns a certs-only PKCS#7 the
// device parses. The leaf verifies against the served CA and a certificate.recorded
// event exists (AN-2). It MUST fail pre-wiring (no /.well-known/est/ route) and PASS
// after.
func TestServedESTEndToEnd(t *testing.T) {
	h := newServedHarness(t, config.Protocols{
		EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	// A seeded API token alone does not establish the tenant's event history.
	registerServedTenant(t, h, "EST enrollment tenant")
	if !protoContains(h.srv.ServedProtocols(), "est") {
		t.Fatal("EST is not reported as served — wire-in failed")
	}
	token := seedAPIToken(t, h.store, servedTestTenant)
	csrDER := newDeviceCSR(t, "device-est-1")

	// EST simpleenroll: base64 PKCS#10 body, Bearer-token authenticated (the served
	// auth gate).
	body := base64.StdEncoding.EncodeToString(csrDER)
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/.well-known/est/simpleenroll", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatalf("EST simpleenroll: %v", err)
	}
	p7b64, _ := readAllClose(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("EST simpleenroll status %d: %s", resp.StatusCode, p7b64)
	}
	p7, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(p7b64)))
	if err != nil {
		t.Fatalf("EST response is not base64 PKCS#7: %v", err)
	}
	certs, err := crypto.CertsFromPKCS7(p7)
	if err != nil || len(certs) == 0 {
		t.Fatalf("EST response carries no certificate: %v", err)
	}
	if err := crypto.VerifyLeafSignedByCA(certs[0], caCertDER(t, h.caPEM)); err != nil {
		t.Fatalf("EST-issued cert does not verify against the served CA: %v", err)
	}
	assertServedRequesterCustody(t, h, certs[0])
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event — the served EST mint was not event-sourced (AN-2)")
	}

	// Negative: an EST enroll with NO token is rejected by the served auth gate.
	noauth, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/.well-known/est/simpleenroll", bytes.NewReader([]byte(body)))
	noauth.Header.Set("Content-Type", "application/pkcs10")
	nresp, err := h.ts.Client().Do(noauth)
	if err != nil {
		t.Fatalf("EST no-auth enroll: %v", err)
	}
	_ = nresp.Body.Close()
	if nresp.StatusCode != http.StatusUnauthorized {
		t.Errorf("EST enroll without a token returned %d, want 401 (auth gate missing)", nresp.StatusCode)
	}

	readOnlyToken := seedAPITokenWithScopes(t, h.store, servedTestTenant, []string{"certs:read"})
	readonly, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/.well-known/est/simpleenroll", bytes.NewReader([]byte(body)))
	readonly.Header.Set("Content-Type", "application/pkcs10")
	readonly.Header.Set("Authorization", "Bearer "+readOnlyToken)
	rresp, err := h.ts.Client().Do(readonly)
	if err != nil {
		t.Fatalf("EST read-only-token enroll: %v", err)
	}
	_ = rresp.Body.Close()
	if rresp.StatusCode != http.StatusForbidden {
		t.Errorf("EST enroll with a token lacking certs:issue returned %d, want 403", rresp.StatusCode)
	}
}

// TestServedSCEPEndToEnd is the EXC-WIRE-02 acceptance proof for SCEP: the SERVED SCEP
// endpoint (RFC 8894 at /scep) decrypts a CMS-enveloped PKCSReq, mints through the
// signer, and returns a CertRep the client decrypts to its certificate. It MUST fail
// pre-wiring (no /scep route) and PASS after.
func TestServedSCEPEndToEnd(t *testing.T) {
	intuneCfg, challenge := servedSCEPIntuneChallenge(t, "device-scep-1")
	h := newOperatingServedHarness(t, config.Protocols{
		SCEP:                config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		SCEPIntuneChallenge: intuneCfg,
	})
	if !protoContains(h.srv.ServedProtocols(), "scep") {
		t.Fatal("SCEP is not reported as served — wire-in failed")
	}

	// The client needs the SERVER's RA cert (from GetCACert) to envelope its request.
	// With an RA + CA chain the server returns a certs-only PKCS#7; the client extracts
	// the RSA RA cert (the CMS recipient) from it — exactly what a stock SCEP client
	// does. (A single-cert response would be raw DER.)
	caResp, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
	if err != nil {
		t.Fatalf("GetCACert: %v", err)
	}
	caBody, _ := readAllClose(caResp)
	if len(caBody) == 0 {
		t.Fatal("SCEP GetCACert returned no cert")
	}
	raCertDER := scepRARecipient(t, caBody)
	unlistedCertDER, unlistedKeyPKCS8, unlistedCSRDER := newSCEPClientWithChallengeDNS(t,
		"device-scep-1", challenge, []string{"other-device.example.test"})
	unlistedReqDER, err := crypto.BuildSCEPRequest(unlistedCSRDER, unlistedCertDER,
		unlistedKeyPKCS8, raCertDER, "served-scep-txn-unlisted-name")
	if err != nil {
		t.Fatalf("build SCEP request with an unlisted name: %v", err)
	}
	unlistedResp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation",
		"application/x-pki-message", bytes.NewReader(unlistedReqDER))
	if err != nil {
		t.Fatalf("SCEP request with an unlisted name: %v", err)
	}
	_ = unlistedResp.Body.Close()
	if unlistedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SCEP unlisted-name status %d, want 403", unlistedResp.StatusCode)
	}

	clientCertDER, clientKeyPKCS8, csrDER := newSCEPClientWithChallenge(t, "device-scep-1", challenge)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER, "served-scep-txn-1")
	if err != nil {
		t.Fatalf("build SCEP request: %v", err)
	}
	resp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatalf("SCEP PKIOperation: %v", err)
	}
	replyDER, _ := readAllClose(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SCEP PKIOperation status %d: %s", resp.StatusCode, replyDER)
	}
	issued, err := crypto.ParseSCEPResponse(replyDER, clientCertDER, clientKeyPKCS8)
	if err != nil {
		t.Fatalf("parse SCEP CertRep: %v", err)
	}
	if err := crypto.VerifyLeafSignedByCA(issued, caCertDER(t, h.caPEM)); err != nil {
		t.Fatalf("SCEP-issued cert does not verify against the served CA: %v", err)
	}
	assertServedRequesterCustody(t, h, issued)
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event — the served SCEP mint was not event-sourced (AN-2)")
	}

	plainClientCertDER, plainClientKeyPKCS8, plainCSRDER := newSCEPClient(t, "device-scep-plain")
	plainReqDER, err := crypto.BuildSCEPRequest(plainCSRDER, plainClientCertDER, plainClientKeyPKCS8, raCertDER, "served-scep-txn-no-challenge")
	if err != nil {
		t.Fatalf("build plain SCEP request: %v", err)
	}
	plainResp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(plainReqDER))
	if err != nil {
		t.Fatalf("plain SCEP PKIOperation: %v", err)
	}
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusForbidden {
		t.Fatalf("plain SCEP PKIOperation status %d, want 403", plainResp.StatusCode)
	}
}

// TestServedMDMSCEPPolicyAndIntuneTelemetryTRACE004 proves F56 is served above
// library-only code: operators can manage reference-only MDM SCEP policy, record
// challenge rotation evidence, and see challenge-required/missing plus successful
// Intune validation telemetry from the running SCEP endpoint.
func TestServedMDMSCEPPolicyAndIntuneTelemetryTRACE004(t *testing.T) {
	trustDER, challenge := servedSCEPIntuneChallengeMaterial(t, "device-mdm-1", "")
	intuneCfg := config.SCEPIntuneChallenge{TrustAnchorsDER: [][]byte{trustDER}}
	h := newServedHarness(t, config.Protocols{
		SCEP:                config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		SCEPIntuneChallenge: intuneCfg,
	}, withProtectedSecretsEnabled(t, nil))
	registerServedTenant(t, h, "MDM SCEP telemetry tenant")
	tok := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", tok, map[string]any{
		"name":  "mdm/intune/root-ca",
		"value": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trustDER})),
	})
	if status != http.StatusCreated {
		t.Fatalf("create MDM SCEP trust-anchor secret: status %d body %s", status, body)
	}

	create := map[string]any{
		"name":              "intune-mobile",
		"provider":          "intune",
		"scep_profile":      "mobile-scep",
		"scep_endpoint":     h.ts.URL + "/scep/pkiclient.exe",
		"expected_audience": "https://ca.example.test/scep",
		"challenge_mode":    "intune-jws",
		"trust_anchor_refs": map[string]any{
			"root_ca_ref": "secret://mdm/intune/root-ca",
		},
	}
	for _, tc := range []struct {
		field string
		value any
		mode  string
	}{
		{"trust_anchor_refs", map[string]string{"root_ca_ref": "secret://fixture/mdm/anchor?version=01"}, "intune-jws"},
		{"challenge_credential_ref", "secret://fixture/mdm/challenge?version=01", "hmac-dynamic"},
	} {
		body := map[string]any{
			"name": "fixture-mdm-preview", "provider": "intune", "scep_profile": "mobile-scep",
			"scep_endpoint": h.ts.URL + "/scep/pkiclient.exe", "challenge_mode": tc.mode,
			tc.field: tc.value,
		}
		status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/preview", tok, body)
		if status != http.StatusBadRequest || !bytes.Contains(raw, []byte("canonical secret://")) {
			t.Errorf("preview accepted a noncanonical %s, HTTP %d", tc.field, status)
		}
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/preview", tok, create)
	if status != http.StatusOK {
		t.Fatalf("preview MDM SCEP policy: status %d body %s", status, body)
	}
	var preview struct {
		Capability               string   `json:"capability"`
		Ready                    bool     `json:"ready"`
		EffectFree               bool     `json:"effect_free"`
		Operation                string   `json:"operation"`
		Provider                 string   `json:"provider"`
		ChallengeMode            string   `json:"challenge_mode"`
		TrustAnchorReferenceKeys []string `json:"trust_anchor_reference_keys"`
		DurableWrites            []string `json:"durable_writes"`
		OutsideCalls             []string `json:"outside_calls"`
		SignerCalls              int      `json:"signer_calls"`
		RecoverySteps            []string `json:"recovery_steps"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode MDM SCEP preview: %v body=%s", err, body)
	}
	if preview.Capability != "F56" || !preview.Ready || !preview.EffectFree || preview.Operation != "create" ||
		preview.Provider != "intune" || preview.ChallengeMode != "intune-jws" ||
		len(preview.TrustAnchorReferenceKeys) != 1 || preview.TrustAnchorReferenceKeys[0] != "root_ca_ref" ||
		len(preview.DurableWrites) == 0 || len(preview.OutsideCalls) != 0 || preview.SignerCalls != 0 || len(preview.RecoverySteps) == 0 {
		t.Fatalf("MDM SCEP preview lost exact effect/recovery facts: %+v", preview)
	}
	if policies, err := h.store.ListMDMSCEPPolicies(t.Context(), h.tenant); err != nil || len(policies) != 0 || h.hasEvent(t, projections.EventMDMSCEPPolicyUpserted) {
		t.Fatalf("effect-free preview changed policy state: policies=%d event=%v err=%v", len(policies), h.hasEvent(t, projections.EventMDMSCEPPolicyUpserted), err)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies", tok, create)
	if status != http.StatusCreated {
		t.Fatalf("create MDM SCEP policy: status %d body %s", status, body)
	}
	if bytes.Contains(body, []byte("raw-token")) {
		t.Fatalf("MDM SCEP policy response leaked raw material: %s", body)
	}
	var created struct {
		ID              string         `json:"id"`
		Provider        string         `json:"provider"`
		ChallengeMode   string         `json:"challenge_mode"`
		RotationVersion int            `json:"rotation_version"`
		ProfileGuidance map[string]any `json:"profile_guidance"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode MDM SCEP policy: %v body=%s", err, body)
	}
	if created.ID == "" || created.Provider != "intune" || created.ChallengeMode != "intune-jws" || created.RotationVersion != 1 {
		t.Fatalf("created MDM SCEP policy lost core fields: %+v", created)
	}
	if created.ProfileGuidance["challenge_source"] != "intune-jws" {
		t.Fatalf("created MDM SCEP policy omitted Intune profile guidance: %+v", created.ProfileGuidance)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/"+created.ID+"/preview", tok, create)
	if status != http.StatusOK {
		t.Fatalf("preview MDM SCEP policy update: status %d body %s", status, body)
	}
	preview = struct {
		Capability               string   `json:"capability"`
		Ready                    bool     `json:"ready"`
		EffectFree               bool     `json:"effect_free"`
		Operation                string   `json:"operation"`
		Provider                 string   `json:"provider"`
		ChallengeMode            string   `json:"challenge_mode"`
		TrustAnchorReferenceKeys []string `json:"trust_anchor_reference_keys"`
		DurableWrites            []string `json:"durable_writes"`
		OutsideCalls             []string `json:"outside_calls"`
		SignerCalls              int      `json:"signer_calls"`
		RecoverySteps            []string `json:"recovery_steps"`
	}{}
	if err := json.Unmarshal(body, &preview); err != nil || preview.Operation != "update" || !preview.Ready || !preview.EffectFree {
		t.Fatalf("update preview = %+v err=%v body=%s", preview, err, body)
	}

	bad := map[string]any{
		"name":          "bad-intune",
		"provider":      "intune",
		"scep_profile":  "bad",
		"scep_endpoint": h.ts.URL + "/scep",
		"trust_anchor_refs": map[string]any{
			"root_ca": "raw-token",
		},
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/preview", tok, bad)
	if status != http.StatusBadRequest || !bytes.Contains(body, []byte("reference fields")) {
		t.Fatalf("broken preview oracle did not reject inline MDM trust material: status %d body %s", status, body)
	}
	if policies, err := h.store.ListMDMSCEPPolicies(t.Context(), h.tenant); err != nil || len(policies) != 1 {
		t.Fatalf("broken preview oracle changed policy state: policies=%d err=%v", len(policies), err)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies", tok, bad)
	if status != http.StatusBadRequest {
		t.Fatalf("inline MDM SCEP trust material should be rejected: status %d body %s", status, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/"+created.ID+"/rotate-challenge/preview", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("preview MDM SCEP challenge rotation: status %d body %s", status, body)
	}
	var rotationPreview struct {
		Capability     string   `json:"capability"`
		Ready          bool     `json:"ready"`
		EffectFree     bool     `json:"effect_free"`
		CurrentVersion int      `json:"current_version"`
		NextVersion    int      `json:"next_version"`
		DurableWrites  []string `json:"durable_writes"`
		OutsideCalls   []string `json:"outside_calls"`
		RecoverySteps  []string `json:"recovery_steps"`
	}
	if err := json.Unmarshal(body, &rotationPreview); err != nil || rotationPreview.Capability != "F56" || !rotationPreview.Ready ||
		!rotationPreview.EffectFree || rotationPreview.CurrentVersion != 1 || rotationPreview.NextVersion != 2 ||
		len(rotationPreview.DurableWrites) == 0 || len(rotationPreview.OutsideCalls) != 0 || len(rotationPreview.RecoverySteps) == 0 {
		t.Fatalf("rotation preview lost exact effect/recovery facts: %+v err=%v", rotationPreview, err)
	}
	storedBeforeRotation, err := h.store.GetMDMSCEPPolicy(t.Context(), h.tenant, created.ID)
	if err != nil || storedBeforeRotation.RotationVersion != 1 || h.hasEvent(t, projections.EventMDMSCEPChallengeRotated) {
		t.Fatalf("rotation preview changed state: policy=%+v event=%v err=%v", storedBeforeRotation, h.hasEvent(t, projections.EventMDMSCEPChallengeRotated), err)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/"+created.ID+"/rotate-challenge", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("rotate MDM SCEP challenge: status %d body %s", status, body)
	}
	var rotated struct {
		Policy struct {
			RotationVersion int    `json:"rotation_version"`
			LastRotatedAt   string `json:"last_rotated_at"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(body, &rotated); err != nil {
		t.Fatalf("decode rotated MDM SCEP policy: %v body=%s", err, body)
	}
	if rotated.Policy.RotationVersion != 2 || rotated.Policy.LastRotatedAt == "" {
		t.Fatalf("rotation did not advance version/timestamp: %+v", rotated.Policy)
	}

	caResp, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
	if err != nil {
		t.Fatalf("GetCACert: %v", err)
	}
	caBody, _ := readAllClose(caResp)
	raCertDER := scepRARecipient(t, caBody)

	plainClientCertDER, plainClientKeyPKCS8, plainCSRDER := newSCEPClient(t, "device-mdm-missing")
	plainReqDER, err := crypto.BuildSCEPRequest(plainCSRDER, plainClientCertDER, plainClientKeyPKCS8, raCertDER, "trace-004-missing")
	if err != nil {
		t.Fatalf("build missing-challenge SCEP request: %v", err)
	}
	plainResp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(plainReqDER))
	if err != nil {
		t.Fatalf("missing-challenge SCEP PKIOperation: %v", err)
	}
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing-challenge SCEP status %d, want 403", plainResp.StatusCode)
	}

	clientCertDER, clientKeyPKCS8, csrDER := newSCEPClientWithChallenge(t, "device-mdm-1", challenge)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER, "trace-004-valid")
	if err != nil {
		t.Fatalf("build valid Intune SCEP request: %v", err)
	}
	resp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatalf("valid Intune SCEP PKIOperation: %v", err)
	}
	replyDER, _ := readAllClose(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid Intune SCEP status %d: %s", resp.StatusCode, replyDER)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/mdm/scep/status", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("MDM SCEP status: status %d body %s", status, body)
	}
	var mdmStatus struct {
		RuntimeGate string `json:"runtime_gate"`
		Telemetry   struct {
			Allowed        int    `json:"allowed"`
			Denied         int    `json:"denied"`
			ReplayRejected int    `json:"replay_rejected"`
			LastTxn        string `json:"last_transaction_id"`
		} `json:"telemetry"`
		Policies []struct {
			ID              string `json:"id"`
			RotationVersion int    `json:"rotation_version"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(body, &mdmStatus); err != nil {
		t.Fatalf("decode MDM SCEP status: %v body=%s", err, body)
	}
	if mdmStatus.RuntimeGate != "served_scep_intune_validator_policy_driven" || len(mdmStatus.Policies) != 1 {
		t.Fatalf("status did not expose runtime gate and policy: %+v", mdmStatus)
	}
	if mdmStatus.Policies[0].ID != created.ID || mdmStatus.Policies[0].RotationVersion != 2 {
		t.Fatalf("status did not report rotated policy: %+v", mdmStatus.Policies)
	}
	// The request with no challenge was refused first and counts as one denial;
	// the valid one is the only allowed decision and the last transaction.
	if mdmStatus.Telemetry.Allowed != 1 || mdmStatus.Telemetry.Denied != 1 || mdmStatus.Telemetry.ReplayRejected != 0 ||
		mdmStatus.Telemetry.LastTxn != "trace-004-valid" {
		t.Fatalf("status did not count the refused and the authorized Intune challenge: %+v", mdmStatus.Telemetry)
	}
	if !h.hasEvent(t, projections.EventMDMSCEPPolicyUpserted) || !h.hasEvent(t, projections.EventMDMSCEPChallengeRotated) || !h.hasEvent(t, "mdm.intune_scep_challenge") {
		t.Fatal("MDM SCEP policy or Intune challenge events were not recorded")
	}
}

// An enabled policy must be refused when the served SCEP gate cannot select it.
func TestServedMDMSCEPUnsupportedChallengePolicyIsNotReady(t *testing.T) {
	h := newServedHarness(t, config.Protocols{
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "MDM SCEP unavailable HMAC tenant")
	tok := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read")
	for _, tc := range []struct{ provider, mode string }{
		{"jamf", "hmac-dynamic"}, {"intune", "hmac-dynamic"}, {"jamf", "intune-jws"},
	} {
		req := map[string]any{
			"name": "unserved-policy", "provider": tc.provider, "scep_profile": "mobile-scep",
			"scep_endpoint": "/scep/pkiclient.exe", "challenge_mode": tc.mode,
			"enabled": true, "trust_anchor_refs": map[string]string{"hmac_key_ref": "secret://mdm/jamf/missing"},
		}
		status, body := secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies/preview", tok, req)
		if status != http.StatusOK {
			t.Fatalf("%s/%s preview status=%d body=%s", tc.provider, tc.mode, status, body)
		}
		var preview struct {
			Ready      bool     `json:"ready"`
			EffectFree bool     `json:"effect_free"`
			Blockers   []string `json:"blockers"`
		}
		if err := json.Unmarshal(body, &preview); err != nil || preview.Ready || !preview.EffectFree || len(preview.Blockers) == 0 {
			t.Fatalf("%s/%s advertised ready: %+v err=%v body=%s", tc.provider, tc.mode, preview, err, body)
		}
		status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies", tok, req)
		if status != http.StatusConflict {
			t.Fatalf("%s/%s unserved policy was saved: status=%d body=%s", tc.provider, tc.mode, status, body)
		}
	}
	policies, err := h.store.ListMDMSCEPPolicies(t.Context(), h.tenant)
	if err != nil || len(policies) != 0 || h.hasEvent(t, projections.EventMDMSCEPPolicyUpserted) {
		t.Fatalf("blocked policy mutated state: count=%d event=%t err=%v", len(policies), h.hasEvent(t, projections.EventMDMSCEPPolicyUpserted), err)
	}
}

// TestServedMDMSCEPPolicyTrustAnchorLifecycleTRACE010 proves the residual F56 gap is
// closed on the served path: a tenant stores an Intune trust anchor through the served
// secret lifecycle, references it from MDM SCEP policy CRUD, and the already-running
// /scep endpoint validates a live Intune challenge with that policy-backed anchor
// without requiring static protocols.scep.intune_challenge configuration.
func TestServedMDMSCEPPolicyTrustAnchorLifecycleTRACE010(t *testing.T) {
	const audience = "https://ca.example.test/scep"
	trustPEM, challenge := servedSCEPIntunePolicyAnchor(t, "device-mdm-policy-anchor", audience)
	h := newServedHarness(t, config.Protocols{
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "MDM SCEP trust-anchor tenant")
	storeServerTestProfile(t, h.store, h.tenant, "mobile-scep", profile.CertificateProfile{
		Name: "mobile-scep", AllowedProtocols: []string{"scep"},
		MaxValidity: profile.Duration(7 * 24 * time.Hour),
	})
	tok := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", tok, map[string]any{
		"name":  "mdm/intune/root-ca",
		"value": string(trustPEM),
	})
	if status != http.StatusCreated {
		t.Fatalf("create served MDM trust-anchor secret: status %d body %s", status, body)
	}
	if bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("trust-anchor create response leaked PEM material: %s", body)
	}

	create := map[string]any{
		"name":              "intune-live-anchor",
		"provider":          "intune",
		"scep_profile":      "mobile-scep",
		"scep_endpoint":     h.ts.URL + "/scep/pkiclient.exe",
		"expected_audience": audience,
		"challenge_mode":    "intune-jws",
		"trust_anchor_refs": map[string]any{
			"root_ca_ref": "secret://mdm/intune/root-ca",
		},
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/mdm/scep/policies", tok, create)
	if status != http.StatusCreated {
		t.Fatalf("create MDM SCEP policy with served trust-anchor ref: status %d body %s", status, body)
	}
	if bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("MDM SCEP policy response leaked trust-anchor material: %s", body)
	}

	caResp, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
	if err != nil {
		t.Fatalf("GetCACert: %v", err)
	}
	caBody, _ := readAllClose(caResp)
	raCertDER := scepRARecipient(t, caBody)
	clientCertDER, clientKeyPKCS8, csrDER := newSCEPClientWithChallenge(t, "device-mdm-policy-anchor", challenge)
	reqDER, err := crypto.BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER, "trace-010-policy-anchor")
	if err != nil {
		t.Fatalf("build policy-anchor SCEP request: %v", err)
	}
	resp, err := h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatalf("policy-anchor SCEP PKIOperation: %v", err)
	}
	replyDER, _ := readAllClose(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy-anchor SCEP status %d: %s", resp.StatusCode, replyDER)
	}
	selectedPolicyProfile := false
	if err := h.log.Replay(context.Background(), 0, func(event events.Event) error {
		if event.TenantID != servedTestTenant || event.Type != "protocol.scep.enroll" {
			return nil
		}
		var audit struct {
			Decision      string `json:"decision"`
			TransactionID string `json:"transaction_id"`
			Profile       string `json:"profile"`
		}
		if err := json.Unmarshal(event.Data, &audit); err != nil {
			return err
		}
		if audit.Decision == "allow" && audit.TransactionID == "trace-010-policy-anchor" && audit.Profile == "mobile-scep" {
			selectedPolicyProfile = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !selectedPolicyProfile {
		t.Fatal("served SCEP issued without auditing the authenticated MDM policy profile")
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/mdm/scep/status", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("MDM SCEP status after policy-backed validation: status %d body %s", status, body)
	}
	var mdmStatus struct {
		RuntimeGate string `json:"runtime_gate"`
		Telemetry   struct {
			Allowed int `json:"allowed"`
		} `json:"telemetry"`
	}
	if err := json.Unmarshal(body, &mdmStatus); err != nil {
		t.Fatalf("decode MDM SCEP status: %v body=%s", err, body)
	}
	if mdmStatus.RuntimeGate != "served_scep_intune_validator_policy_driven" || mdmStatus.Telemetry.Allowed < 1 {
		t.Fatalf("status did not expose policy-driven live validation: %+v", mdmStatus)
	}
}

// TestServedCMPEndToEnd is the EXC-WIRE-02 acceptance proof for CMP: the SERVED CMP
// endpoint (RFC 4210/6712 at /cmp) accepts a p10cr PKIMessage, mints through the
// signer, and returns a protected response carrying the leaf. It MUST fail pre-wiring
// (no /cmp route) and PASS after.
func TestServedCMPEndToEnd(t *testing.T) {
	// The served CMP mount now requires the PKIMessage protection identity to
	// chain to a configured anchor; without one it refuses to enroll rather than
	// accepting any self-signed key pair. This client is self-signed, so it is
	// its own anchor — which is what the deployment would configure for it.
	clientCertDER, clientKeyPKCS8, csrDER := newSCEPClient(t, "device-cmp-1")
	anchorFile := writeCMPAnchorPEM(t, clientCertDER)

	h := newServedHarness(t, config.Protocols{
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: anchorFile,
	})
	registerServedTenant(t, h, "CMP enrollment tenant")
	if !protoContains(h.srv.ServedProtocols(), "cmp") {
		t.Fatal("CMP is not reported as served — wire-in failed")
	}

	reqDER, err := crypto.BuildCMPRequest(csrDER, clientCertDER, clientKeyPKCS8, []byte("served-cmp-txn"), []byte("nonce-1234567890"))
	if err != nil {
		t.Fatalf("build CMP request: %v", err)
	}
	resp, err := h.ts.Client().Post(h.ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatalf("CMP PKIOperation: %v", err)
	}
	replyDER, _ := readAllClose(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CMP status %d: %s", resp.StatusCode, replyDER)
	}
	issued, err := crypto.ParseCMPResponse(replyDER)
	if err != nil {
		t.Fatalf("parse CMP response: %v", err)
	}
	if err := crypto.VerifyLeafSignedByCA(issued, caCertDER(t, h.caPEM)); err != nil {
		t.Fatalf("CMP-issued cert does not verify against the served CA: %v", err)
	}
	assertServedRequesterCustody(t, h, issued)
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event — the served CMP mint was not event-sourced (AN-2)")
	}

	// The operator qualification reads the exact assembled mount after the wire
	// proof above, but must not need or accept the client's protection material.
	// A certs:read token is sufficient because this is an effect-free status read,
	// not an alternative enrollment path.
	readToken := seedAPITokenWithScopes(t, h.store, servedTestTenant, []string{"certs:read"})
	qualifyReq, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/api/v1/protocols/cmp/qualification", nil)
	qualifyReq.Header.Set("Authorization", "Bearer "+readToken)
	qualifyResp, err := h.ts.Client().Do(qualifyReq)
	if err != nil {
		t.Fatalf("CMP qualification: %v", err)
	}
	qualifyBody, _ := readAllClose(qualifyResp)
	if qualifyResp.StatusCode != http.StatusOK {
		t.Fatalf("CMP qualification status %d: %s", qualifyResp.StatusCode, qualifyBody)
	}
	var qualification api.CMPQualification
	if err := json.Unmarshal(qualifyBody, &qualification); err != nil {
		t.Fatalf("decode CMP qualification: %v body=%s", err, qualifyBody)
	}
	if !qualification.Ready || !qualification.EffectFree || qualification.ClientTrustAnchorCount != 1 {
		t.Fatalf("CMP qualification=%+v, want ready effect-free exact live posture", qualification)
	}
}

// seedAPIToken creates a tenant-scoped API token in the store and returns its raw
// secret (for the Authorization: Bearer header the served EST auth gate validates).
func seedAPIToken(t *testing.T, st *store.Store, tenant string) string {
	return seedAPITokenWithScopes(t, st, tenant, []string{"certs:issue"})
}

func seedAPITokenWithScopes(t *testing.T, st *store.Store, tenant string, scopes []string) string {
	t.Helper()
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate api token: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenRecord{
		TenantID: tenant, TokenHash: hash, Subject: "est-device", MintedBy: "est-device", Scopes: scopes,
	}); err != nil {
		t.Fatalf("seed api token: %v", err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	return token
}

// newDeviceCSR builds a PKCS#10 CSR for an ECDSA device key through the crypto
// boundary (AN-3 forbids stdlib crypto even in tests).
func newDeviceCSR(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: cn}, key)
	if err != nil {
		t.Fatalf("build CSR: %v", err)
	}
	return der
}

// scepRARecipient extracts the RSA RA cert (the CMS recipient) from a SCEP GetCACert
// response. A multi-cert response is a certs-only PKCS#7 (RA + CA); the RSA cert is
// the recipient. A single-cert response is raw DER. Cert inspection routes through the
// crypto boundary (AN-3) via certinfo.Inspect.
func scepRARecipient(t *testing.T, body []byte) []byte {
	t.Helper()
	isRSA := func(der []byte) bool {
		// The recipient is the RSA certificate that may open envelopes; the
		// reply-signing certificate is RSA too, but cannot (C0153).
		info, err := certinfo.Inspect(der)
		return err == nil && info.KeyAlgorithm == "RSA" && (!info.KeyUsageSet || info.KeyUsageEncipher)
	}
	// Try PKCS#7 first (the RA + CA chain case).
	if certs, err := crypto.CertsFromPKCS7(body); err == nil && len(certs) > 0 {
		for _, der := range certs {
			if isRSA(der) {
				return der
			}
		}
		return certs[0]
	}
	// Single cert: raw DER.
	if isRSA(body) {
		return body
	}
	t.Fatal("SCEP GetCACert response has no RSA RA cert")
	return nil
}

// newSCEPClient builds an RSA self-signed client cert + key (PKCS#8) + CSR — the SCEP/
// CMP device side (these protocols require an RSA transport key pair for CMS).
func newSCEPClient(t *testing.T, cn string) (certDER, keyPKCS8, csrDER []byte) {
	return newSCEPClientWithChallenge(t, cn, "")
}

func newSCEPClientWithChallenge(t *testing.T, cn, challenge string) (certDER, keyPKCS8, csrDER []byte) {
	return newSCEPClientWithChallengeDNS(t, cn, challenge, nil)
}

func newSCEPClientWithChallengeDNS(t *testing.T, cn, challenge string, dns []string) (certDER, keyPKCS8, csrDER []byte) {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	certDER, err = crypto.SelfSignedCACert(signer, cn, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPKCS8, err = signer.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err = crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: cn, DNSNames: dns, ChallengePassword: []byte(challenge)}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return certDER, keyPKCS8, csrDER
}

func servedSCEPIntuneChallenge(t *testing.T, cn string) (config.SCEPIntuneChallenge, string) {
	t.Helper()
	trustDER, challenge := servedSCEPIntuneChallengeMaterial(t, cn, "")
	return config.SCEPIntuneChallenge{TrustAnchorsDER: [][]byte{trustDER}}, challenge
}

func servedSCEPIntunePolicyAnchor(t *testing.T, cn, audience string) ([]byte, string) {
	t.Helper()
	trustDER, challenge := servedSCEPIntuneChallengeMaterial(t, cn, audience)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trustDER}), challenge
}

func servedSCEPIntuneChallengeMaterial(t *testing.T, cn, audience string) ([]byte, string) {
	t.Helper()
	now := time.Now().UTC()
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	trustDER, err := crypto.SelfSignedCACert(signer, "Served Intune Connector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"iat":         now.Add(-time.Minute).Unix(),
		"exp":         now.Add(time.Minute).Unix(),
		"nonce":       "served-" + cn,
		"device_name": cn,
	}
	if audience != "" {
		claims["aud"] = audience
	}
	challenge := signedServedIntuneChallenge(t, signer, claims)
	return trustDER, challenge
}

func signedServedIntuneChallenge(t *testing.T, signer crypto.DigestSigner, payload map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return enc(b)
	}
	protected := mustJSON(map[string]any{"alg": "RS256", "typ": "JWT"})
	body := mustJSON(payload)
	signingInput := protected + "." + body
	sig, err := crypto.SignMessage(signer, []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + enc(sig)
}

// writeCMPAnchorPEM writes a DER certificate out as a PEM trust bundle and
// returns its path, for tests that must configure the served CMP mount's client
// trust anchors.
func writeCMPAnchorPEM(t *testing.T, certDER []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cmp-client-anchors.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write CMP anchor bundle: %v", err)
	}
	return path
}
