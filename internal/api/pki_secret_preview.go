// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pkisecret"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/profile"
)

type pkiSecretPrerequisite struct {
	ID          string `json:"id"`
	Ready       bool   `json:"ready"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

type pkiSecretPreviewResponse struct {
	Capability             string                  `json:"capability"`
	Operation              string                  `json:"operation"`
	Ready                  bool                    `json:"ready"`
	EffectFree             bool                    `json:"effect_free"`
	CustodyMode            string                  `json:"custody_mode"`
	CommonName             string                  `json:"common_name"`
	DNSNames               []string                `json:"dns_names"`
	RequestedTTLSeconds    int                     `json:"requested_ttl_seconds"`
	EffectiveTTLSeconds    int64                   `json:"effective_ttl_seconds"`
	Profile                string                  `json:"profile"`
	Role                   string                  `json:"role,omitempty"`
	RoleVersion            int                     `json:"role_version,omitempty"`
	ApprovalRequired       bool                    `json:"approval_required"`
	Warnings               []string                `json:"warnings,omitempty"`
	CACertificateSHA256    string                  `json:"ca_certificate_sha256,omitempty"`
	CSRSHA256              string                  `json:"csr_sha256,omitempty"`
	SubjectKeyAlgorithm    string                  `json:"subject_key_algorithm"`
	SubjectKeyBits         int                     `json:"subject_key_bits"`
	RequiredPermission     string                  `json:"required_permission"` // primary route permission for older clients
	RequiredPermissions    []string                `json:"required_permissions"`
	RequestFingerprint     string                  `json:"request_fingerprint"`
	VaultPath              string                  `json:"vault_path"`
	Prerequisites          []pkiSecretPrerequisite `json:"prerequisites"`
	Blockers               []string                `json:"blockers"`
	PreviewWrites          []string                `json:"preview_writes"`
	PreviewExternalEffects []string                `json:"preview_external_effects"`
	ExecuteWrites          []string                `json:"execute_writes"`
	ExecuteExternalEffects []string                `json:"execute_external_effects"`
	RecoverySteps          []string                `json:"recovery_steps"`
	VerificationSteps      []string                `json:"verification_steps"`
	CLIArgv                []string                `json:"cli_argv"`
	DataHandling           string                  `json:"secret_data_handling"`
}

func pkiSecretIssuancePlan(provider *pkisecret.PKIProvider, req pkiSecretRequest, csrDER []byte) (pkisecret.IssuancePlan, error) {
	if req.CSRPEM != "" {
		return provider.PlanFromCSRSeconds(csrDER, int64(req.TTLSeconds))
	}
	return provider.PlanGeneratedSeconds(req.CommonName, int64(req.TTLSeconds))
}

func pkiSecretCustodyMode(req pkiSecretRequest) string {
	if req.CSRPEM != "" {
		return "requester_csr"
	}
	return "deprecated_server_keygen"
}

func pkiSecretVaultPath(req pkiSecretRequest) string {
	if req.CSRPEM != "" {
		return "/v1/pki/sign/default"
	}
	return "/v1/pki/issue/default"
}

func (a *API) pkiSecretPreviewFingerprint(
	tenantID, principal string,
	req pkiSecretRequest,
	plan pkisecret.IssuancePlan,
	caCertDER, csrDER []byte,
) (string, error) {
	if a.secrets == nil || a.secrets.be.CommandMAC == nil {
		return "", errors.New("api: server-keyed PKI-secret preview evidence is unavailable")
	}
	material, err := json.Marshal(struct {
		Domain              string   `json:"domain"`
		TenantID            string   `json:"tenant_id"`
		Principal           string   `json:"principal"`
		Operation           string   `json:"operation"`
		CustodyMode         string   `json:"custody_mode"`
		CommonName          string   `json:"common_name"`
		DNSNames            []string `json:"dns_names"`
		RequestedTTLSeconds int      `json:"requested_ttl_seconds"`
		EffectiveTTLSeconds int64    `json:"effective_ttl_seconds"`
		Profile             string   `json:"profile"`
		CACertificateSHA256 string   `json:"ca_certificate_sha256"`
		CSRSHA256           string   `json:"csr_sha256,omitempty"`
		SubjectKeyAlgorithm string   `json:"subject_key_algorithm"`
		SubjectKeyBits      int      `json:"subject_key_bits"`
	}{
		Domain: "trstctl.api.pki-secret-preview.f67.v1", TenantID: tenantID, Principal: principal,
		Operation: "issue_certificate", CustodyMode: pkiSecretCustodyMode(req), CommonName: plan.CommonName,
		DNSNames:            plan.DNSNames,
		RequestedTTLSeconds: req.TTLSeconds, EffectiveTTLSeconds: int64(plan.EffectiveTTL.Seconds()), Profile: plan.Profile,
		CACertificateSHA256: crypto.SHA256Hex(caCertDER), CSRSHA256: crypto.SHA256Hex(csrDER),
		SubjectKeyAlgorithm: plan.KeyAlgorithm, SubjectKeyBits: plan.KeyBits,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	mac, err := a.secrets.be.CommandMAC([]byte("trstctl.api.pki-secret-preview.f67.v1"), material)
	if err != nil {
		return "", err
	}
	if len(mac) != 32 {
		secret.Wipe(mac)
		return "", errors.New("api: PKI-secret preview MAC has invalid length")
	}
	defer secret.Wipe(mac)
	return "sha256:" + hex.EncodeToString(mac), nil
}

// previewPKISecret validates an exact PKI-secret request using the same provider
// rules as execution. It performs no signing, event append, projection write,
// audit, idempotency record, outbox enqueue, or external call.
func (a *API) previewPKISecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	if !a.requirePKISecretIssuer(w, r) {
		return
	}
	var req pkiSecretRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.CommonName = strings.TrimSpace(req.CommonName)
	req.CSRPEM = strings.TrimSpace(req.CSRPEM)
	req.Role = strings.TrimSpace(req.Role)
	req.PreviewFingerprint = ""
	if req.TTLSeconds < 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "ttl_seconds cannot be negative"))
		return
	}
	if (req.CommonName == "") == (req.CSRPEM == "") {
		a.writeError(w, errStatus(http.StatusBadRequest, "exactly one of common_name or csr_pem is required"))
		return
	}
	var csrDER []byte
	if req.CSRPEM != "" {
		var err error
		csrDER, req.CommonName, err = decodePKISecretCSR([]byte(req.CSRPEM))
		if err != nil {
			a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
			return
		}
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	caCertDER, caSigner := a.secrets.resolveCA()
	provider := a.secrets.pkiProvider(r.Context(), tenantID, caCertDER, caSigner, a.compromisedKeyGuard(tenantID))
	role, err := a.pkiRoleFor(r.Context(), tenantID, req.Role)
	if err != nil {
		a.writeError(w, err)
		return
	}
	plan, judged, err := a.pkiSecretPlan(r.Context(), tenantID, role, provider, req, csrDER)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var warnings []string
	roleName, roleVersion := "", 0
	if role == nil {
		warnings = []string{noCertificateRuleNote}
	} else {
		roleName, roleVersion = role.name, role.version
		warnings = pkiLifetimeNote(role, pkiSecondsTTL(req.TTLSeconds), plan.EffectiveTTL)
	}
	asked := profile.AskedFromNames(plan.DNSNames...)
	if names, ok := askedCSRNames(csrDER); ok {
		asked = names
	}
	if len(asked.All()) == 0 {
		asked.Add(plan.CommonName)
	}
	approvalRequired, _, err := a.pkiNeedsSecondPerson(r.Context(), tenantID, role, asked)
	if err != nil {
		a.writeError(w, err)
		return
	}
	policyRefusal, err := a.previewPKIPolicy(r.Context(), tenantID, principal, role, plan, judged, csrDER)
	if err != nil {
		a.writeError(w, err)
		return
	}

	prerequisites := []pkiSecretPrerequisite{
		{ID: "secrets_api", Ready: true, Detail: "The tenant-scoped native secrets API is enabled."},
		{ID: "issuing_ca", Ready: caSigner != nil && len(caCertDER) > 0, Detail: "An issuing CA certificate and signer must be connected.", Remediation: "Configure or restore the issuing CA, then preview again."},
		{ID: "custody_input", Ready: true, Detail: "Exactly one custody mode is selected and its subject/key input passed profile validation."},
		{ID: "policy", Ready: policyRefusal == "", Detail: "The policy engine must allow this issuance.", Remediation: policyRefusal},
		{ID: "revocation_tracking", Ready: a.secrets.be.RevocationSink != nil, Detail: "Issued serials must be recorded on the tenant revocation pipeline.", Remediation: "Restore the revocation sink before issuing."},
	}
	if req.CSRPEM == "" {
		prerequisites = append(prerequisites, pkiSecretPrerequisite{
			ID: "durable_deprecation_evidence", Ready: a.secrets.be.Audit != nil,
			Detail:      "Legacy server-side key generation must record immutable deprecation evidence before creating a key.",
			Remediation: "Restore the audit/event sink or switch to requester CSR custody.",
		})
	}
	blockers := make([]string, 0, len(prerequisites))
	for _, prerequisite := range prerequisites {
		if !prerequisite.Ready {
			blockers = append(blockers, prerequisite.Detail+" "+prerequisite.Remediation)
		}
	}
	fingerprint, err := a.pkiSecretPreviewFingerprint(tenantID, principal, req, plan, caCertDER, csrDER)
	if err != nil {
		a.writeError(w, err)
		return
	}
	caDigest, csrDigest := "", ""
	if len(caCertDER) > 0 {
		caDigest = "sha256:" + crypto.SHA256Hex(caCertDER)
	}
	if len(csrDER) > 0 {
		csrDigest = "sha256:" + crypto.SHA256Hex(csrDER)
	}
	requestFile := "pki-request.json"
	a.writeJSON(w, http.StatusOK, pkiSecretPreviewResponse{
		Capability: "F67", Operation: "issue_certificate", Ready: len(blockers) == 0, EffectFree: true,
		CustodyMode: pkiSecretCustodyMode(req), CommonName: plan.CommonName, DNSNames: plan.DNSNames,
		RequestedTTLSeconds: req.TTLSeconds, EffectiveTTLSeconds: int64(plan.EffectiveTTL.Seconds()), Profile: plan.Profile,
		Role: roleName, RoleVersion: roleVersion, ApprovalRequired: approvalRequired, Warnings: warnings,
		CACertificateSHA256: caDigest, CSRSHA256: csrDigest, SubjectKeyAlgorithm: plan.KeyAlgorithm, SubjectKeyBits: plan.KeyBits,
		RequiredPermission: string(authz.SecretsWrite), RequiredPermissions: []string{string(authz.SecretsWrite), string(authz.CertsIssue)},
		RequestFingerprint: fingerprint, VaultPath: pkiSecretVaultPath(req),
		Prerequisites: prerequisites, Blockers: blockers, PreviewWrites: []string{}, PreviewExternalEffects: []string{},
		ExecuteWrites: []string{
			"record the public leaf in certificate inventory and the tenant revocation pipeline",
			"append plaintext-free pkisecret.issued audit evidence",
		},
		ExecuteExternalEffects: []string{"ask the configured issuing-CA signer to sign exactly one certificate"},
		RecoverySteps: []string{
			"Cancel before execution to leave the CA, event log, and certificate inventory unchanged.",
			"After execution, use the returned certificate_id to review or revoke the exact leaf in Certificates → Revocation.",
		},
		VerificationSteps: []string{
			"Verify the returned certificate common name, public key, issuer, and lifetime match this plan.",
			"Confirm certificate_id and serial identify the same leaf in tenant-scoped inventory and revocation tracking.",
			"Check the owner and alert coverage for that certificate_id in Ownership. Assign a responsible person if the record has none.",
		},
		CLIArgv:      []string{"trstctl-cli", "secrets", "pki", "-f", requestFile},
		DataHandling: "Preview parses only public CSR/subject data in transient memory. It never generates, receives, returns, logs, persists, signs with, or sends a subject private key; legacy execution returns a generated key once and is explicitly deprecated.",
	})
}

// previewPKIPolicy says why the policy would refuse, without recording a decision.
// It reads the same input as the request itself.
func (a *API) previewPKIPolicy(ctx context.Context, tenantID, principal string, role *pkiRole, plan pkisecret.IssuancePlan, judged PKIRuleJudgement, csrDER []byte) (string, error) {
	engine, ok := a.gate.Policy.(interface {
		Preview(context.Context, policy.Input) (policy.Decision, error)
	})
	if !ok {
		return "", nil
	}
	ask := pkiAsk{lifetime: plan.EffectiveTTL, issuer: pkiIssuerFacts(judged),
		info: pkiGeneratedSubject(plan.CommonName, crypto.ECDSAP256)}
	profileName := ""
	if role != nil {
		profileName = role.name
		ask.info = pkiGeneratedSubject(plan.CommonName, pkiSubjectKey(role.spec))
	}
	if len(csrDER) > 0 {
		info, err := crypto.InspectOpaqueCSR(csrDER)
		if err != nil {
			return "", errStatus(http.StatusBadRequest, "the certificate request does not parse")
		}
		ask.info = csrFacts(csrDER, info.Info)
		if len(ask.info.DNSNames) == 0 {
			ask.info.DNSNames = judged.DNSNames
		}
	}
	decision, err := engine.Preview(pkiPolicyContext(ctx, ask), policy.Input{Action: policy.ActionIssue, TenantID: tenantID,
		Profile: profileName, Subject: ask.issuer.ID, Actor: principal})
	switch {
	case err != nil:
		return "The policy could not be evaluated, so the request would be refused.", nil
	case !decision.Allow && role == nil && decision.Reason != "":
		return "The policy refuses it: " + decision.Reason + noRuleForPolicyGuidance, nil
	case !decision.Allow && decision.Reason != "":
		return "The policy refuses it: " + decision.Reason, nil
	case !decision.Allow:
		return "The policy refuses it.", nil
	}
	return "", nil
}
