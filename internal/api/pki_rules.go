// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// The PKI engine of the secret store under certificate rules. The role a caller
// names is the certificate rule of that name. An organization that has no rule
// yet keeps the built-in limits, since there is nothing it could go around.

// PKIRuleEngine judges and signs a request under one certificate rule. The
// control plane implements it with the issuer of the enrollment protocols.
type PKIRuleEngine interface {
	JudgePKIRequest(ctx context.Context, tenantID string, req PKIRuleRequest) (PKIRuleJudgement, error)
	IssuePKIRequest(ctx context.Context, tenantID string, req PKIRuleRequest) (PKIRuleLeaf, error)
}

// PKIRuleRequest is one request of the engine.
type PKIRuleRequest struct {
	Rule      string
	Version   int
	CSRDER    []byte
	TTL       time.Duration // zero lets the rule decide
	KeyOrigin custody.KeyOrigin
	IssueKey  string // one certificate per key
	Approved  bool   // a second person approved this exact request
	// Subject stands for CSRDER in a preview that has no key yet.
	Subject *crypto.CSRInfo
}

// PKIRuleJudgement is what the certificate would be.
type PKIRuleJudgement struct {
	TTL          time.Duration
	IssuerID     string
	DNSNames     []string
	KeyAlgorithm string
	KeyBits      int
}

// PKIRuleLeaf is the signed certificate and, when another CA than the platform's
// signed it, that CA's chain.
type PKIRuleLeaf struct {
	CertificateDER []byte
	IssuerChainPEM []byte
}

// PKIRuleRefusal is a request that the rule or the issuing CA does not allow.
type PKIRuleRefusal struct{ Err error }

func (e *PKIRuleRefusal) Error() string { return e.Err.Error() }
func (e *PKIRuleRefusal) Unwrap() error { return e.Err }

// pkiRole is the certificate rule that a request is held to.
type pkiRole struct {
	name             string
	version          int
	specDigest       string
	spec             profile.CertificateProfile
	requiresApproval bool
}

const noCertificateRuleNote = "This organization has no certificate rule, so this request is held only to the built-in limits and the role name is not checked. Create a certificate rule named like the role to set names, lifetime, key and usages."

// pkiRoleFor returns the rule that role names, or nil for an organization that
// has no certificate rule. An empty role means the configured default rule, or
// the only rule there is.
func (a *API) pkiRoleFor(ctx context.Context, tenantID, role string) (*pkiRole, error) {
	if a.secrets == nil || a.secrets.be.Store == nil {
		return nil, nil
	}
	rules, err := a.secrets.be.Store.EnrollmentProfileCandidates(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, nil
	}
	name := strings.TrimSpace(role)
	if name == "" {
		name = a.gate.Profile
	}
	if name == "" && len(rules) == 1 {
		name = rules[0].Name
	}
	if name == "" {
		return nil, a.unknownPKIRole(ctx, tenantID, "name the certificate rule in role")
	}
	rec, err := a.secrets.be.Store.GetActiveProfile(ctx, tenantID, name)
	if store.IsNotFound(err) {
		return nil, a.unknownPKIRole(ctx, tenantID, "unknown role: "+name)
	}
	if err != nil {
		return nil, err
	}
	out := &pkiRole{name: rec.Name, version: rec.Version, specDigest: store.ProfileSpecDigest(rec.Spec)}
	if err := json.Unmarshal(rec.Spec, &out.spec); err != nil {
		return nil, fmt.Errorf("api: decode certificate rule %q: %w", name, err)
	}
	out.requiresApproval = out.spec.RequiresApproval
	return out, nil
}

// unknownPKIRole names the rules only to a caller who may read them.
func (a *API) unknownPKIRole(ctx context.Context, tenantID, detail string) error {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if principal.Can(authz.ProfilesRead, authz.Scope{TenantID: tenantID}) {
		rules, err := a.secrets.be.Store.ListProfiles(ctx, tenantID)
		if err != nil {
			return err
		}
		names := make([]string, len(rules))
		for i, rule := range rules {
			names[i] = rule.Name
		}
		return errStatus(http.StatusBadRequest, detail+". The certificate rules are: "+strings.Join(names, ", "))
	}
	return errStatus(http.StatusBadRequest, detail+". Ask whoever looks after certificate rules for the name to use")
}

// pkiSubjectKey picks the key that the control plane generates for a rule: the
// first of the usual ones that the rule accepts.
func pkiSubjectKey(spec profile.CertificateProfile) crypto.Algorithm {
	keys := profile.CertificateProfile{AllowedKeyAlgorithms: spec.AllowedKeyAlgorithms, MinRSABits: spec.MinRSABits, MinECDSABits: spec.MinECDSABits}
	for _, candidate := range []struct {
		alg    crypto.Algorithm
		family string
		bits   int
	}{
		{crypto.ECDSAP256, "ECDSA", 256}, {crypto.ECDSAP384, "ECDSA", 384},
		{crypto.RSA2048, "RSA", 2048}, {crypto.RSA3072, "RSA", 3072}, {crypto.RSA4096, "RSA", 4096},
	} {
		if keys.Validate(profile.Request{KeyAlgorithm: candidate.family, KeyBits: candidate.bits}) == nil {
			return candidate.alg
		}
	}
	return crypto.ECDSAP256 // the rule then refuses it and says which keys it allows
}

// pkiSubjectCSR generates the subject key and request of the deprecated
// server-side mode. The caller owns and wipes the returned key.
func pkiSubjectCSR(commonName string, alg crypto.Algorithm) (csrDER, keyPEM []byte, err error) {
	key, err := crypto.GenerateLockedKey(alg)
	if err != nil {
		return nil, nil, err
	}
	defer key.Destroy()
	template := crypto.CertificateRequestTemplate{CommonName: commonName}
	if crypto.HostnameSyntaxOK(commonName) {
		template.DNSNames = []string{commonName}
	}
	csrDER, err = crypto.CreateCertificateRequest(template, key)
	if err != nil {
		return nil, nil, err
	}
	der, err := key.PKCS8()
	if err != nil {
		return nil, nil, fmt.Errorf("api: export the subject key: %w", err)
	}
	defer secret.Wipe(der)
	return csrDER, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// pkiRuleError answers a refusal with status and any other error as it is.
func pkiRuleError(status int, err error) error {
	var refusal *PKIRuleRefusal
	if errors.As(err, &refusal) {
		return errStatusFrom(status, err)
	}
	return err
}

// pkiRuleRequestFor is the request as the rule judges it. Without a CSR the
// control plane will generate the key, so its kind is known and the key is not.
func pkiRuleRequestFor(role *pkiRole, commonName string, csrDER []byte, ttl time.Duration, idempotencyKey string) pkiRuleRequest {
	req := pkiRuleRequest{commonName: commonName, idempotencyKey: idempotencyKey,
		PKIRuleRequest: PKIRuleRequest{Rule: role.name, Version: role.version, CSRDER: csrDER, TTL: ttl, KeyOrigin: custody.OriginRequester}}
	if len(csrDER) > 0 {
		return req
	}
	req.KeyOrigin = custody.OriginControlPlane
	info := crypto.CSRInfo{CommonName: commonName, KeyAlgorithm: "ECDSA", KeyBits: 256}
	switch pkiSubjectKey(role.spec) {
	case crypto.ECDSAP384:
		info.KeyBits = 384
	case crypto.RSA2048:
		info.KeyAlgorithm, info.KeyBits = "RSA", 2048
	case crypto.RSA3072:
		info.KeyAlgorithm, info.KeyBits = "RSA", 3072
	case crypto.RSA4096:
		info.KeyAlgorithm, info.KeyBits = "RSA", 4096
	}
	if crypto.HostnameSyntaxOK(commonName) {
		info.DNSNames = []string{commonName}
	}
	req.Subject = &info
	return req
}

// pkiRuleRequest is a request of the engine together with its names.
type pkiRuleRequest struct {
	PKIRuleRequest
	commonName     string
	idempotencyKey string
}

func (a *API) judgePKIRole(ctx context.Context, tenantID string, req pkiRuleRequest) (PKIRuleJudgement, error) {
	if a.secrets.be.PKIRules == nil {
		return PKIRuleJudgement{}, errStatus(http.StatusServiceUnavailable, "certificate rules cannot be applied here, so nothing is issued")
	}
	return a.secrets.be.PKIRules.JudgePKIRequest(ctx, tenantID, req.PKIRuleRequest)
}

// issuePKIUnderRule judges the request, asks the policy and, where the rule or
// the installation requires one, a second person, and then signs. The returned
// lifetime is what the certificate got.
func (a *API) issuePKIUnderRule(ctx context.Context, tenantID string, role *pkiRole, req pkiRuleRequest) (PKIRuleLeaf, PKIRuleJudgement, error) {
	req.Rule, req.Version = role.name, role.version
	judged, err := a.judgePKIRole(ctx, tenantID, req)
	if err != nil {
		return PKIRuleLeaf{}, judged, err
	}
	approved, err := a.authorizePKIRequest(ctx, tenantID, role, judged, req)
	if err != nil {
		return PKIRuleLeaf{}, judged, err
	}
	req.Approved = approved
	req.IssueKey = crypto.SHA256Hex([]byte(tenantID + "\x00" + role.name + "\x00" + req.idempotencyKey))
	leaf, err := a.secrets.be.PKIRules.IssuePKIRequest(ctx, tenantID, req.PKIRuleRequest)
	return leaf, judged, err
}

// authorizePKIRequest runs the checks that every issuance over the API runs. It
// reports whether a second person approved this request.
func (a *API) authorizePKIRequest(ctx context.Context, tenantID string, role *pkiRole, judged PKIRuleJudgement, req pkiRuleRequest) (bool, error) {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok {
		return false, errStatus(http.StatusForbidden, "permission denied")
	}
	gate := a.gate
	gate.Profile, gate.RequireApproval = role.name, false
	_, err := gate.checkWithApprovalScope(ctx, principal, tenantID, req.commonName, orchestrator.StateIssued,
		map[string]string{"issuer": judged.IssuerID, "profile": role.name, "protocol": "api"}, nil,
		authz.Scope{TenantID: tenantID, Issuer: judged.IssuerID, Profile: role.name})
	if err != nil {
		return false, pkiGateError(err)
	}
	if !a.gate.RequireApproval && !role.requiresApproval {
		return false, nil
	}
	intent, err := pkiApprovalIntent(role, req)
	if err != nil {
		return false, err
	}
	authority, err := gate.requireApproval(ctx, principal, tenantID, intent.ResourceID, policy.ActionIssue, &intent)
	var denial *gateError
	if errors.As(err, &denial) && denial.approval != nil {
		// Only this request, under this key, can have spent it.
		if denial.approval.Disposition == ApprovalDispositionConsumed {
			return true, nil
		}
		refusal := errStatus(denial.status, denial.detail)
		if denial.approval.Disposition == ApprovalDispositionPending {
			refusal.detail += ". After it is approved, send the same request again with the same Idempotency-Key"
		}
		refusal.ext = approvalRefusalExtension("certificate_approval_required", denial.approval, nil)
		return false, refusal
	}
	if err != nil {
		return false, pkiGateError(err)
	}
	return true, a.orch.AuthorizePKIEngineRequest(ctx, tenantID, authority.RequestID, authority.IntentDigest)
}

func pkiGateError(err error) error {
	var denial *gateError
	if errors.As(err, &denial) {
		return errStatus(denial.status, denial.detail)
	}
	return err
}

// pkiApprovalIntent binds an approval to the rule version, the subject, the
// lifetime, the caller's key and, when the caller holds it, the request's key.
func pkiApprovalIntent(role *pkiRole, req pkiRuleRequest) (ApprovalIntent, error) {
	csr := ""
	if req.KeyOrigin == custody.OriginRequester {
		csr = crypto.SHA256Hex(req.CSRDER)
	}
	encoded, err := json.Marshal([]any{"trstctl.api.pki-engine-approval.v1", role.name, role.version,
		role.specDigest, req.commonName, csr, int64(req.TTL), req.idempotencyKey})
	if err != nil {
		return ApprovalIntent{}, err
	}
	digest := crypto.SHA256Hex(encoded)
	version := fmt.Sprintf("rule-version:%d", role.version)
	return ApprovalIntent{
		ResourceKind: store.PKIEngineApprovalKind, ResourceID: "pki:" + digest,
		ResourceName: role.name + ": " + req.commonName,
		FromState:    version, ToState: "request-sha256:" + digest, TargetVersion: uint64(role.version), // #nosec G115 -- a stored rule version is positive (CWE-190)
		Reason:       "Certificate for " + req.commonName + " from the secret store under rule " + role.name,
		EvidenceRefs: []string{fmt.Sprintf("profile:%s:%d", role.name, role.version), "request-sha256:" + digest},
	}, nil
}

// pkiSecondsTTL turns a request's seconds into a duration without overflow. Every
// rule and authority caps it far below the bound here.
func pkiSecondsTTL(seconds int) time.Duration {
	const century = 100 * 365 * 24 * 60 * 60
	return time.Duration(min(int64(seconds), century)) * time.Second
}

// pkiLifetimeNote says why a certificate is shorter than what was asked for.
func pkiLifetimeNote(role *pkiRole, requested, got time.Duration) []string {
	if requested <= 0 || requested == got {
		return nil
	}
	return []string{fmt.Sprintf("The certificate lasts %s, not %s: %s.", got, requested, role.spec.LifetimeFor(requested).Reason)}
}

// pkiLeaf is what the two response shapes read of a signed certificate.
func pkiLeaf(der []byte) (certPEM []byte, info certinfo.Info, err error) {
	info, err = certinfo.Inspect(der)
	if err != nil {
		return nil, info, fmt.Errorf("api: inspect issued PKI certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), info, nil
}

// vaultPKIRoles lists and reads the certificate rules as the roles of a Vault
// PKI engine. Writing one stays with certificate rules.
func (a *API) vaultPKIRoles(w http.ResponseWriter, r *http.Request, tenantID, name string) {
	switch {
	case r.Method != http.MethodGet && r.Method != "LIST":
		writeVaultError(w, http.StatusMethodNotAllowed, "a role is the certificate rule of that name; change certificate rules under Certificates in the console or with trstctl-cli profiles")
		return
	case !a.vaultAuthorizeOperation(w, r, authz.ProfilesRead):
		return
	case name == "" && r.Method == http.MethodGet && r.URL.Query().Get("list") != "true":
		writeVaultError(w, http.StatusMethodNotAllowed, "list pki/roles with LIST or ?list=true")
		return
	case a.secrets == nil || a.secrets.be.Store == nil:
		writeVaultError(w, http.StatusNotFound, "")
		return
	}
	rules, err := a.secrets.be.Store.ListProfiles(r.Context(), tenantID)
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, "internal error")
		return
	}
	var keys []string
	for _, rec := range rules {
		keys = append(keys, rec.Name)
		if rec.Name != name {
			continue
		}
		var spec profile.CertificateProfile
		if err := json.Unmarshal(rec.Spec, &spec); err != nil {
			writeVaultError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeVaultJSON(w, http.StatusOK, newVaultEnvelope(vaultPKIRole(spec)))
		return
	}
	if name != "" || len(keys) == 0 {
		writeVaultError(w, http.StatusNotFound, "")
		return
	}
	writeVaultJSON(w, http.StatusOK, newVaultEnvelope(map[string]any{"keys": keys}))
}

// vaultPKIRole lays a certificate rule out in the fields of a Vault PKI role.
func vaultPKIRole(spec profile.CertificateProfile) map[string]any {
	key := pkiSubjectKey(spec)
	keyType, bits := "ec", 256
	switch key {
	case crypto.ECDSAP384:
		bits = 384
	case crypto.RSA2048:
		keyType, bits = "rsa", 2048
	case crypto.RSA3072:
		keyType, bits = "rsa", 3072
	case crypto.RSA4096:
		keyType, bits = "rsa", 4096
	}
	ekus := spec.EffectiveEKUs()
	return map[string]any{
		"allowed_domains": append([]string{}, spec.AllowedDNSSuffixes...), "allow_subdomains": len(spec.AllowedDNSSuffixes) > 0,
		"ttl": int64(spec.LifetimeFor(0).Effective.Seconds()), "max_ttl": int64(time.Duration(spec.MaxValidity).Seconds()),
		"key_type": keyType, "key_bits": bits,
		"server_flag": slices.Contains(ekus, "serverAuth"), "client_flag": slices.Contains(ekus, "clientAuth"),
		"code_signing_flag": slices.Contains(ekus, "codeSigning"), "ext_key_usage": ekus,
	}
}

// ruleForUnnamedRequest is the rule of a request that names none and that no
// default rule covers: the organization's only rule. An organization with
// several has to be told which, so that leaving the name out is no way past them.
func (a *API) ruleForUnnamedRequest(ctx context.Context, tenantID, named string) (string, error) {
	if named != "" || a.store == nil {
		return named, nil
	}
	rules, err := a.store.EnrollmentProfileCandidates(ctx, tenantID)
	if err != nil || len(rules) == 0 {
		return "", err
	}
	if len(rules) == 1 {
		return rules[0].Name, nil
	}
	return "", errStatus(http.StatusUnprocessableEntity, "this organization has several certificate rules; name one in profile_name")
}
