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
// yet keeps the built-in limits on the certificate. The lifecycle rule and the
// second person are asked in both cases.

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
	TTL      time.Duration
	IssuerID string
	// IssuerSource is "private" or "external"; empty is the platform's own CA.
	IssuerSource string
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
	info := pkiGeneratedSubject(commonName, pkiSubjectKey(role.spec))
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
	ask, err := pkiRuleAsk(req, judged)
	if err != nil {
		return PKIRuleLeaf{}, judged, err
	}
	approved, err := a.authorizePKIRequest(ctx, tenantID, role, ask)
	if err != nil {
		return PKIRuleLeaf{}, judged, err
	}
	req.Approved = approved
	req.IssueKey = crypto.SHA256Hex([]byte(tenantID + "\x00" + role.name + "\x00" + req.idempotencyKey))
	leaf, err := a.secrets.be.PKIRules.IssuePKIRequest(ctx, tenantID, req.PKIRuleRequest)
	return leaf, judged, err
}

// pkiAsk is one request of the engine as the lifecycle rule and a second person
// read it, with or without a certificate rule.
type pkiAsk struct {
	commonName     string
	csrDER         []byte // the request that is signed; empty before a key exists
	ownKey         bool   // the requester holds the key, so an approval binds it
	info           crypto.CSRInfo
	ttl, lifetime  time.Duration // what was asked for, and what would be issued
	issuer         policy.IssuerFacts
	scopeIssuer    string
	idempotencyKey string
}

// pkiRuleAsk is what a request under a certificate rule asks for.
func pkiRuleAsk(req pkiRuleRequest, judged PKIRuleJudgement) (pkiAsk, error) {
	ask := pkiAsk{commonName: req.commonName, csrDER: req.CSRDER, ownKey: req.KeyOrigin == custody.OriginRequester,
		ttl: req.TTL, lifetime: judged.TTL, issuer: pkiIssuerFacts(judged), scopeIssuer: judged.IssuerID,
		idempotencyKey: req.idempotencyKey}
	if req.Subject != nil {
		ask.info = *req.Subject
	} else {
		info, err := crypto.InspectOpaqueCSR(req.CSRDER)
		if err != nil {
			return ask, errStatus(http.StatusBadRequest, "the certificate request does not parse")
		}
		ask.info = csrFacts(req.CSRDER, info.Info)
	}
	if len(ask.info.DNSNames) == 0 {
		ask.info.DNSNames = judged.DNSNames // the certificate gets the common name as its name
	}
	return ask, nil
}

// pkiIssuerFacts names the signing CA as an identity of the same CA does.
func pkiIssuerFacts(judged PKIRuleJudgement) policy.IssuerFacts {
	if judged.IssuerSource == "" {
		return policy.IssuerFacts{Source: store.PlatformIssuerSource, ID: store.PlatformIssuerID}
	}
	return policy.IssuerFacts{Source: judged.IssuerSource, ID: judged.IssuerID}
}

// pkiGeneratedSubject is the subject of a request whose key the control plane
// has yet to generate.
func pkiGeneratedSubject(commonName string, alg crypto.Algorithm) crypto.CSRInfo {
	info := crypto.CSRInfo{CommonName: commonName, KeyAlgorithm: "ECDSA", KeyBits: 256}
	switch alg {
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
	return info
}

// pkiPolicyContext puts the request into the lifecycle rule's input, as issuing
// from a managed CA does.
func pkiPolicyContext(ctx context.Context, ask pkiAsk) context.Context {
	asked := policy.RequestFrom(ctx)
	asked.SetCSR(ask.info)
	asked.LifetimeHours = int((ask.lifetime + time.Hour - 1) / time.Hour)
	issuer := ask.issuer
	asked.Issuer = &issuer
	if asked.Source == "" {
		asked.Source, _ = ctx.Value(requestSourceKey).(string)
	}
	return policy.WithRequest(ctx, asked)
}

// pkiNeedsSecondPerson reports whether the installation, the rule of the request, a rule
// that protects one of its names or the installation's default rule asks for one. The reason
// is set when a protected name is why.
func (a *API) pkiNeedsSecondPerson(ctx context.Context, tenantID string, role *pkiRole, names profile.AskedNames) (bool, string, error) {
	requirement := orchestrator.ProfileApprovalRequirement{}
	if role != nil {
		requirement.ProfileName, requirement.RequiresApproval = role.name, role.requiresApproval
	}
	if err := a.protectNames(ctx, tenantID, &requirement, names, false); err != nil {
		return false, "", err
	}
	if a.gate.RequireApproval || requirement.RequiresApproval {
		return true, requirement.ProtectedBy, nil
	}
	if a.orch == nil || a.gate.Profile == "" || (role != nil && role.name == a.gate.Profile) {
		return false, "", nil
	}
	standing, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, a.gate.Profile)
	var inactive *orchestrator.ProfileNotActiveError
	if err != nil && !errors.As(err, &inactive) {
		return false, "", err
	}
	return standing.RequiresApproval, "", nil
}

const noRuleForPolicyGuidance = ". This organization has no certificate rule: ask an administrator to create one, then name it in the request"

// authorizePKIRequest runs the checks that every issuance over the API runs. It
// reports whether a second person approved this request.
func (a *API) authorizePKIRequest(ctx context.Context, tenantID string, role *pkiRole, ask pkiAsk) (bool, error) {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok {
		return false, errStatus(http.StatusForbidden, "permission denied")
	}
	needsSecond, protectedBy, err := a.pkiNeedsSecondPerson(ctx, tenantID, role, askedInfoNames(ask.info))
	if err != nil {
		return false, err
	}
	gate := a.gate
	gate.Profile, gate.RequireApproval = "", false
	if role != nil {
		gate.Profile = role.name
	}
	_, err = gate.checkWithApprovalScopeAttrs(pkiPolicyContext(ctx, ask), principal, tenantID, ask.issuer.ID, orchestrator.StateIssued,
		map[string]string{"issuer": ask.scopeIssuer, "profile": gate.Profile, "protocol": "api"}, nil,
		authz.Scope{TenantID: tenantID, Issuer: ask.scopeIssuer, Profile: gate.Profile},
		map[string]any{"issuer_id": ask.issuer.ID, "csr_sha256": pkiCSRDigest(ask), "ttl_seconds": int64(ask.lifetime / time.Second),
			"dns_names": ask.info.DNSNames, "ip_addresses": ask.info.IPAddresses,
			"email_addresses": ask.info.EmailAddresses, "uris": ask.info.URIs,
			"requested_ekus": ask.info.RequestedEKUs})
	if err != nil {
		if role == nil {
			err = pkiWithoutRuleRefusal(err)
		}
		return false, pkiGateError(err)
	}
	if !needsSecond {
		return false, nil
	}
	intent, err := a.pkiApprovalIntent(ctx, tenantID, role, ask)
	if err != nil {
		return false, err
	}
	authority, err := gate.requireApproval(ctx, principal, tenantID, intent.ResourceID, policy.ActionIssue, &intent)
	var denial *gateError
	if errors.As(err, &denial) && denial.approval != nil {
		// Only this request, under this key, can have spent it.
		if denial.approval.Disposition == ApprovalDispositionConsumed {
			return true, a.pkiSpentApproval(ctx, tenantID, role, denial.approval.RequestID)
		}
		if protectedBy != "" {
			denial.detail += ". " + protectedBy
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

// pkiRetryAfterApproval is how long a request without a certificate rule may be
// repeated on its spent approval, to get past a signer that did not answer. It is
// far shorter than the time the answer of a request is kept.
const pkiRetryAfterApproval = time.Hour

// pkiSpentApproval accepts an approval that this request already used. Under a
// certificate rule the issuer keeps one certificate per request for good. Without
// one nothing does, so a later repeat would sign another certificate.
func (a *API) pkiSpentApproval(ctx context.Context, tenantID string, role *pkiRole, requestID string) error {
	if role != nil {
		return nil
	}
	spent, err := a.store.GetOperationApproval(ctx, tenantID, requestID)
	if err != nil {
		return err
	}
	if spent.ConsumedAt == nil || time.Since(*spent.ConsumedAt) > pkiRetryAfterApproval {
		return errStatus(http.StatusForbidden, "dual control: this approval was already used. To ask for another certificate, send the request with a new Idempotency-Key")
	}
	return nil
}

// pkiWithoutRuleRefusal replaces the advice about identity attributes, which
// means nothing to a caller of the engine.
func pkiWithoutRuleRefusal(err error) error {
	var denial *gateError
	if errors.As(err, &denial) {
		denial.detail = strings.Replace(denial.detail, missingProfileGuidance, noRuleForPolicyGuidance, 1)
	}
	return err
}

func pkiCSRDigest(ask pkiAsk) string {
	if len(ask.csrDER) == 0 {
		return ""
	}
	return crypto.SHA256Hex(ask.csrDER)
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
// The reviewer reads every name that is asked for.
func (a *API) pkiApprovalIntent(ctx context.Context, tenantID string, role *pkiRole, ask pkiAsk) (ApprovalIntent, error) {
	ruleName, ruleLabel, ruleDigest, ruleVersion := "", "none", "", 0
	if role != nil {
		ruleName, ruleLabel, ruleDigest, ruleVersion = role.name, role.name, role.specDigest, role.version
	}
	csr := ""
	if ask.ownKey {
		csr = pkiCSRDigest(ask)
	}
	encoded, err := json.Marshal([]any{"trstctl.api.pki-engine-approval.v1", ruleName, ruleVersion,
		ruleDigest, ask.commonName, csr, int64(ask.ttl), ask.idempotencyKey})
	if err != nil {
		return ApprovalIntent{}, err
	}
	digest := crypto.SHA256Hex(encoded)
	authority := ask.issuer.ID
	if ask.issuer.Source == store.PlatformIssuerSource {
		authority = "the built-in issuing CA"
	}
	seconds := int64(ask.lifetime / time.Second)
	intent := ApprovalIntent{
		ResourceKind: store.PKIEngineApprovalKind, ResourceID: "pki:" + digest,
		ResourceName: managedLeafReview(authority, ask.info, seconds, ruleLabel),
		FromState:    "no-certificate-rule", ToState: "request-sha256:" + digest, TargetVersion: 1,
		Reason:       "Certificate for " + ask.commonName + " from the secret store without a certificate rule",
		EvidenceRefs: []string{"request-sha256:" + digest},
		Facts:        a.leafAsked(ctx, tenantID, authority, seconds, ruleName, ask.info),
	}
	if role != nil {
		intent.FromState = fmt.Sprintf("rule-version:%d", ruleVersion)
		intent.TargetVersion = uint64(ruleVersion) // #nosec G115 -- a stored rule version is positive (CWE-190)
		intent.Reason = "Certificate for " + ask.commonName + " from the secret store under rule " + ruleName
		intent.EvidenceRefs = append([]string{fmt.Sprintf("profile:%s:%d", ruleName, ruleVersion)}, intent.EvidenceRefs...)
	}
	return intent, nil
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
