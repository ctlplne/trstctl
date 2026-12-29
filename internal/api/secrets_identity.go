// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/auditsink"
	apiauth "trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pkisecret"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secretsdk"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// ---- one-time secret share + redeem (F60) ----------------------------------

type shareCreateRequest struct {
	Value              secretJSONBytes `json:"value"`
	TTLSeconds         int             `json:"ttl_seconds"`
	PreviewFingerprint string          `json:"preview_fingerprint,omitempty"`
}

// shareCreateResponse returns the one-time bearer token (the share capability). The
// token travels out-of-band; it is delivered here exactly once and is NEVER written
// to the audit/event log (the GAP-001 fix audits a non-secret share id + a SHA-256 of
// the token instead).
type shareCreateResponse struct {
	Token     secretJSONBytes `json:"token"`
	ExpiresAt time.Time       `json:"expires_at"`
}

// secretShareScope is the seal AAD scope binding a durable one-time share to its
// tenant, random share id, and token hash.
const secretShareScope = "secret-share"

func secretShareAAD(tenantID, shareID, tokenHash string) []byte {
	return []byte(tenantID + "/" + secretShareScope + "/" + shareID + "/" + tokenHash)
}

func secretApprovalResource(name string) string {
	return approvalresource.SecretID(name)
}

func secretApprovalResourceName(name string) string {
	return approvalresource.SecretDisplayName(name)
}

func isSecretApprovalAction(action string) bool {
	switch action {
	case "rotate", "recover", "delete", "undelete":
		return true
	default:
		return false
	}
}

// createShare mints a durable one-time share. The token is returned to the caller
// once (the only bearer copy delivered out-of-band). PostgreSQL stores only
// SHA-256(token) plus sealed bytes, so the share survives an API restart without
// persisting the bearer token or plaintext. Idempotent (AN-5): a replay returns the
// same token from the original create result and does not mint a second share.
//
//trstctl:mutation
func (a *API) createShare(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req shareCreateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		defer req.Value.wipe()
		if len(req.Value) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "value is required")
		}
		ttl, err := normalizeSecretShareTTL(req.TTLSeconds)
		if err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		req.PreviewFingerprint = strings.TrimSpace(req.PreviewFingerprint)
		if req.PreviewFingerprint != "" {
			want, fingerprintErr := a.secretSharePreviewFingerprint(tenantID, principal, ttl)
			if fingerprintErr != nil {
				return 0, nil, fingerprintErr
			}
			if !crypto.ConstantTimeEqual([]byte(req.PreviewFingerprint), []byte(want)) {
				return 0, nil, errStatus(http.StatusConflict, "reviewed one-time share plan is stale; preview the current request again")
			}
		}
		tokenRaw, err := crypto.RandomBytes(32)
		if err != nil {
			return 0, nil, err
		}
		defer secret.Wipe(tokenRaw)
		token := crypto.AppendHex(nil, tokenRaw)
		tokenHash := crypto.SHA256Hex(token)
		shareRaw, err := crypto.RandomBytes(16)
		if err != nil {
			return 0, nil, err
		}
		shareID := hex.EncodeToString(shareRaw)
		secret.Wipe(shareRaw)
		sealed, err := a.secrets.seal(ctx, tenantID, []byte(req.Value), secretShareAAD(tenantID, shareID, tokenHash))
		if err != nil {
			return 0, nil, err
		}
		expiresAt := time.Now().UTC().Add(ttl)
		if err := a.secrets.be.Store.PutSecretShare(ctx, tenantID, tokenHash, shareID, sealed, expiresAt); err != nil {
			if errors.Is(err, store.ErrVaultScratchQuota) {
				return 0, nil, errStatus(http.StatusTooManyRequests, "sealed scratch storage quota reached")
			}
			return 0, nil, err
		}
		a.auditShare(ctx, "secret.shared", tenantID, shareID, tokenHash)
		return http.StatusCreated, shareCreateResponse{Token: secretJSONBytes(token), ExpiresAt: expiresAt}, nil
	})
}

type shareRedeemRequest struct {
	Token secretJSONBytes `json:"token"`
}

type shareRedeemResponse struct {
	Value secretJSONBytes `json:"value"`
}

// redeemShare consumes a one-time share token, returning the secret exactly once. A
// second redeem (or an expired/invalid token) fails. Consumption is a store-level
// DELETE ... RETURNING, so the single-use property holds across API restarts and
// concurrent served workers.
//
//trstctl:mutation
func (a *API) redeemShare(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req shareRedeemRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if len(req.Token) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "token is required")
		}
		defer req.Token.wipe()
		tokenHash := crypto.SHA256Hex([]byte(req.Token))
		share, err := a.secrets.be.Store.ConsumeSecretShare(ctx, tenantID, tokenHash, time.Now())
		if err != nil {
			if errors.Is(err, store.ErrSecretShareNotFound) {
				return 0, nil, errStatus(http.StatusNotFound, "share not found or already consumed")
			}
			return 0, nil, err
		}
		value, err := a.secrets.open(ctx, tenantID, share.Sealed, secretShareAAD(tenantID, share.ShareID, share.TokenHash))
		if err != nil {
			return 0, nil, err
		}
		a.auditShare(ctx, "secret.share.viewed", tenantID, share.ShareID, share.TokenHash)
		resp := shareRedeemResponse{Value: secretJSONBytes(value)}
		return http.StatusOK, resp, nil
	})
}

// approveSecretChange records a distinct approver for a pending sensitive
// secret-store mutation. It reuses the same tenant-scoped approval store and
// requester/approver separation as identity issuance approvals.
//
//trstctl:mutation
func (a *API) approveSecretChange(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if a.approvals == nil {
		a.writeError(w, errStatus(http.StatusNotImplemented, "dual-control approval is not enabled on this deployment"))
		return
	}
	var req approvalRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if !isSecretApprovalAction(req.Action) {
		a.writeError(w, errStatus(http.StatusBadRequest, `action must be "rotate", "recover", "delete", or "undelete"`))
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeError(w, errStatus(http.StatusUnauthorized, "an authenticated approver is required"))
		return
	}
	if tenantID, ok := a.tenant(r); ok {
		// A235: approving a change to a restricted secret needs write access there.
		if err := a.requireSecretWrite(r.Context(), tenantID, name); err != nil {
			a.writeError(w, err)
			return
		}
	}
	resource := secretApprovalResource(name)
	command := ApprovalDecisionCommand{
		RequestID: strings.TrimSpace(req.RequestID), IntentDigest: strings.TrimSpace(req.IntentDigest),
		Approver: principal.Subject, Decision: store.ApprovalDecisionApprove,
		SoleOperator:         req.SingleOperator,
		ExpectedResourceKind: "secret", ExpectedResourceID: resource, ExpectedAction: req.Action,
	}
	record, err := a.preflightApprovalDecision(r, command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.checkApprovalSelfDecision(r, record, command); err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := approvalDecisionBinding(command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, r.Header.Get("Idempotency-Key"), binding, func(ctx context.Context, tenantID string) (int, any, error) {
		record, err := a.approvals.RecordApproval(ctx, tenantID, command)
		if err != nil {
			return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, command.kind(), err)
		}
		return http.StatusOK, approvalResponseFor(record, principal.Subject), nil
	})
}

// ---- dynamic PKI secret (pkisecret, F67) -----------------------------------

type pkiSecretRequest struct {
	CommonName string `json:"common_name"`
	// CSRPEM selects requester-key custody. It is mutually exclusive with
	// CommonName: the CSR supplies the subject and public key, while the matching
	// private key never enters the control plane (AUD-24/B1).
	CSRPEM     string `json:"csr_pem,omitempty"`
	TTLSeconds int    `json:"ttl_seconds"`
	// Role names the certificate rule. An organization with rules is held to one.
	Role string `json:"role,omitempty"`
	// PreviewFingerprint optionally binds execution to the exact server-owned,
	// effect-free plan the caller reviewed. API/CLI callers may omit it for
	// backward compatibility; the console always supplies it.
	PreviewFingerprint string `json:"preview_fingerprint,omitempty"`
}

// pkiSecretResponse returns a certificate and, only for the deprecated legacy
// mode, its matching control-plane-generated private key. CSR-first responses omit
// PrivateKey entirely because that key exists only at the requester (AUD-24/B1).
type pkiSecretResponse struct {
	CertificateID string          `json:"certificate_id"`
	Serial        string          `json:"serial"`
	CommonName    string          `json:"common_name"`
	Certificate   secretJSONBytes `json:"certificate"`           // leaf cert PEM
	PrivateKey    secretJSONBytes `json:"private_key,omitempty"` // legacy leaf private key PEM (PKCS#8)
	Role          string          `json:"role,omitempty"`        // the certificate rule that applied
	IssuingCA     string          `json:"issuing_ca,omitempty"`  // the chain of a CA other than the platform's
	Warnings      []string        `json:"warnings,omitempty"`
}

// issuePKISecret issues a short-lived certificate + key as a dynamic secret (F67),
// through the issuing CA in the signer (AN-3/AN-4). The serial is recorded on the
// served revocation pipeline (GAP-005). Idempotent (AN-5).
//
//trstctl:mutation
func (a *API) issuePKISecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	if !a.requirePKISecretIssuer(w, r) {
		return
	}
	caCertDER, caSigner := a.secrets.resolveCA()
	if caSigner == nil || len(caCertDER) == 0 {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "dynamic PKI secret issuance unavailable — no issuing CA"))
		return
	}
	var req pkiSecretRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.CommonName = strings.TrimSpace(req.CommonName)
	req.CSRPEM = strings.TrimSpace(req.CSRPEM)
	req.PreviewFingerprint = strings.TrimSpace(req.PreviewFingerprint)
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
	binding, err := pkiSecretRequestBinding(principal, r.Method, r.URL.EscapedPath(), req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateWithRecorder(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		role, err := a.pkiRoleFor(ctx, tenantID, req.Role)
		if err != nil {
			return 0, nil, err
		}
		provider := a.secrets.pkiProvider(ctx, tenantID, caCertDER, caSigner, a.compromisedKeyGuard(tenantID))
		plan, _, planErr := a.pkiSecretPlan(ctx, tenantID, role, provider, req, csrDER)
		if planErr != nil {
			return 0, nil, planErr
		}
		if req.PreviewFingerprint != "" {
			want, fingerprintErr := a.pkiSecretPreviewFingerprint(tenantID, principal, req, plan, caCertDER, csrDER)
			if fingerprintErr != nil {
				return 0, nil, fingerprintErr
			}
			if !crypto.ConstantTimeEqual([]byte(req.PreviewFingerprint), []byte(want)) {
				return 0, nil, errStatus(http.StatusConflict, "reviewed PKI issuance plan is stale; preview the current request again")
			}
		}
		if req.CSRPEM == "" {
			// The tenant's switch decides first: refused, nothing is recorded or
			// generated (owner decision 2026-10-24).
			if err := a.refuseControlPlaneKeygen(ctx, tenantID, orchestrator.PKICommonNameKeygenReplacement); err != nil {
				return 0, nil, err
			}
			// Fail closed before creating the key: a legacy custody choice is allowed
			// only when its immutable deprecation receipt is already durable.
			if evidenceErr := a.recordPKIServerSideKeygen(ctx, tenantID, req.CommonName, "native_pki_secret"); evidenceErr != nil {
				return 0, nil, errStatusFrom(http.StatusServiceUnavailable, evidenceErr)
			}
		}
		issued, err := a.signPKISecret(ctx, tenantID, role, provider, pkiSignRequest{
			commonName: req.CommonName, csrDER: csrDER, ttl: pkiSecondsTTL(req.TTLSeconds),
			planned: plan.EffectiveTTL, idempotencyKey: idempotencyKey,
		})
		if err != nil {
			return 0, nil, err
		}
		inventory, err := a.secrets.be.Store.GetCertificateByFingerprint(ctx, tenantID, issued.info.SHA256Fingerprint)
		if err != nil {
			secret.Wipe(issued.keyPEM)
			return 0, nil, fmt.Errorf("api: issued PKI certificate has no exact inventory readback: %w", err)
		}
		if inventory.Serial != issued.serial || (role == nil && inventory.IssuanceEventID == "") {
			secret.Wipe(issued.keyPEM)
			return 0, nil, errors.New("api: issued PKI certificate inventory differs from issuance evidence")
		}
		resp := pkiSecretResponse{
			CertificateID: inventory.ID,
			Serial:        issued.serial, CommonName: req.CommonName,
			Certificate: secretJSONBytes(issued.certPEM), PrivateKey: secretJSONBytes(issued.keyPEM),
			IssuingCA: string(issued.chainPEM), Warnings: issued.warnings,
		}
		if role != nil {
			resp.Role = role.name
		}
		a.auditSecret(ctx, "pkisecret.issued", tenantID, req.CommonName, 0)
		return http.StatusCreated, resp, nil
	}, false)
}

// pkiSecretPlan says what execution would issue and refuses what it would refuse.
func (a *API) pkiSecretPlan(ctx context.Context, tenantID string, role *pkiRole, provider *pkisecret.PKIProvider, req pkiSecretRequest, csrDER []byte) (pkisecret.IssuancePlan, PKIRuleJudgement, error) {
	if role == nil {
		plan, err := pkiSecretIssuancePlan(provider, req, csrDER)
		if err != nil {
			return plan, PKIRuleJudgement{}, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		return plan, PKIRuleJudgement{}, nil
	}
	judged, err := a.judgePKIRole(ctx, tenantID, pkiRuleRequestFor(role, req.CommonName, csrDER, pkiSecondsTTL(req.TTLSeconds), ""))
	if err != nil {
		return pkisecret.IssuancePlan{}, judged, pkiRuleError(http.StatusUnprocessableEntity, err)
	}
	return pkisecret.IssuancePlan{
		Profile: role.name, CommonName: req.CommonName, DNSNames: append([]string{}, judged.DNSNames...),
		EffectiveTTL: judged.TTL, KeyAlgorithm: judged.KeyAlgorithm, KeyBits: judged.KeyBits,
	}, judged, nil
}

// pkiSignRequest is one signature of the engine. Without a CSR the control plane
// generates the subject key.
type pkiSignRequest struct {
	commonName     string
	csrDER         []byte
	ttl            time.Duration // what the caller asked for
	planned        time.Duration // what the built-in limits allow
	idempotencyKey string
}

type pkiIssued struct {
	serial                    string
	certPEM, keyPEM, chainPEM []byte
	info                      certinfo.Info
	lifetime                  time.Duration
	warnings                  []string
}

// pkiBuiltInAsk is what a request without a certificate rule asks for under the
// built-in limits.
func (a *API) pkiBuiltInAsk(provider *pkisecret.PKIProvider, req pkiSignRequest) (pkiAsk, error) {
	ask := pkiAsk{commonName: req.commonName, csrDER: req.csrDER, ownKey: len(req.csrDER) > 0, ttl: req.ttl,
		issuer: pkiIssuerFacts(PKIRuleJudgement{}), scopeIssuer: a.secrets.be.CAID, idempotencyKey: req.idempotencyKey}
	if !ask.ownKey {
		plan, err := provider.PlanGenerated(req.commonName, req.planned)
		if err != nil {
			return ask, err
		}
		ask.info, ask.lifetime = pkiGeneratedSubject(req.commonName, crypto.ECDSAP256), plan.EffectiveTTL
		return ask, nil
	}
	plan, err := provider.PlanFromCSR(req.csrDER, req.planned)
	if err != nil {
		return ask, err
	}
	ask.info, err = crypto.InspectCSR(req.csrDER)
	ask.lifetime = plan.EffectiveTTL
	return ask, err
}

// signPKISecret issues under the rule, or under the built-in limits when the
// organization has no rule. The caller wipes keyPEM.
func (a *API) signPKISecret(ctx context.Context, tenantID string, role *pkiRole, provider *pkisecret.PKIProvider, req pkiSignRequest) (pkiIssued, error) {
	if role == nil {
		ask, err := a.pkiBuiltInAsk(provider, req)
		if err != nil {
			return pkiIssued{}, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		if _, err := a.authorizePKIRequest(ctx, tenantID, nil, ask); err != nil {
			return pkiIssued{}, err
		}
		var cred dynsecret.Credential
		if len(req.csrDER) > 0 {
			cred, err = provider.GenerateFromCSR(ctx, req.csrDER, req.planned)
		} else {
			cred, err = provider.Generate(ctx, dynsecret.GenerateRequest{Role: req.commonName, TTL: req.planned})
		}
		if err != nil {
			return pkiIssued{}, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		defer secret.Wipe(cred.Secret)
		certPEM, keyPEM := splitCertKeyPEM(cred.Secret)
		info, err := certinfo.Inspect(certPEM)
		if err != nil {
			secret.Wipe(keyPEM)
			return pkiIssued{}, fmt.Errorf("api: inspect issued PKI certificate: %w", err)
		}
		return pkiIssued{serial: cred.BackendRef, certPEM: certPEM, keyPEM: keyPEM, info: info,
			lifetime: req.planned, warnings: []string{noCertificateRuleNote}}, nil
	}
	csrDER := req.csrDER
	var keyPEM []byte
	if len(csrDER) == 0 {
		var err error
		if csrDER, keyPEM, err = pkiSubjectCSR(req.commonName, pkiSubjectKey(role.spec)); err != nil {
			return pkiIssued{}, err
		}
	}
	request := pkiRuleRequestFor(role, req.commonName, csrDER, req.ttl, req.idempotencyKey)
	if len(req.csrDER) == 0 {
		request.KeyOrigin = custody.OriginControlPlane
	}
	leaf, judged, err := a.issuePKIUnderRule(ctx, tenantID, role, request)
	if err != nil {
		secret.Wipe(keyPEM)
		return pkiIssued{}, pkiRuleError(http.StatusUnprocessableEntity, err)
	}
	certPEM, info, err := pkiLeaf(leaf.CertificateDER)
	if err != nil {
		secret.Wipe(keyPEM)
		return pkiIssued{}, err
	}
	return pkiIssued{serial: info.SerialNumber, certPEM: certPEM, keyPEM: keyPEM, chainPEM: leaf.IssuerChainPEM,
		info: info, lifetime: judged.TTL, warnings: pkiLifetimeNote(role, req.ttl, judged.TTL)}, nil
}

func pkiSecretRequestBinding(principal, method, escapedPath string, req pkiSecretRequest) (string, error) {
	encoded, err := json.Marshal(struct {
		Domain      string           `json:"domain"`
		Principal   string           `json:"principal"`
		Method      string           `json:"method"`
		EscapedPath string           `json:"escaped_path"`
		Request     pkiSecretRequest `json:"request"`
	}{
		Domain:      "trstctl.api.pki-secret-request-binding.v1",
		Principal:   principal,
		Method:      method,
		EscapedPath: escapedPath,
		Request:     req,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(encoded)
	return crypto.SHA256Hex(encoded), nil
}

// decodePKISecretCSR accepts exactly one PKCS#10 PEM block and validates its
// self-signature through internal/crypto (AN-3). Extra blocks or non-whitespace
// bytes are rejected so a caller cannot smuggle ambiguous input past the custody
// decision.
func decodePKISecretCSR(csrPEM []byte) ([]byte, string, error) {
	block, rest := pem.Decode(csrPEM)
	if block == nil {
		return nil, "", errors.New("csr_pem is not PEM")
	}
	if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
		return nil, "", fmt.Errorf("csr_pem block is %q, want CERTIFICATE REQUEST", block.Type)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, "", errors.New("csr_pem must contain exactly one certificate request")
	}
	info, err := crypto.InspectCSR(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("csr_pem is not a valid self-signed PKCS#10 request: %w", err)
	}
	if strings.TrimSpace(info.CommonName) == "" {
		return nil, "", errors.New("csr_pem common name is required")
	}
	return append([]byte(nil), block.Bytes...), strings.TrimSpace(info.CommonName), nil
}

func (a *API) recordPKIServerSideKeygen(ctx context.Context, tenantID, commonName, surface string) error {
	if a.secrets == nil || a.secrets.be.Audit == nil {
		return errors.New("PKI server-side key generation evidence is unavailable")
	}
	payload, err := json.Marshal(struct {
		IdentityID string `json:"identity_id"`
		Name       string `json:"name"`
		Detail     string `json:"detail"`
		Successor  string `json:"successor"`
	}{
		IdentityID: "",
		Name:       commonName,
		Detail:     surface + ": the control plane was asked to generate and return this PKI-secret subject key; this path is deprecated",
		Successor:  "supply csr_pem (or use Vault/OpenBao pki/sign) so the private key is generated where the certificate will be used",
	})
	if err != nil {
		return fmt.Errorf("encode PKI server-side key generation evidence: %w", err)
	}
	if err := auditsink.Emit(ctx, a.secrets.be.Audit, nil, "issuance.server_side_keygen", tenantID, payload); err != nil {
		return fmt.Errorf("record PKI server-side key generation evidence: %w", err)
	}
	return nil
}

// ---- machine login (authmethod, F58) ---------------------------------------

type machineLoginRequest struct {
	Method             string          `json:"method"`
	Credential         secretJSONBytes `json:"credential"`
	PreviewFingerprint string          `json:"preview_fingerprint,omitempty"`
	// Replaces names an earlier session of the same principal and method that
	// the login ends once it succeeds (A238-L9): a client that kept a
	// session's ID but lost its token, such as a restarted CSI plugin.
	Replaces string `json:"replaces,omitempty"`
}

// machineLoginResponse is the usable scoped session the framework yields. Token
// is returned exactly once, cached only by the protected idempotency result, and
// never written to the event log or read model.
type machineLoginResponse struct {
	SessionID string          `json:"session_id"`
	Principal string          `json:"principal"`
	Method    string          `json:"method"`
	Scopes    []string        `json:"scopes"`
	ExpiresAt time.Time       `json:"expires_at"`
	Token     secretJSONBytes `json:"token"`
	// Replaced reports that the session the request named was ended.
	Replaced bool `json:"replaced,omitempty"`
}

func (r *machineLoginResponse) wipeSecrets() { r.Token.wipe() }

const machineLoginIdempotencyDomain = "trstctl.api.machine-login-idempotency.f58.v1"

// machineLoginIdempotencyBinding binds a public Idempotency-Key to the exact
// tenant, method, credential, and reviewed plan using the server's secret-keyed
// digest. Only the digest reaches the recorder; the presented credential is
// wiped by machineLoginForTenant and never enters durable evidence (AN-5/AN-8).
func (a *API) machineLoginIdempotencyBinding(tenantID, method string, credential []byte, previewFingerprint, replaces string) (string, error) {
	if a.secrets == nil || a.secrets.be.CommandMAC == nil {
		return "", errors.New("api: server-keyed machine-login idempotency is unavailable")
	}
	parts := [][]byte{[]byte(tenantID), []byte(method), credential, []byte(previewFingerprint)}
	if replaces != "" {
		// Only a login that names a session binds it, so every other
		// login's binding reads as it did before A238-L9.
		parts = append(parts, []byte(replaces))
	}
	// Join once, including the optional session, so no growing buffer leaves
	// a copy of the credential behind. Each length is an eight-byte prefix.
	var lengths [5][8]byte
	var framed [10][]byte
	for i, part := range parts {
		binary.BigEndian.PutUint64(lengths[i][:], uint64(len(part)))
		framed[2*i], framed[2*i+1] = lengths[i][:], part
	}
	material := bytes.Join(framed[:2*len(parts)], nil)
	defer secret.Wipe(material)

	mac, err := a.secrets.be.CommandMAC([]byte(machineLoginIdempotencyDomain), material)
	if err != nil {
		return "", err
	}
	if len(mac) != 32 {
		secret.Wipe(mac)
		return "", errors.New("api: machine-login idempotency MAC has invalid length")
	}
	defer secret.Wipe(mac)
	return "sha256:" + hex.EncodeToString(mac), nil
}

// machineLoginStoredKey is the idempotency key a machine login stores: the
// caller's header key, hashed into a namespace only this route writes (C0297).
func machineLoginStoredKey(idempotencyKey string) string {
	return "machine-login:" + crypto.SHA256Hex([]byte(idempotencyKey))
}

// machineLogin authenticates a workload credential via the authmethod framework (F58)
// and returns a scoped, audited, tenant-scoped session. This route is PUBLIC (it is
// the entry point for an unauthenticated workload), so it carries no RBAC permission;
// the credential itself authenticates. X-Tenant-ID is only a lookup hint for the
// tenant-scoped method; token credentials MAC-bind the tenant and this handler
// rejects any header/credential mismatch (WIRE-002, AN-1).
func (a *API) machineLogin(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	// This is an unauthenticated credential-verification endpoint, which makes it
	// a brute-force surface: a caller can guess workload credentials as fast as
	// the network allows. Every other public/special route in the API runs this
	// check first — the six in auth.go do — and this one did not, which is the
	// kind of gap that only shows up when someone lists the public routes.
	//
	// It runs before the credential is looked at, so a refusal costs nothing and
	// is attributed to the source and tenant hint rather than disappearing into a
	// generic rejection.
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID := r.Header.Get("X-Tenant-ID")
	if tenantID == "" {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "X-Tenant-ID is required for machine login: send the X-Tenant-ID header (the CLI takes --tenant <tenant-id> or TRSTCTL_TENANT)"))
		return
	}
	if a.tenantCrypto != nil {
		err := a.tenantCrypto.WithTenant(r.Context(), tenantID, func(cipher tenantseal.Cipher) error {
			ctx := context.WithValue(r.Context(), tenantCipherCtxKey, cipher)
			a.machineLoginForTenant(w, r.WithContext(ctx), tenantID, idempotencyKey)
			return nil
		})
		if err != nil {
			a.writeError(w, err)
		}
		return
	}
	a.machineLoginForTenant(w, r, tenantID, idempotencyKey)
}

// machineLoginForTenant runs only after the public route's tenant hint has
// acquired the same shared custody fence used by authenticated routes. The
// presented credential still MAC-binds and authenticates the tenant; the hint
// never grants access by itself.
func (a *API) machineLoginForTenant(w http.ResponseWriter, r *http.Request, tenantID, idempotencyKey string) {
	var req machineLoginRequest
	defer func() { req.Credential.wipe() }()
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = "token"
	}
	binding, err := a.machineLoginIdempotencyBinding(tenantID, method, req.Credential, req.PreviewFingerprint, req.Replaces)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// C0297: this route is public, so the stored key must not be a value the
	// caller chose verbatim: a caller could hold a pending row under any key,
	// including one an internal receiver uses. Namespace and hash it, so a
	// public login can only ever occupy machine-login keys; the binding still
	// refuses a reused key carrying a different credential.
	if idempotencyKey != "" {
		idempotencyKey = machineLoginStoredKey(idempotencyKey)
	}
	a.mutatePublicTenantBound(w, r, tenantID, idempotencyKey, binding, func(ctx context.Context, resolvedTenantID string) (int, any, error) {
		if req.PreviewFingerprint != "" {
			methods, inventoryErr := a.machineAuthMethodInventory(ctx, resolvedTenantID)
			if inventoryErr != nil {
				return 0, nil, inventoryErr
			}
			var selected *machineAuthMethodInfo
			for index := range methods {
				if methods[index].Name == method {
					selected = &methods[index]
					break
				}
			}
			if selected == nil {
				return 0, nil, errStatus(http.StatusConflict, "the reviewed machine-login plan changed; review the method again")
			}
			expected, fingerprintErr := a.machineLoginPreviewFingerprint(resolvedTenantID, *selected, a.secrets.machineSessionTTL())
			if fingerprintErr != nil {
				return 0, nil, fingerprintErr
			}
			if req.PreviewFingerprint != expected {
				return 0, nil, errStatus(http.StatusConflict, "the reviewed machine-login plan changed; review the method again")
			}
		}

		mgr, managerErr := a.secrets.authManager(ctx, resolvedTenantID)
		if managerErr != nil {
			if errors.Is(managerErr, errMachineLoginNotConfigured) {
				return 0, nil, errStatus(http.StatusServiceUnavailable, "machine login is not configured")
			}
			return 0, nil, managerErr
		}
		sess, loginErr := mgr.Login(ctx, method, []byte(req.Credential))
		if errors.Is(loginErr, store.ErrSingleUseLimitReached) {
			// M4-L2: the token passed every check, but the tenant's live
			// single-use records are at their limit; it is not used up.
			return 0, nil, loginErr
		}
		if errors.Is(loginErr, authmethod.ErrAuditUnavailable) {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "machine login audit unavailable; retry")
		}
		if loginErr != nil || sess.TenantID != resolvedTenantID || len(sess.Scopes) == 0 {
			// Never echo the credential or the verifier's failure detail.
			detail := "machine login failed"
			var refused *authmethod.Refused
			if errors.As(loginErr, &refused) {
				detail = auditsink.RefusalSentence(detail, refused.Class, refused.Reference)
			}
			return 0, nil, errStatus(http.StatusUnauthorized, detail)
		}
		if scopeErr := a.validatePermissionScopes(sess.Scopes); scopeErr != nil {
			// Configuration and signed claims are still untrusted input at this
			// boundary. Unknown/blank permissions must not mint an inert or
			// accidentally future-valid bearer, and the public response stays generic.
			return 0, nil, errStatus(http.StatusUnauthorized, "machine login failed")
		}
		if !a.machineSessionLedgerReady() {
			return 0, nil, errors.New("api: machine session ledger and token verifier are unavailable")
		}
		var rawToken []byte
		// The final admission lock is shared with the disable command across
		// replicas. Verification stays outside it; the session event is appended
		// while it is held, so its source order precedes a later disable claim.
		// The append is bound to the admission transaction: the served log stages
		// the session event's projection in this transaction, and that projection
		// takes the member-subject lock the admission already holds. Staging it on
		// a second session would wait on that lock for the full deadline.
		var started events.Event
		admissionErr := a.secrets.be.Store.WithMachineAuthMethodAdmissionEventTx(ctx, resolvedTenantID, method, sess.Principal, func(eventCtx context.Context, _ pgx.Tx) error {
			var tokenHash string
			var tokenErr error
			rawToken, tokenHash, tokenErr = apiauth.GenerateAPIToken()
			if tokenErr != nil {
				return tokenErr
			}
			started, tokenErr = a.appendMachineSession(eventCtx, resolvedTenantID, sess, tokenHash)
			return tokenErr
		})
		if admissionErr != nil {
			secret.Wipe(rawToken)
			if errors.Is(admissionErr, store.ErrMachineAuthMethodDisabled) || errors.Is(admissionErr, store.ErrTenantMemberOffboarded) {
				return 0, nil, errStatus(http.StatusUnauthorized, "machine login failed")
			}
			return 0, nil, admissionErr
		}
		// One event projects both the ledger and hashed bearer. A failed
		// projection returns no raw token; replay may later restore only its
		// unusable hash, never an unknown bearer value.
		if err := projections.New(a.secrets.be.Store).Apply(ctx, started); err != nil {
			secret.Wipe(rawToken)
			return 0, nil, err
		}
		response := &machineLoginResponse{
			SessionID: sess.ID, Principal: sess.Principal, Method: sess.Method,
			Scopes: sess.Scopes, ExpiresAt: sess.ExpiresAt, Token: secretJSONBytes(rawToken),
		}
		if req.Replaces != "" && req.Replaces != sess.ID {
			response.Replaced = a.replaceEarlierMachineSession(ctx, resolvedTenantID, req.Replaces, sess.Principal, sess.Method)
		}
		return http.StatusOK, response, nil
	})
}

// replaceEarlierMachineSession ends an earlier session of the principal a
// login has just authenticated (A238-L9). A client that kept a session's ID
// but lost its token, such as a restarted CSI plugin whose memory went, names
// it on its next login, and that fresh proof of the same principal stands in
// for the lost bearer: like ending itself, it gives up only that principal's
// own authority. A session of another principal or method, one already ended
// or expired, or one that isn't there is left as it is. Ending is best effort:
// the login has already succeeded, and its token is returned either way.
func (a *API) replaceEarlierMachineSession(ctx context.Context, tenantID, id, principal, method string) bool {
	earlier, err := a.secrets.be.Store.GetMachineSession(ctx, tenantID, id)
	if err != nil || earlier.Principal != principal || earlier.Method != method || earlier.Status == store.MachineSessionStatusRevoked {
		return false
	}
	if !earlier.ExpiresAt.IsZero() && !time.Now().Before(earlier.ExpiresAt) {
		return false
	}
	// The principal ends its own session, as a self-end does: the ledger
	// names it as the one that revoked the session.
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: principal})
	_, _, err = a.endMachineSession(ctx, tenantID, id, "machine session replaced by a new login of its principal", "machine session not found")
	return err == nil
}

var errMachineLoginNotConfigured = errors.New("machine login is not configured")

/* ---- machine auth-method projection (C-S2, DA-02) ------------------------ */

// machineAuthMethodInfo is the allow-listed, secret-free projection of one
// configured machine-login method. Fields are hand-copied per concrete type —
// never json.Marshal a raw authmethod.Method: several carry secret-shaped
// material (TokenMethod.Secret, verification JWKS) that must not cross the API
// boundary (AN-8). JWKS presence is projected as a boolean only.
type machineAuthMethodInfo struct {
	Name                   string              `json:"name"`
	Type                   string              `json:"type"`
	Source                 string              `json:"source"`
	Issuer                 string              `json:"issuer,omitempty"`
	Audience               string              `json:"audience,omitempty"`
	ServerID               string              `json:"server_id,omitempty"`
	TenantClaim            string              `json:"tenant_claim,omitempty"`
	SubjectClaim           string              `json:"subject_claim,omitempty"`
	ScopesClaim            string              `json:"scopes_claim,omitempty"`
	PrincipalPrefix        string              `json:"principal_prefix,omitempty"`
	Scopes                 []string            `json:"scopes,omitempty"`
	ScopesByPrincipal      map[string][]string `json:"scopes_by_principal,omitempty"`
	BoundSubjects          []string            `json:"bound_subjects,omitempty"`
	BoundClaims            map[string][]string `json:"bound_claims,omitempty"`
	AllowedNamespaces      []string            `json:"allowed_namespaces,omitempty"`
	AllowedServiceAccounts []string            `json:"allowed_service_accounts,omitempty"`
	AllowedProjects        []string            `json:"allowed_projects,omitempty"`
	AllowedAzureTenants    []string            `json:"allowed_azure_tenants,omitempty"`
	AllowedAccounts        []string            `json:"allowed_accounts,omitempty"`
	AllowedARNs            []string            `json:"allowed_arns,omitempty"`
	RequiredClaims         map[string]string   `json:"required_claims,omitempty"`
	JWKSConfigured         bool                `json:"jwks_configured"`
	AllowUnexpiring        bool                `json:"allow_unexpiring,omitempty"`
	// AllowTokenReuse (kubernetes, gcp, azure; A238-L8): the operator let the
	// same token log in again until it expires; otherwise each logs in once.
	AllowTokenReuse bool `json:"allow_token_reuse,omitempty"`
	// ExchangeUses (M4-L4) is how many token exchanges one subject token of
	// the method may make before it expires; absent means one.
	ExchangeUses int `json:"exchange_uses,omitempty"`
	// ExchangeAudiences limits what a token exchange may ask for; absent means
	// any audience.
	ExchangeAudiences []authmethod.AudienceRule `json:"exchange_audiences,omitempty"`
	// Disabled reflects the event-sourced per-tenant overlay (C-S3): a
	// disabled method is refused by the login exchange until re-enabled.
	Disabled bool `json:"disabled,omitempty"`
}

func sortedBoolKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func copyScopesByPrincipal(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]string, len(m))
	for principal, scopes := range m {
		out[principal] = append([]string(nil), scopes...)
	}
	return out
}

func copyRequiredClaims(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// machineAuthMethodProjection allow-lists the non-secret configuration of one
// concrete method. Unknown method types degrade to name/type only rather than
// risking reflection over unvetted fields.
// exchangeUsesView is a method's exchange_uses as the view names it: absent
// (zero) for the default single use (M4-L4).
func exchangeUsesView(uses int) int {
	if uses <= 1 {
		return 0
	}
	return uses
}

func machineAuthMethodProjection(m authmethod.Method, source string) machineAuthMethodInfo {
	info := machineAuthMethodInfo{Name: m.Name(), Type: m.Name(), Source: source}
	switch v := m.(type) {
	case authmethod.TokenMethod:
		info.Type = "token"
		info.Audience = v.Audience
		info.AllowUnexpiring = v.AllowUnexpiring
		info.Scopes = append([]string(nil), v.DefaultScopes...)
		info.ScopesByPrincipal = copyScopesByPrincipal(v.Scopes)
	case authmethod.OIDCMethod:
		info.BoundSubjects, info.BoundClaims = v.BoundSubjects, v.BoundClaims
		info.ExchangeUses, info.ExchangeAudiences = exchangeUsesView(v.ExchangeUses), v.ExchangeAudiences
		info.Type = "oidc"
		info.Issuer = v.Issuer
		info.Audience = v.Audience
		info.TenantClaim = v.TenantClaim
		info.Scopes = append([]string(nil), v.Scopes...)
		info.ScopesClaim = v.ScopesClaim
		info.PrincipalPrefix = v.PrincipalPrefix
		info.RequiredClaims = copyRequiredClaims(v.RequiredClaims)
		info.JWKSConfigured = len(v.JWKS.Keys) > 0
	case authmethod.JWTMethod:
		info.BoundSubjects, info.BoundClaims = v.BoundSubjects, v.BoundClaims
		info.ExchangeUses, info.ExchangeAudiences = exchangeUsesView(v.ExchangeUses), v.ExchangeAudiences
		info.Type = "jwt"
		info.Issuer = v.Issuer
		info.Audience = v.Audience
		info.TenantClaim = v.TenantClaim
		info.SubjectClaim = v.SubjectClaim
		info.ScopesClaim = v.ScopesClaim
		info.PrincipalPrefix = v.PrincipalPrefix
		info.Scopes = append([]string(nil), v.Scopes...)
		info.RequiredClaims = copyRequiredClaims(v.RequiredClaims)
		info.JWKSConfigured = len(v.JWKS.Keys) > 0
	case authmethod.KubernetesSATMethod:
		info.ExchangeUses, info.ExchangeAudiences = exchangeUsesView(v.ExchangeUses), v.ExchangeAudiences
		info.Type = "kubernetes"
		info.Issuer = v.Issuer
		info.Audience = v.Audience
		info.TenantClaim = v.TenantClaim
		info.AllowedNamespaces = sortedBoolKeys(v.AllowedNamespaces)
		info.AllowedServiceAccounts = sortedBoolKeys(v.AllowedServiceAccounts)
		info.Scopes = append([]string(nil), v.Scopes...)
		info.JWKSConfigured = len(v.JWKS.Keys) > 0
		info.AllowTokenReuse = v.AllowTokenReuse
	case authmethod.GCPMethod:
		info.ExchangeUses, info.ExchangeAudiences = exchangeUsesView(v.ExchangeUses), v.ExchangeAudiences
		info.Type = "gcp"
		info.Issuer = v.Issuer
		info.Audience = v.Audience
		info.TenantClaim = v.TenantClaim
		info.AllowedProjects = sortedBoolKeys(v.AllowedProjects)
		info.Scopes = append([]string(nil), v.Scopes...)
		info.JWKSConfigured = len(v.JWKS.Keys) > 0
		info.AllowTokenReuse = v.AllowTokenReuse
	case authmethod.AzureMethod:
		info.ExchangeUses, info.ExchangeAudiences = exchangeUsesView(v.ExchangeUses), v.ExchangeAudiences
		info.Type = "azure"
		info.Issuer = v.Issuer
		info.Audience = v.Audience
		info.TenantClaim = v.TenantClaim
		info.SubjectClaim = v.PrincipalClaim
		info.AllowedAzureTenants = sortedBoolKeys(v.AllowedAzureTenants)
		info.Scopes = append([]string(nil), v.Scopes...)
		info.JWKSConfigured = len(v.JWKS.Keys) > 0
		info.AllowTokenReuse = v.AllowTokenReuse
	case authmethod.AWSIAMMethod:
		info.Type = "aws-iam"
		info.ServerID = v.ServerID
		info.AllowedAccounts = sortedBoolKeys(v.AllowedAccounts)
		info.AllowedARNs = sortedBoolKeys(v.AllowedARNs)
		info.Scopes = append([]string(nil), v.Scopes...)
	}
	return info
}

// listMachineAuthMethods serves GET /api/v1/secrets/auth-methods (C-S2,
// DA-02): a read-only, tenant-scoped projection of exactly the method set the
// machine-login exchange composes in authManager — the builtin token method
// (when AuthSecret is configured) plus the per-tenant config factory. Methods
// remain declared in server config; this endpoint projects, it does not edit.
func (a *API) listMachineAuthMethods(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	items, err := a.machineAuthMethodInventory(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

/* ---- machine session ledger + method overlay (C-S3, DA-02) ---------------- */

// machineSessionInfo is the ledger row served to the console. "expired" is a
// display status computed from expires_at; the projection stores only
// active/revoked so the ledger needs no expiry worker.
type machineSessionInfo struct {
	ID string `json:"id"`
	// SessionID repeats ID under the name the login response uses.
	SessionID string     `json:"session_id"`
	Principal string     `json:"principal"`
	Method    string     `json:"method"`
	Scopes    []string   `json:"scopes,omitempty"`
	Status    string     `json:"status"`
	IssuedAt  time.Time  `json:"issued_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`
}

func machineSessionDisplay(m store.MachineSession, now time.Time) machineSessionInfo {
	status := m.Status
	if status == store.MachineSessionStatusActive && now.After(m.ExpiresAt) {
		status = "expired"
	}
	return machineSessionInfo{
		ID: m.ID, SessionID: m.ID, Principal: m.Principal, Method: m.Method, Scopes: m.Scopes,
		Status: status, IssuedAt: m.IssuedAt, ExpiresAt: m.ExpiresAt,
		RevokedAt: m.RevokedAt, RevokedBy: m.RevokedBy,
	}
}

func machineSessionLedgerDisabledProblem() *problem.Problem {
	return problem.New(http.StatusNotFound, "machine session ledger requires the event log and datastore")
}

// machineSessionLedgerReady reports whether the event-sourced ledger can be
// served: it needs both the event log (append) and the store (projection).
func (a *API) machineSessionLedgerReady() bool {
	return a.secrets != nil && a.store != nil && a.secrets.be.Store == a.store && a.log != nil && a.orch != nil
}

// appendMachineSession records the final admission in the event log while the
// per-method lock is held. The caller projects after releasing that lock.
func (a *API) appendMachineSession(ctx context.Context, tenantID string, sess authmethod.Session, tokenHash string) (events.Event, error) {
	if !a.machineSessionLedgerReady() {
		return events.Event{}, errors.New("api: machine session ledger and token verifier are unavailable")
	}
	if strings.TrimSpace(tokenHash) == "" {
		return events.Event{}, errors.New("api: machine session bearer hash is required")
	}
	payload, err := json.Marshal(projections.MachineSessionStarted{
		ID: sess.ID, Principal: sess.Principal, Method: sess.Method,
		Scopes: sess.Scopes, IssuedAt: sess.IssuedAt, ExpiresAt: sess.ExpiresAt,
		TokenHash: tokenHash,
	})
	if err != nil {
		return events.Event{}, err
	}
	return a.log.Append(ctx, events.Event{Type: projections.EventMachineSessionStarted, TenantID: tenantID, Data: payload})
}

// listMachineSessions serves GET /api/v1/secrets/sessions (C-S3, DA-02): the
// issued-session ledger, newest first. It never returns bearer material.
func (a *API) listMachineSessions(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	if !a.machineSessionLedgerReady() {
		a.writeProblem(w, machineSessionLedgerDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "limit must be an integer"))
			return
		}
		limit = parsed
	}
	sessions, err := a.secrets.be.Store.ListMachineSessions(r.Context(), tenantID, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	now := time.Now().UTC()
	items := make([]machineSessionInfo, 0, len(sessions))
	for _, m := range sessions {
		items = append(items, machineSessionDisplay(m, now))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

// revokeMachineSession serves POST /api/v1/secrets/sessions/{id}/revoke
// (C-S3): an idempotent, event-sourced revocation of both the ledger row and
// the linked API bearer verifier. Current sessions use the API-token revocation
// command so bearer admission is denied before the event append. Legacy
// ledger-only sessions have no bearer and keep their original event type.
//
//trstctl:mutation
func (a *API) revokeMachineSession(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	if !a.machineSessionLedgerReady() {
		a.writeProblem(w, machineSessionLedgerDisabledProblem())
		return
	}
	id := r.PathValue("id")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if id == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "session id is required")
		}
		token, err := a.secrets.be.Store.GetAPIToken(ctx, tenantID, id)
		if err != nil && !store.IsNotFound(err) {
			return 0, nil, err
		}
		if err == nil && token.RevokedAt == nil {
			if err := a.requireTokenRevocationAuthority(ctx, tenantID, token); err != nil {
				return 0, nil, err
			}
		}
		return a.endMachineSession(ctx, tenantID, id, "machine session revoked", "machine session not found")
	})
}

// revokeOwnMachineSession serves POST /api/v1/secrets/sessions/self/revoke
// (A238-L7): the machine session that presents the request ends itself. Any
// session may, whatever its scopes (a CSI volume's session holds only
// secrets:read and ends itself when the pod's volume goes), because the route
// ends only the bearer it is called with: it names no session, so a caller
// can't end another one, and giving up its own authority widens nothing.
// Another credential (an operator's API token, a browser session) is not a
// machine session: 404, and it is left as it was. Once ended, the bearer no
// longer authenticates, so a retry after a lost answer is refused 401 rather
// than replayed.
func (a *API) revokeOwnMachineSession(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	if !a.machineSessionLedgerReady() {
		a.writeProblem(w, machineSessionLedgerDisabledProblem())
		return
	}
	id, ok := a.presentedAPITokenID(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusNotFound, "no machine session presents this request"))
		return
	}
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		return a.endMachineSession(ctx, tenantID, id, "machine session ended by itself", "the presented credential is not a machine session")
	})
}

// presentedAPITokenID is the ID of the API token the request presents as its
// bearer, when it presents a live one.
func (a *API) presentedAPITokenID(r *http.Request) (string, bool) {
	tok := bearerTokenBytes(r)
	defer secret.Wipe(tok)
	if a.store == nil || !bytes.HasPrefix(tok, []byte(apiauth.TokenPrefix)) {
		return "", false
	}
	hash, err := apiauth.HashAPIToken(tok)
	if err != nil {
		return "", false
	}
	rec, err := a.store.LookupAPITokenByHash(r.Context(), hash)
	if err != nil || rec.ID == "" {
		return "", false
	}
	return rec.ID, true
}

// endMachineSession revokes machine session id and its bearer, and returns
// the session as it now reads. A session already ended reads as it is. Whether the caller
// may end this session is the caller's to check: a login that replaces its own earlier
// session has no signed-in principal to check.
func (a *API) endMachineSession(ctx context.Context, tenantID, id, reason, notFound string) (int, any, error) {
	session, err := a.secrets.be.Store.GetMachineSession(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return 0, nil, errStatus(http.StatusNotFound, notFound)
	}
	if err != nil {
		return 0, nil, err
	}
	token, tokenErr := a.secrets.be.Store.GetAPIToken(ctx, tenantID, id)
	if tokenErr != nil && !store.IsNotFound(tokenErr) {
		return 0, nil, tokenErr
	}
	if tokenErr == nil && token.RevokedAt == nil {
		// One shared first-writer command denies the bearer before NATS
		// publication. Its projection also closes the machine-session ledger.
		if err := a.orch.RevokeAPIToken(ctx, tenantID, id, reason); err != nil {
			return 0, nil, err
		}
	} else if session.Status != store.MachineSessionStatusRevoked {
		// Pre-bearer ledger rows, or a historically revoked token whose
		// ledger was left active, have no usable authority to fence.
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		payload, err := json.Marshal(projections.MachineSessionRevoked{ID: id, RevokedBy: principal.Subject, RevokedAt: time.Now().UTC()})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.log.Append(ctx, events.Event{Type: projections.EventMachineSessionRevoked, TenantID: tenantID, Data: payload})
		if err != nil {
			return 0, nil, err
		}
		if err := projections.New(a.secrets.be.Store).Apply(ctx, ev); err != nil {
			return 0, nil, err
		}
	}
	updated, err := a.secrets.be.Store.GetMachineSession(ctx, tenantID, id)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, machineSessionDisplay(updated, time.Now().UTC()), nil
}

// machineAuthMethodOverrideResponse acknowledges a disable/enable overlay
// change.
type machineAuthMethodOverrideResponse struct {
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
}

// setMachineAuthMethodOverride is the shared disable/enable implementation:
// validate the configured method, claim the durable admission fence, then
// publish and project its exact first event (AN-2). Login and preview consult
// that fence even while the read-model projection is delayed.
func (a *API) setMachineAuthMethodOverride(w http.ResponseWriter, r *http.Request, idempotencyKey string, disable bool) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	if !a.machineSessionLedgerReady() {
		a.writeProblem(w, machineSessionLedgerDisabledProblem())
		return
	}
	name := r.PathValue("name")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if name == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "method name is required")
		}
		known := map[string]bool{}
		if len(a.secrets.be.AuthSecret) > 0 && a.secrets.be.AuthTokenTenantID == tenantID && len(a.secrets.be.AuthTokenScopes) > 0 {
			known["token"] = true
		}
		if a.secrets.be.MachineAuthMethods != nil {
			for _, m := range a.secrets.be.MachineAuthMethods(tenantID) {
				if m != nil {
					known[m.Name()] = true
				}
			}
		}
		if !known[name] {
			return 0, nil, errStatus(http.StatusNotFound, "no such configured machine-auth method")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if err := a.orch.SetMachineAuthMethodOverride(ctx, tenantID, name, principal.Subject, disable); err != nil {
			if errors.Is(err, store.ErrIdempotencyConflict) {
				return 0, nil, errStatus(http.StatusConflict,
					"a prior machine-auth method change is pending; retry it or wait for recovery")
			}
			return 0, nil, err
		}
		return http.StatusOK, machineAuthMethodOverrideResponse{Name: name, Disabled: disable}, nil
	})
}

// disableMachineAuthMethod serves POST /api/v1/secrets/auth-methods/{name}/disable.
//
//trstctl:mutation
func (a *API) disableMachineAuthMethod(w http.ResponseWriter, r *http.Request) {
	a.setMachineAuthMethodOverride(w, r, r.Header.Get("Idempotency-Key"), true)
}

// enableMachineAuthMethod serves POST /api/v1/secrets/auth-methods/{name}/enable.
//
//trstctl:mutation
func (a *API) enableMachineAuthMethod(w http.ResponseWriter, r *http.Request) {
	a.setMachineAuthMethodOverride(w, r, r.Header.Get("Idempotency-Key"), false)
}

// ---- per-request framework construction (tenant-scoped, AN-1) --------------

// secretFetcher returns a secretsdk.Fetcher that unseals the tenant's stored secret
// by name. It is the SDK's tenant-scoped lease engine for the served read (F64): a
// revoked/absent secret surfaces as an error here, which the SDK turns into a
// fail-safe miss.
func (s *secretsService) secretFetcher(tenantID string, observe ...func(version int)) secretsdk.Fetcher {
	return fetcherFunc(func(ctx context.Context, path string) ([]byte, time.Time, error) {
		rec, err := s.be.Store.GetSecret(ctx, tenantID, path)
		if err != nil {
			return nil, time.Time{}, err
		}
		plain, err := s.open(ctx, tenantID, rec.Sealed, sealAAD(tenantID, path))
		if err != nil {
			return nil, time.Time{}, err
		}
		// A reader that returns the version gets the one this value was
		// unsealed from, never a second read's (A240).
		for _, record := range observe {
			record(rec.Version)
		}
		// A stored application secret has no intrinsic expiry; give the SDK a short
		// freshness window so it re-fetches (and re-checks existence) promptly.
		return plain, time.Now().Add(30 * time.Second), nil
	})
}

// fetcherFunc adapts a func to secretsdk.Fetcher.
type fetcherFunc func(ctx context.Context, path string) ([]byte, time.Time, error)

// resolveCA returns the issuing CA cert DER and signer, or (nil, nil) when no CA is
// provisioned (the dynamic PKI secret is then unavailable, fail closed).
func (s *secretsService) resolveCA() ([]byte, crypto.DigestSigner) {
	if s.be.CA == nil {
		return nil, nil
	}
	return s.be.CA()
}

// pkiSignTimeout bounds one signer call made for a PKI secret (N0103).
const pkiSignTimeout = 30 * time.Second

// pkiProvider builds a per-tenant PKIProvider over the issuing CA, wiring the
// revocation sink so issuance/revocation are recorded on the served pipeline
// (GAP-005). The leaf key is generated AND returned by Generate (GAP-004).
func (s *secretsService) pkiProvider(ctx context.Context, tenantID string, caCertDER []byte, caSigner crypto.DigestSigner, keyGuard func(context.Context, []byte) error) *pkisecret.PKIProvider {
	profile := pkisecret.Profile{Name: "secrets-api", MaxTTL: 30 * 24 * time.Hour}
	// N0103: a stuck signer must not hold the request open. The provider
	// itself clamps leaves to the issuer and refuses timeStamping, and the leaf
	// carries the deployment's CRL/OCSP/AIA pointers and policy OIDs.
	opts := []pkisecret.Option{pkisecret.WithSubjectKeyGuard(keyGuard), pkisecret.WithSignTimeout(pkiSignTimeout)}
	if s.be.RevocationPointers != nil {
		opts = append(opts, pkisecret.WithLeafProfile(s.be.RevocationPointers(tenantID)))
	}
	if s.be.RevocationSink != nil {
		opts = append(opts, pkisecret.WithRevocationSink(tenantID, s.be.CAID, s.be.RevocationSink))
	}
	// This gate runs for the common name and every DNS SAN in both preview and
	// execution. A database read error or missing operator grant refuses before
	// the PKI provider reaches the signer. One-tenant evaluation keeps the
	// existing default until the deployment adds a second tenant.
	nameGate := func(name string) (bool, string) {
		if s.be.Store == nil {
			return false, "tenant registry unavailable"
		}
		count, err := s.be.Store.TenantCountUpToTwo(ctx)
		if err != nil || count == 0 {
			return false, "tenant registry unavailable"
		}
		names, err := s.be.DNSNames.For(ctx, tenantID)
		if err != nil {
			return false, "tenant DNS names unavailable"
		}
		if count == 1 && !names.Shared {
			return true, ""
		}
		if !names.Allows(name) {
			return false, "outside the DNS names assigned to this organization"
		}
		return true, ""
	}
	return pkisecret.NewPKIProvider(caCertDER, caSigner, profile, nameGate, opts...)
}

// authManager builds a per-tenant authmethod.Manager with the configured machine
// login methods (F58). Each method is tenant-scoped at construction so a session is
// bound to this tenant (AN-1).
func (s *secretsService) authManager(ctx context.Context, tenantID string) (*authmethod.Manager, error) {
	ttl := s.machineSessionTTL()
	methods := make([]authmethod.Method, 0, 1)
	configuredSomewhere := len(s.be.AuthSecret) > 0 || s.be.MachineAuthMethods != nil
	if len(s.be.AuthSecret) > 0 && s.be.AuthTokenTenantID == tenantID && len(s.be.AuthTokenScopes) > 0 {
		methods = append(methods, authmethod.TokenMethod{
			Secret: s.be.AuthSecret, TenantID: tenantID,
			DefaultScopes: append([]string(nil), s.be.AuthTokenScopes...),
		})
	}
	if s.be.MachineAuthMethods != nil {
		methods = append(methods, s.be.MachineAuthMethods(tenantID)...)
	}
	// C-S3 (DA-02): the event-sourced per-tenant disable overlay is enforced
	// here, at the exchange itself. Overlay read errors fail closed — refusing
	// logins beats accepting a credential against a disabled method.
	if s.be.Store != nil {
		disabled, err := s.be.Store.DisabledMachineAuthMethods(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if len(disabled) > 0 {
			kept := methods[:0]
			for _, m := range methods {
				if !disabled[m.Name()] {
					kept = append(kept, m)
				}
			}
			methods = kept
		}
	}
	if len(methods) == 0 {
		if !configuredSomewhere {
			return nil, errMachineLoginNotConfigured
		}
		// A public login route must not reveal whether another tenant owns the
		// configured method or whether this tenant disabled it. An empty manager
		// turns either case into the same generic 401 as a bad credential.
	}
	return authmethod.New(authmethod.Config{
		TenantID: tenantID,
		Methods:  methods,
		Audit:    s.be.Audit,
		TTL:      ttl,
	})
}

// auditSecret records a secret/share/pki event (AN-2) carrying ONLY non-secret
// metadata (name/version) — never a value, key, or token (AN-8). Best-effort: a
// dropped audit increments the dropped-event counter (CODE-001) but does not fail the
// already-committed state change.
func (a *API) auditSecret(ctx context.Context, eventType, tenantID, name string, version int) {
	if a.secrets == nil || a.secrets.be.Audit == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{"name": name, "version": version})
	_ = auditsink.Emit(ctx, a.secrets.be.Audit, nil, eventType, tenantID, payload)
}

func (a *API) auditShare(ctx context.Context, eventType, tenantID, shareID, tokenHash string) {
	if a.secrets == nil || a.secrets.be.Audit == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{"share_id": shareID, "token_sha256": tokenHash})
	_ = auditsink.Emit(ctx, a.secrets.be.Audit, nil, eventType, tenantID, payload)
}

// auditSecretVersion records the sealed version-written event. The payload contains
// ciphertext only, never the plaintext value; it is what lets the version-history
// projection be rebuilt without exposing a secret (AN-2/AN-8).
func (a *API) auditSecretVersion(ctx context.Context, tenantID string, rec store.Secret, recoveredFrom *int) {
	if a.secrets == nil || a.secrets.be.Audit == nil {
		return
	}
	payload := map[string]any{"name": rec.Name, "version": rec.Version, "sealed": rec.Sealed, "written_at": rec.UpdatedAt}
	if recoveredFrom != nil {
		payload["recovered_from_version"] = *recoveredFrom
	}
	data, _ := json.Marshal(payload)
	_ = auditsink.Emit(ctx, a.secrets.be.Audit, nil, "secret.version.written", tenantID, data)
}

// secretsDisabledProblem is returned when the secrets surface was not wired
// (WithSecrets not given). It fails closed with a clear, non-leaking message.
func secretsDisabledProblem() *problem.Problem {
	return problem.New(http.StatusNotFound, "secrets surface is not enabled")
}

// splitCertKeyPEM splits a PEM bundle (CERTIFICATE block(s) then a PRIVATE KEY block)
// into the certificate PEM and the private key PEM. pkisecret returns the
// concatenation; the served response presents them as distinct fields.
func splitCertKeyPEM(bundle []byte) (certPEM, keyPEM []byte) {
	rest := bundle
	for {
		blk, tail := pem.Decode(rest)
		if blk == nil {
			break
		}
		encoded := pem.EncodeToMemory(blk)
		if blk.Type == "PRIVATE KEY" || blk.Type == "EC PRIVATE KEY" || blk.Type == "RSA PRIVATE KEY" {
			keyPEM = append(keyPEM, encoded...)
		} else {
			certPEM = append(certPEM, encoded...)
		}
		rest = tail
	}
	return certPEM, keyPEM
}

// CurrentApplicationSecret reads an application secret's current value and
// version for the control plane itself: a vaulted PAM account's gateway
// sign-in (A261). The caller wipes the value.
func (a *API) CurrentApplicationSecret(ctx context.Context, tenantID, name string) ([]byte, int, error) {
	if a.secrets == nil {
		return nil, 0, errors.New("api: the secrets API is not enabled")
	}
	rec, err := a.secrets.be.Store.GetSecret(ctx, tenantID, name)
	if err != nil {
		return nil, 0, err
	}
	plain, err := a.secrets.open(ctx, tenantID, rec.Sealed, sealAAD(tenantID, name))
	if err != nil {
		return nil, 0, err
	}
	return plain, rec.Version, nil
}

// requirePKISecretIssuer holds the dynamic PKI secret routes to the permission
// that governs platform-CA issuance elsewhere (N0104): secrets:write alone no
// longer mints a certificate, so a custom role cannot bypass the certs:request
// versus certs:issue split.
func (a *API) requirePKISecretIssuer(w http.ResponseWriter, r *http.Request) bool {
	principal, err := a.principal(r)
	if err != nil || !principal.Can(authz.CertsIssue, authz.Scope{TenantID: principal.TenantID}) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "issuing a PKI secret needs certs:issue as well as secrets:write"))
		return false
	}
	if err := a.checkABAC(r.Context(), r, principal, authz.CertsIssue, authz.Scope{TenantID: principal.TenantID}); err != nil {
		a.writeError(w, err)
		return false
	}
	return true
}
