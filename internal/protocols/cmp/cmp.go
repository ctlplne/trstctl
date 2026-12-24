// SPDX-License-Identifier: BUSL-1.1

// Package cmp implements the RFC 4210 / CMPv3 enrollment server (the p10cr flow) over
// HTTP (RFC 6712), for 5G/telco and industrial PKI. Issuance is profile-gated (S8.1),
// idempotent and outbox-mediated through the injected Enroller (AN-5/AN-6), audited
// (AN-2), and bulkheaded (AN-7). All ASN.1/CMS handling lives behind the crypto boundary
// (internal/crypto; AN-3); this package only moves bytes and enforces the platform gates.
package cmp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/protocols/bodylimit"
)

// Enroller brokers a CMP enrollment to the platform issuance path: validate the CSR
// against profileName (S8.1) and mint idempotently (AN-5/AN-6). Same contract as EST/SCEP.
type Enroller interface {
	Enroll(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) (leafDER []byte, err error)
}

// Server serves CMP over HTTP under /cmp.
type Server struct {
	enroller                   Enroller
	caCertDER                  []byte
	caKeyPKCS8                 []byte
	profile                    string
	pool                       *bulkhead.Pool
	log                        *events.Log
	verifyCSR                  func([]byte) error
	inspectCSR                 func([]byte) (crypto.CSRInfo, error)
	checkProtectionCertificate func(context.Context, *crypto.CMPRequest) (context.Context, error)
	onFailure                  func(context.Context, enrollmentdiag.Diagnosis)
	refusalCause               func(error) enrollmentdiag.Cause
	responseIdentity           func() (certDER []byte, signer crypto.DigestSigner)
	responseChain              func() [][]byte
	mux                        *http.ServeMux

	// clientAnchors is the PRE-PARSED trust-anchor set a PKIMessage's
	// protection identity must chain to — parsed once at New, opaque so this
	// package never imports crypto/x509 (AN-3, E3/V33). anchorsErr records a
	// construction-time parse failure; requests then fail closed as
	// unavailable. allowAnonymous is settable ONLY from the export_test seam
	// (AUD-201 follow-up H2/V18): the accept-everything escape hatch cannot be
	// linked into a production build, matching the acme dvmethod precedent.
	clientAnchors  *crypto.CMPTrustAnchors
	anchorsErr     error
	bindPolicy     crypto.CMPBindPolicy
	allowAnonymous bool
}

// Config wires a Server. CACertDER/CAKeyPKCS8 sign the CMP response protection. In
// the served composition this is the sealed protocol RA transport identity, not the
// issuing CA key.
type Config struct {
	Enroller    Enroller
	CACertDER   []byte
	CAKeyPKCS8  []byte
	ProfileName string
	Pool        *bulkhead.Pool // AN-7; nil runs inline
	Log         *events.Log    // AN-2; nil disables audit
	// CSRVerifier is the feature-neutral production seam for subject algorithms
	// not yet understood by the Go toolchain, mirroring EST's. It verifies only
	// the carried PKCS#10; PKIMessage protection is always verified by the core
	// parser. Nil uses the strict internal/crypto classical parser.
	CSRVerifier func([]byte) error
	// CSRInspector reads the carried CSR's names for the identity-binding
	// policy through the same PQC-aware seam, so a pure ML-DSA request that
	// the verifier accepted is bound on its parsed names instead of being
	// re-parsed by the core parser. Nil binds through the core parser.
	CSRInspector func([]byte) (crypto.CSRInfo, error)
	// CheckProtectionCertificate checks current standing after the protected
	// message and trust chain verify, before the enroller can mint a leaf.
	CheckProtectionCertificate func(context.Context, *crypto.CMPRequest) (context.Context, error)
	// ClientTrustAnchorsDER are the anchors a PKIMessage's protection identity
	// must chain to. CMP carries that identity in the message's own extraCerts,
	// so without anchors the protection check proves only that the sender signed
	// their own message — a self-signed pair is sufficient to enroll. Empty means
	// the caller has NO credential check and every request is trusted; the served
	// endpoint refuses to start in that state (see New).
	ClientTrustAnchorsDER [][]byte
	// AllowRAEnrollment is the explicit RFC 4210 registration-authority
	// opt-in (AUD-201 follow-up H1/V22). OFF by default: the CSR's subject and
	// SANs must be authorized by the AUTHENTICATED protection identity, so a
	// stolen device credential can renew only itself. ON, an authenticated
	// client may request certificates for third parties — a deployment
	// decision (protocols.cmp_allow_ra_enrollment), never an accident.
	AllowRAEnrollment bool
	// FailureDiagnosis receives typed, secret-free refusal evidence for the
	// served assembly's tenant-scoped durable projection. It never receives a
	// request body, CSR, certificate, key, or raw parser error.
	FailureDiagnosis func(context.Context, enrollmentdiag.Diagnosis)
	// RefusalCause identifies typed issuer policy failures for the operator
	// without returning policy details on the client connection.
	RefusalCause func(error) enrollmentdiag.Cause
	// ResponseIdentity, when set, supplies per response the certificate and
	// signer that protect it, and replaces CACertDER and CAKeyPKCS8 (C0153,
	// C0156). The served composition returns a CA-issued certificate whose
	// key the signer holds. A nil signer answers "unavailable".
	ResponseIdentity func() (certDER []byte, signer crypto.DigestSigner)
	// ResponseChain, when set, supplies the certificates that follow the
	// response-signing certificate in extraCerts: the CA that issued it and
	// the CAs above that one, so a client that trusts only a root can check
	// the response.
	ResponseChain func() [][]byte
}

// New builds the CMP server. The trust anchors are parsed ONCE here rather
// than per message (AUD-201 follow-up E3/V33); a malformed anchor is recorded
// and every request then fails closed as unavailable, because a mount whose
// trust configuration cannot be loaded must not guess.
func New(cfg Config) *Server {
	anchors, anchorsErr := crypto.NewCMPTrustAnchors(cfg.ClientTrustAnchorsDER)
	s := &Server{
		enroller: cfg.Enroller, caCertDER: cfg.CACertDER, caKeyPKCS8: cfg.CAKeyPKCS8,
		profile: cfg.ProfileName, pool: cfg.Pool, log: cfg.Log,
		verifyCSR:                  cfg.CSRVerifier,
		inspectCSR:                 cfg.CSRInspector,
		checkProtectionCertificate: cfg.CheckProtectionCertificate,
		onFailure:                  cfg.FailureDiagnosis,
		refusalCause:               cfg.RefusalCause,
		responseIdentity:           cfg.ResponseIdentity,
		responseChain:              cfg.ResponseChain,
		clientAnchors:              anchors,
		anchorsErr:                 anchorsErr,
		bindPolicy:                 crypto.CMPBindCSRToProtectionIdentity,
	}
	if cfg.AllowRAEnrollment {
		s.bindPolicy = crypto.CMPAllowRAEnrollment
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/cmp", s.handle)
	s.mux = mux
	return s
}

// Handler returns the CMP http.Handler.
func (s *Server) Handler() http.Handler { return s.mux }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

const maxCMPBody = 1 << 18 // 256 KiB

// ErrRenewalPathDenied is returned only after the served issuer checks
// the protection certificate against its own tenant and issuance ledger.
var ErrRenewalPathDenied = errors.New("cmp: enrollment path not allowed for CMP renewal")

var errCMPProtectionNotStanding = errors.New("cmp: protection certificate is not in good standing")

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "cmp: POST required (RFC 6712)", http.StatusMethodNotAllowed)
		return
	}
	body, err := bodylimit.ReadAll(r.Body, maxCMPBody)
	if errors.Is(err, bodylimit.ErrTooLarge) {
		s.audit(r.Context(), "deny", "request body too large", "")
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepOrder, enrollmentdiag.CMPReasonBadRequest, err),
			r.Method+" "+r.URL.Path, "")
		http.Error(w, "cmp: request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil || len(body) == 0 {
		s.audit(r.Context(), "deny", "empty body", "")
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepOrder, enrollmentdiag.CMPReasonBadRequest, err),
			r.Method+" "+r.URL.Path, "")
		http.Error(w, "cmp: empty PKIMessage", http.StatusBadRequest)
		return
	}
	if s.anchorsErr != nil {
		// The configured anchors did not parse at construction; guessing per
		// message would be worse than refusing.
		s.audit(r.Context(), "deny", "invalid client trust anchors", "")
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepAccount, enrollmentdiag.CMPReasonTrustInvalid, s.anchorsErr),
			r.Method+" "+r.URL.Path, "")
		http.Error(w, "cmp: enrollment unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.clientAnchors.Empty() && !s.allowAnonymous {
		// Fail closed rather than enroll anyone who can compose a PKIMessage.
		s.audit(r.Context(), "deny", "no client trust anchors configured", "")
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepAccount, enrollmentdiag.CMPReasonTrustMissing, nil),
			r.Method+" "+r.URL.Path, "")
		http.Error(w, "cmp: enrollment unavailable", http.StatusServiceUnavailable)
		return
	}
	req, err := crypto.ParseCMPRequestWithTrustInspector(body, s.verifyCSR, s.inspectCSR, s.clientAnchors, s.bindPolicy)
	var unsupported *crypto.CMPUnsupportedBodyError
	if errors.As(err, &unsupported) {
		s.refuseBodyType(w, r, body, unsupported)
		return
	}
	if err != nil {
		s.refuseParsed(w, r, body, err)
		return
	}
	// C0403: the transactionID is part of the issuance key, so an absent or
	// tiny one is refused rather than letting requests collapse onto it.
	if len(req.TransactionID) < minTransactionIDBytes {
		s.audit(r.Context(), "deny", "transactionID missing or too short", "")
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepOrder, enrollmentdiag.CMPReasonBadRequest, errors.New("cmp: transactionID missing or too short")),
			cmpMessageRef(body), "")
		http.Error(w, "cmp: bad request", http.StatusBadRequest)
		return
	}
	txid := hex.EncodeToString(req.TransactionID)
	reply, rerr := s.runBounded(r.Context(), func(ctx context.Context) ([]byte, error) {
		if s.checkProtectionCertificate != nil {
			admitted, err := s.checkProtectionCertificate(ctx, req)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", errCMPProtectionNotStanding, err)
			}
			if admitted == nil {
				return nil, errCMPProtectionNotStanding
			}
			ctx = admitted
		}
		leaf, err := s.enroller.Enroll(ctx, req.CSRDER, s.profile, "cmp", cmpIdempotencyKey(req, txid))
		if err != nil {
			return nil, err
		}
		if s.responseIdentity != nil {
			certDER, signer := s.responseIdentity()
			if signer == nil {
				return nil, errors.New("cmp: response identity unavailable")
			}
			return crypto.BuildCMPResponseWithSigner(leaf, certDER, signer, req, s.chain()...)
		}
		return crypto.BuildCMPResponse(leaf, s.caCertDER, s.caKeyPKCS8, req)
	})
	reason, retryAfter, undecided := enrollmentdiag.Undecided(rerr)
	switch {
	case errors.Is(rerr, bulkhead.ErrRejected):
		s.audit(r.Context(), "shed", "bulkhead full", txid)
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepIssue, enrollmentdiag.CMPReasonCapacityRejected, rerr),
			"cmp:"+txid, cmpIdentityRef(req))
		http.Error(w, "busy", http.StatusServiceUnavailable)
	case undecided:
		s.audit(r.Context(), "shed", reason, txid)
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepIssue, enrollmentdiag.CMPReasonUnknown, rerr),
			"cmp:"+txid, cmpIdentityRef(req))
		w.Header().Set("Retry-After", retryAfter)
		http.Error(w, "cmp: "+reason+"; retry", http.StatusServiceUnavailable)
	case errors.Is(rerr, errCMPProtectionNotStanding):
		reason := "protection certificate not in good standing"
		diagnosis := enrollmentdiag.ClassifyCMP(enrollmentdiag.StepAuthorize, enrollmentdiag.CMPReasonProtectionRejected, rerr)
		if errors.Is(rerr, ErrRenewalPathDenied) {
			reason = "renewal enrollment path denied"
			diagnosis = enrollmentdiag.Diagnose(enrollmentdiag.ProtocolCMP, enrollmentdiag.StepAuthorize, enrollmentdiag.CauseCMPRenewalPath)
		}
		s.audit(r.Context(), "deny", reason, txid)
		s.emitFailure(r, diagnosis, cmpMessageRef(body), cmpIdentityRef(req))
		s.refuse(w, textProtectionRefused, crypto.CMPFailSignerNotTrusted, http.StatusForbidden, req.Pvno, req.TransactionID, req.SenderNonce)
	case enrollmentdiag.RefusedKey(rerr):
		detail := enrollmentdiag.KeyRefusalDetail(rerr)
		s.audit(r.Context(), "deny", detail, txid)
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepIssue, enrollmentdiag.CMPReasonUnknown, rerr),
			"cmp:"+txid, cmpIdentityRef(req))
		s.refuse(w, "cmp: enrollment refused: "+detail, crypto.CMPFailBadRequest, http.StatusBadRequest, req.Pvno, req.TransactionID, req.SenderNonce)
	case rerr != nil:
		// Unclassified issuer errors can contain private data. Record only
		// a closed code, never infer a policy refusal from the error string.
		diagnosis := enrollmentdiag.ClassifyCMP(enrollmentdiag.StepIssue, enrollmentdiag.CMPReasonUnknown, rerr)
		if s.refusalCause != nil && diagnosis.Cause == enrollmentdiag.CauseUnknown {
			if cause := s.refusalCause(rerr); cause != enrollmentdiag.CauseUnknown {
				diagnosis = enrollmentdiag.Diagnose(enrollmentdiag.ProtocolCMP, enrollmentdiag.StepAuthorize, cause)
			}
		}
		s.audit(r.Context(), "deny", string(diagnosis.Cause), txid)
		s.emitFailure(r, diagnosis, "cmp:"+txid, cmpIdentityRef(req))
		s.refuse(w, "cmp: enrollment refused", crypto.CMPFailNotAuthorized, http.StatusForbidden, req.Pvno, req.TransactionID, req.SenderNonce)
	default:
		s.audit(r.Context(), "allow", "", txid)
		w.Header().Set("Content-Type", "application/pkixcmp")
		_, _ = w.Write(reply)
	}
}

// refuseBodyType answers a PKIMessage of a type this server does not serve
// with a CMP error message that names the type it serves, so the client
// prints the reason instead of a bare HTTP failure.
func (s *Server) refuseBodyType(w http.ResponseWriter, r *http.Request, body []byte, unsupported *crypto.CMPUnsupportedBodyError) {
	s.audit(r.Context(), "deny", "unsupported body type "+unsupported.Name, "")
	s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepOrder, enrollmentdiag.CMPReasonBadRequest, unsupported),
		cmpMessageRef(body), "")
	text := "this server answers p10cr requests only (a PKCS#10 certificate request protected with a certificate); " +
		unsupported.Name + " is not served yet. To renew, send a p10cr protected with the certificate being renewed."
	s.refuse(w, text, crypto.CMPFailBadRequest, http.StatusBadRequest, unsupported.Pvno, unsupported.TransactionID, unsupported.SenderNonce)
}

// What a device is told when it is refused. The text is the same for every
// cause behind it: the operator reads the cause in the enrollment failures.
const (
	textProtectionRefused = "cmp: protection certificate not authorized"
	textIdentityRefused   = "cmp: CSR identity is not bound to the authenticated certificate"
)

// refuseParsed records and answers a request whose header parsed but whose
// protection certificate, name or CSR was refused.
func (s *Server) refuseParsed(w http.ResponseWriter, r *http.Request, body []byte, err error) {
	var header *crypto.CMPRefusedError
	pvno, txid, nonce := 0, []byte(nil), []byte(nil)
	if errors.As(err, &header) {
		pvno, txid, nonce = header.Pvno, header.TransactionID, header.SenderNonce
	}
	if errors.Is(err, crypto.ErrCMPCSRNotBound) {
		// Authenticated, but asking for someone else's names (H1/V22). The
		// refusal is distinct in the audit trail so an operator can tell a
		// cross-identity attempt from a malformed message.
		s.audit(r.Context(), "deny", "csr not bound to protection identity", "")
		s.emitFailure(r, enrollmentdiag.ClassifyCMP(enrollmentdiag.StepAuthorize, enrollmentdiag.CMPReasonIdentityMismatch, err),
			cmpMessageRef(body), "")
		s.refuse(w, textIdentityRefused, crypto.CMPFailNotAuthorized, http.StatusForbidden, pvno, txid, nonce)
		return
	}
	s.audit(r.Context(), "deny", "malformed pkiMessage", "")
	reason, step, text, fail, status := enrollmentdiag.CMPReasonBadRequest, enrollmentdiag.StepOrder, "cmp: bad request", crypto.CMPFailBadRequest, http.StatusBadRequest
	if errors.Is(err, crypto.ErrCMPProtectionRejected) {
		reason, step, text, fail = enrollmentdiag.CMPReasonProtectionRejected, enrollmentdiag.StepAccount, textProtectionRefused, crypto.CMPFailSignerNotTrusted
		switch {
		case errors.Is(err, crypto.ErrCMPNoProtectionCertificate):
			reason = enrollmentdiag.CMPReasonProtectionMissing
		case errors.Is(err, crypto.ErrCMPIncompleteChain):
			reason = enrollmentdiag.CMPReasonChainIncomplete
		}
	}
	s.emitFailure(r, enrollmentdiag.ClassifyCMP(step, reason, err), cmpMessageRef(body), "")
	s.refuse(w, text, fail, status, pvno, txid, nonce)
}

// refuse answers with a signed CMP error message that echoes the request's
// transaction ID and nonce, as RFC 9810 asks, so the client prints the reason.
// A request whose header did not parse, or a server without a response
// identity, gets the plain HTTP status instead.
func (s *Server) refuse(w http.ResponseWriter, text string, fail crypto.CMPFailInfo, status, pvno int, txid, nonce []byte) {
	if len(txid) == 0 && len(nonce) == 0 && pvno == 0 {
		http.Error(w, text, status)
		return
	}
	var reply []byte
	var err error
	if s.responseIdentity != nil {
		certDER, signer := s.responseIdentity()
		if signer == nil {
			http.Error(w, text, status)
			return
		}
		reply, err = crypto.BuildCMPRefusal(text, fail, certDER, signer, pvno, txid, nonce, s.chain()...)
	} else {
		reply, err = crypto.BuildCMPRefusalWithKey(text, fail, s.caCertDER, s.caKeyPKCS8, pvno, txid, nonce)
	}
	if err != nil {
		http.Error(w, text, status)
		return
	}
	w.Header().Set("Content-Type", "application/pkixcmp")
	_, _ = w.Write(reply)
}

// chain returns the certificates that follow the response-signing certificate.
func (s *Server) chain() [][]byte {
	if s.responseChain == nil {
		return nil
	}
	return s.responseChain()
}

// cmpMessageRef correlates a refusal with the exact bounded PKIMessage without
// retaining the message, CSR, certificate, or signature. Pre-parse failures do
// not expose a trusted transaction ID, while "POST /cmp" is too coarse: it
// collapses unrelated trust and authorization failures into one operator row.
func cmpMessageRef(body []byte) string {
	return "cmp-message:sha256:" + crypto.SHA256Hex(body)
}

func (s *Server) emitFailure(r *http.Request, diagnosis enrollmentdiag.Diagnosis, operationRef, identityRef string) {
	if s.onFailure == nil || r == nil {
		return
	}
	s.onFailure(r.Context(), diagnosis.WithEvidence(enrollmentdiag.Evidence{
		OperationRef: operationRef,
		IdentityRef:  identityRef,
		EndpointRef:  strings.TrimSpace(r.Host),
	}))
}

func cmpIdentityRef(req *crypto.CMPRequest) string {
	if req == nil {
		return ""
	}
	if commonName := strings.ToLower(strings.TrimSpace(req.ProtectionCommonName)); commonName != "" {
		return "protection-cn:" + commonName
	}
	if len(req.CSRDER) > 0 {
		return "csr-sha256:" + crypto.SHA256Hex(req.CSRDER)
	}
	return ""
}

func (s *Server) runBounded(ctx context.Context, fn func(context.Context) ([]byte, error)) ([]byte, error) {
	if s.pool == nil {
		return fn(ctx)
	}
	type res struct {
		der []byte
		err error
	}
	done := make(chan res, 1)
	if err := s.pool.Submit(func() {
		// C0149: always deliver, so a panicking task cannot pin the waiter.
		defer func() {
			if rec := recover(); rec != nil {
				done <- res{nil, fmt.Errorf("protocol task panicked: %v", rec)}
			}
		}()
		d, e := fn(ctx)
		done <- res{d, e}
	}); err != nil {
		return nil, bulkhead.ErrRejected
	}
	// C0149: a caller that is gone stops waiting; done is buffered so the
	// worker never blocks delivering.
	select {
	case r := <-done:
		return r.der, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) audit(ctx context.Context, decision, reason, txid string) {
	if s.log == nil {
		return
	}
	payload, _ := json.Marshal(struct {
		Op            string `json:"op"`
		Decision      string `json:"decision"`
		Reason        string `json:"reason,omitempty"`
		TransactionID string `json:"transaction_id,omitempty"`
		Profile       string `json:"profile,omitempty"`
	}{"cmp-enroll", decision, reason, txid, s.profile})
	// CORRECT-004: account for a dropped audit emit (metric + WARN) instead of
	// swallowing the append error with `_, _ =`.
	_ = auditsink.Emit(ctx, auditsink.AuditorFunc(func(ctx context.Context, et, tid string, d []byte) error {
		_, err := s.log.Append(ctx, events.Event{Type: et, TenantID: tid, Data: d})
		return err
	}), nil, "protocol.cmp.enroll", tenantFromCtx(ctx), payload)
}

type tenantKey struct{}

func tenantFromCtx(ctx context.Context) string {
	if t, ok := ctx.Value(tenantKey{}).(string); ok {
		return t
	}
	return ""
}

// WithTenant tags ctx with the tenant a CMP request serves (used by the live mount).
func WithTenant(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, tenantKey{}, tenant)
}

// minTransactionIDBytes is the shortest transactionID a request may carry.
const minTransactionIDBytes = 8

// cmpIdempotencyKey is the issuance dedup key. The transactionID is chosen by
// the client and optional, so it cannot be the key alone: two devices (or one
// device with a new key) that reuse or omit it would be answered with the
// certificate first issued under that ID. The key therefore also binds the
// authenticated protection certificate and the exact CSR, so a retry of the
// same request still collapses while any other requester or key gets its own
// issuance (C0403).
func cmpIdempotencyKey(req *crypto.CMPRequest, txid string) string {
	return "cmp:" + txid + ":" + crypto.SHA256Hex(req.ProtectionCertificateDER) + ":" + crypto.SHA256Hex(req.CSRDER)
}
