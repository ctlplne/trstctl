// SPDX-License-Identifier: BUSL-1.1

// Package est implements the RFC 7030 EST enrollment server, so network devices
// and IoT fleets enroll and re-enroll for certificates automatically, under
// certificate-profile control (S8.1). It is the server side only; the embedded
// device client is S8.6.
//
// The wire formats (base64 PKCS#10 in, certs-only PKCS#7 out) route through the
// crypto boundary (AN-3). Enrollment is an audited event (AN-2), issuance is
// idempotent and outbox-mediated through the injected Enroller (AN-5/AN-6), and
// every enrollment runs on a bounded pool so a burst cannot starve other
// subsystems (AN-7).
package est

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/protocols/bodylimit"
)

// Enroller brokers an EST enrollment to the platform issuance path: it validates
// the CSR against profileName (S8.1) and mints a certificate idempotently
// (AN-5/AN-6), returning the issued leaf in DER. A real implementation wraps
// ca.IssuanceService; tests inject a double.
type Enroller interface {
	Enroll(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) (leafDER []byte, err error)
}

// ServerKeygenResult is the signer-service result for RFC 7030 §4.4
// /serverkeygen: the newly issued leaf certificate and the generated private key
// already wrapped as CMS EnvelopedData. It deliberately contains no plaintext key
// field so the API process never receives generated private material (AN-4/AN-8).
type ServerKeygenResult struct {
	CertificateDER  []byte
	EnvelopedKeyDER []byte
}

// ServerKeyGenerator brokers EST server-side key generation to the sacred
// signing process. The handler authenticates and bounds the HTTP request, then
// passes the CSR and idempotency key through this interface; key generation,
// signing, and CMS wrapping stay outside the API address space (AN-4).
type ServerKeyGenerator interface {
	ServerKeygen(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) (ServerKeygenResult, error)
}

// AuthenticationResult is one atomic authentication decision. The authenticator
// owns the challenge because only it knows which credential scheme it accepts.
// Keeping the HTTP status and public challenge beside Allowed prevents the EST
// handler from advertising Basic while the injected authenticator accepts Bearer.
type AuthenticationResult struct {
	Allowed    bool
	StatusCode int
	Challenge  string
	Principal  authz.Principal
	// DenialCause is independent of the public challenge. Never parse a
	// credential or a challenge string to infer why it was refused.
	DenialCause enrollmentdiag.Cause
}

// Authenticator authorizes an enrolling client (RFC 7030 §3.2.3 HTTP auth, on top
// of TLS). A real deployment checks an enrollment credential and returns only a
// fixed, secret-free challenge; tests inject a double.
type Authenticator interface {
	Authenticate(r *http.Request) AuthenticationResult
}

// Server is the EST endpoint set. Mount Handler() under the control plane's TLS
// listener (the S15.0 assembly mounts it live).
type Server struct {
	enroller                     Enroller
	serverKeygen                 ServerKeyGenerator
	serverKeygenEnabled          bool
	channelBindingRequired       bool
	channelBindingCertificateDER []byte
	mtlsClientCAsDER             [][]byte
	mtlsClientCertificate        func(context.Context, []byte) error
	principalLimit               int
	principalWindow              time.Duration
	principalLimiter             *windowCounter
	auth                         Authenticator
	caChain                      [][]byte
	resolveCAChain               func(context.Context) ([][]byte, error)
	profile                      string // the certificate profile this endpoint binds (S8.1)
	pool                         *bulkhead.Pool
	log                          *events.Log
	verifyCSR                    func([]byte) error
	inspectCSR                   func([]byte) (crypto.CSRInfo, error)
	onFailure                    func(context.Context, enrollmentdiag.Diagnosis)
	refusalCause                 func(error) enrollmentdiag.Cause
	authorizeEnrollment          func(context.Context, *http.Request, AuthenticationResult, []byte, string, string, []byte) (context.Context, error)
	mux                          *http.ServeMux
}

// Config wires a Server.
type Config struct {
	Enroller                     Enroller
	ServerKeygen                 ServerKeyGenerator
	ServerKeygenEnabled          bool
	ChannelBindingRequired       bool
	ChannelBindingCertificateDER []byte
	MTLSClientCAsDER             [][]byte
	// MTLSClientCertificate decides whether a verified mutual-TLS client leaf
	// may renew on this mount: an active EST certificate the platform CA issued
	// into the mount's tenant (CR-059, CR-058). It runs before reading the
	// request body and again when the validated renewal enters issuance. Nil
	// refuses every mTLS renewal.
	MTLSClientCertificate      func(ctx context.Context, leafDER []byte) error
	MaxEnrollmentsPerPrincipal int
	PrincipalRateLimitWindow   time.Duration
	Auth                       Authenticator
	CAChainDER                 [][]byte
	// ResolveCAChain reads the current enrollment authority for this mount.
	// Resolution errors are terminal so a client never installs a different root.
	ResolveCAChain func(context.Context) ([][]byte, error)
	ProfileName    string
	Pool           *bulkhead.Pool // AN-7; nil runs inline
	Log            *events.Log    // AN-2; nil disables audit emit
	// CSRVerifier/CSRInspector are feature-neutral production seams for subject
	// algorithms not yet understood by the Go toolchain. Nil uses the strict
	// internal/crypto classical parser.
	CSRVerifier  func([]byte) error
	CSRInspector func([]byte) (crypto.CSRInfo, error)
	// FailureDiagnosis receives every refusal as a typed, secret-free operator
	// diagnosis. The served assembly persists it as a tenant event.
	FailureDiagnosis func(context.Context, enrollmentdiag.Diagnosis)
	// RefusalCause lets the issuer distinguish local profile and admission
	// failures behind the same deliberately coarse HTTP refusal.
	RefusalCause func(error) enrollmentdiag.Cause
	// AuthorizeEnrollment applies the served issuance decision to a parsed CSR
	// and the authenticated principal before the signer is reached.
	AuthorizeEnrollment func(context.Context, *http.Request, AuthenticationResult, []byte, string, string, []byte) (context.Context, error)
}

// New builds the EST server.
func New(cfg Config) *Server {
	s := &Server{
		enroller: cfg.Enroller, serverKeygen: cfg.ServerKeygen, serverKeygenEnabled: cfg.ServerKeygenEnabled,
		channelBindingRequired: cfg.ChannelBindingRequired, channelBindingCertificateDER: cfg.ChannelBindingCertificateDER, mtlsClientCAsDER: cfg.MTLSClientCAsDER,
		mtlsClientCertificate: cfg.MTLSClientCertificate,
		principalLimit:        cfg.MaxEnrollmentsPerPrincipal, principalWindow: cfg.PrincipalRateLimitWindow,
		auth: cfg.Auth, caChain: cfg.CAChainDER, resolveCAChain: cfg.ResolveCAChain, profile: cfg.ProfileName, pool: cfg.Pool, log: cfg.Log,
		verifyCSR: cfg.CSRVerifier, inspectCSR: cfg.CSRInspector, onFailure: cfg.FailureDiagnosis,
		authorizeEnrollment: cfg.AuthorizeEnrollment,
		refusalCause:        cfg.RefusalCause,
	}
	if s.verifyCSR == nil {
		s.verifyCSR = crypto.VerifyCertificateRequest
	}
	if s.inspectCSR == nil {
		s.inspectCSR = crypto.InspectCSR
	}
	if cfg.MaxEnrollmentsPerPrincipal > 0 {
		s.principalLimiter = newWindowCounter(time.Now)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/est/cacerts", s.cacerts)
	mux.HandleFunc("POST /.well-known/est/simpleenroll", s.enroll(estOpEnroll))
	mux.HandleFunc("POST /.well-known/est/simplereenroll", s.enroll(estOpReenroll))
	mux.HandleFunc("POST /.well-known/est/serverkeygen", s.serverKeygenHandler)
	mux.HandleFunc("GET /.well-known/est/csrattrs", s.csrattrs)
	s.mux = mux
	return s
}

// Handler returns the EST http.Handler.
func (s *Server) Handler() http.Handler { return s.mux }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// SetMTLSClientCAs sets the DER trust anchors used by the mTLS sibling route.
func (s *Server) SetMTLSClientCAs(casDER [][]byte) {
	s.mtlsClientCAsDER = append([][]byte(nil), casDER...)
}

const maxEnrollBody = 1 << 16 // 64 KiB: a CSR is small; bound untrusted input.

func writePKCS7(w http.ResponseWriter, p7 []byte) {
	body := mimeBase64(p7)
	w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
	w.Header().Set("Content-Transfer-Encoding", "base64")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeServerKeygenMultipart(w http.ResponseWriter, certsOnlyPKCS7, envelopedKeyDER []byte) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := writeServerKeygenPart(mw, "certs-only", certsOnlyPKCS7); err != nil {
		return err
	}
	if err := writeServerKeygenPart(mw, "enveloped-data", envelopedKeyDER); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	w.Header().Set("Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": mw.Boundary()}))
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(body.Bytes())
	return err
}

func writeServerKeygenPart(mw *multipart.Writer, smimeType string, der []byte) error {
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", "application/pkcs7-mime; smime-type="+smimeType)
	header.Set("Content-Transfer-Encoding", "base64")
	part, err := mw.CreatePart(header)
	if err != nil {
		return err
	}
	_, err = part.Write(mimeBase64(der))
	return err
}

func mimeBase64(src []byte) []byte {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(src)))
	base64.StdEncoding.Encode(encoded, src)
	if len(encoded) == 0 {
		return encoded
	}
	const line = 64
	lines := (len(encoded) + line - 1) / line
	out := make([]byte, 0, len(encoded)+lines)
	for len(encoded) > line {
		out = append(out, encoded[:line]...)
		out = append(out, '\n')
		encoded = encoded[line:]
	}
	out = append(out, encoded...)
	out = append(out, '\n')
	return out
}

// cacerts returns the CA chain as a certs-only PKCS#7 (RFC 7030 §4.1). No auth
// required — a client needs the CA to establish explicit TLS trust.
func (s *Server) cacerts(w http.ResponseWriter, r *http.Request) {
	chain := s.caChain
	if s.resolveCAChain != nil {
		current, err := s.resolveCAChain(r.Context())
		if err != nil || len(current) == 0 {
			http.Error(w, "ca unavailable", http.StatusServiceUnavailable)
			return
		}
		chain = current
	}
	p7, err := crypto.DegeneratePKCS7(chain)
	if err != nil {
		http.Error(w, "ca unavailable", http.StatusServiceUnavailable)
		return
	}
	writePKCS7(w, p7)
}

// csrattrs advertises required CSR attributes (RFC 7030 §4.5). This server imposes
// none beyond the bound profile, so it returns 204 No Content (a valid response).
func (s *Server) csrattrs(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// parseEnrollBody decodes the base64 PKCS#10 request body to CSR DER and verifies
// its self-signature. It fails closed on oversize, bad base64, or an unparseable
// CSR — the fuzz target.
func parseEnrollBody(r io.Reader) ([]byte, error) {
	return parseEnrollBodyWithVerifier(r, crypto.VerifyCertificateRequest)
}

func parseEnrollBodyWithVerifier(r io.Reader, verify func([]byte) error) ([]byte, error) {
	raw, err := bodylimit.ReadAll(r, maxEnrollBody)
	if err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(string(trimSpace(raw)))
	if err != nil {
		return nil, errors.New("est: body is not valid base64 PKCS#10")
	}
	if verify == nil {
		return nil, errors.New("est: invalid CSR")
	}
	if verify(der) != nil {
		if refusal := crypto.CSRKeyRefusal(der); refusal != nil {
			return nil, fmt.Errorf("est: invalid CSR: %w", refusal)
		}
		return nil, errors.New("est: invalid CSR")
	}
	return der, nil
}

func trimSpace(b []byte) []byte {
	out := b[:0]
	for _, c := range b {
		if c == '\n' || c == '\r' || c == ' ' || c == '\t' {
			continue
		}
		out = append(out, c)
	}
	return out
}

// EST operation labels; also the gate for the re-enrollment identity binding, so
// the binding cannot silently drift away from the /simplereenroll route.
const (
	estOpEnroll   = "est-enroll"
	estOpReenroll = "est-reenroll"
)

var errMTLSClientCertificateNotActive = errors.New("est: mutual-TLS client certificate is no longer active")

// enroll handles /simpleenroll and /simplereenroll. The opType distinguishes them
// in the audit trail.
func (s *Server) enroll(opType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The mutual-TLS listener renews only; refused before the body or any
		// certificate lookup is touched (CR-059).
		if opType != estOpReenroll && isMTLSRoute(r.Context()) {
			s.refuseMTLSEnrollment(w, r, opType)
			return
		}
		clientLeafDER, authentication, authorized := s.authorize(w, r, opType)
		if !authorized {
			return
		}
		csrDER, err := parseEnrollBodyWithVerifier(r.Body, s.verifyCSR)
		if err != nil {
			if errors.Is(err, bodylimit.ErrTooLarge) {
				if !s.recordDecision(w, r, opType, "deny", "request body too large") {
					return
				}
				http.Error(w, "est: request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepOrder, http.StatusBadRequest, err),
				r.Method+" "+r.URL.Path, "")
			if !s.recordDecision(w, r, opType, "deny", err.Error()) {
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// RFC 7030 §4.2.2: a re-enrollment must reproduce the identity of the
		// certificate being renewed. When the caller authenticated with a client
		// certificate (mTLS route), bind the CSR's subject/SANs to it — otherwise
		// any credential chaining to the EST client CA could re-key ANY name the
		// tenant profile admits, one stolen credential tenant-wide in blast radius
		// (the hole H1 closed for CMP, generalized here; AUD-201 follow-up).
		if opType == estOpReenroll && isMTLSRoute(r.Context()) {
			if err := crypto.CSRBoundToTLSClientIdentity(r.TLS, csrDER); err != nil {
				s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepAuthorize, http.StatusForbidden, err),
					estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
				if !s.recordDecision(w, r, opType, "deny", err.Error()) {
					return
				}
				http.Error(w, "est: CSR identity is not bound to the authenticated certificate", http.StatusForbidden)
				return
			}
		}
		if err := s.verifyChannelBinding(csrDER); err != nil {
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepAuthorize, http.StatusBadRequest, err),
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "deny", err.Error()) {
				return
			}
			writeChannelBindingError(w, err)
			return
		}
		allowed, err := s.allowPrincipalEnrollment(r, csrDER)
		if err != nil {
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepAuthorize, http.StatusBadRequest, err),
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "deny", err.Error()) {
				return
			}
			http.Error(w, "est: invalid CSR principal", http.StatusBadRequest)
			return
		}
		if !allowed {
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepOrder, http.StatusTooManyRequests, nil),
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "shed", "principal enrollment limit reached") {
				return
			}
			http.Error(w, "est: principal enrollment rate limit", http.StatusTooManyRequests)
			return
		}
		// AN-7: run the issuance on the bounded pool; a saturated pool sheds fast.
		leafDER, rerr := s.runBounded(r.Context(), func(ctx context.Context) ([]byte, error) {
			// The Idempotency-Key (RFC-agnostic but honored when the client sends one)
			// makes a retried enrollment safe (AN-5).
			idem := r.Header.Get("Idempotency-Key")
			if idem == "" {
				idem = estFallbackIdempotencyKey(opType, csrDER)
			}
			// The body read and queue wait can outlive the original authority
			// check. Check the same leaf at admission, before invoking issuance.
			if clientLeafDER != nil {
				if err := s.mtlsClientCertificate(ctx, clientLeafDER); err != nil {
					return nil, fmt.Errorf("%w: %w", errMTLSClientCertificateNotActive, err)
				}
			}
			if s.authorizeEnrollment != nil {
				admitted, err := s.authorizeEnrollment(ctx, r.WithContext(ctx), authentication, csrDER, s.profile, opType, clientLeafDER)
				if err != nil {
					return nil, err
				}
				if admitted == nil {
					return nil, errors.New("est: missing enrollment authorization")
				}
				ctx = admitted
			}
			return s.enroller.Enroll(ctx, csrDER, s.profile, "est", idem)
		})
		if errors.Is(rerr, errMTLSClientCertificateNotActive) {
			s.denyMTLSClientCertificate(w, r, opType)
			return
		}
		if errors.Is(rerr, bulkhead.ErrRejected) {
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepIssue, http.StatusServiceUnavailable, rerr),
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "shed", "bulkhead full") {
				return
			}
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if detail := enrollmentdiag.KeyRefusalDetail(rerr); detail != "" {
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepIssue, http.StatusBadRequest, rerr),
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "deny", detail) {
				return
			}
			http.Error(w, "est: enrollment refused: "+detail, http.StatusBadRequest)
			return
		}
		if reason, retryAfter, undecided := enrollmentdiag.Undecided(rerr); undecided {
			// A busy datastore, a signer that is slow or away, a restart in
			// progress: that is no verdict on the enrollment. A 403 here reads
			// as a refusal, is recorded as a denial, and hides the real cause
			// from the client; 503 tells it to retry.
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepIssue, http.StatusServiceUnavailable, rerr),
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "shed", reason) {
				return
			}
			w.Header().Set("Retry-After", retryAfter)
			http.Error(w, "est: "+reason+"; retry", http.StatusServiceUnavailable)
			return
		}
		if rerr != nil {
			diagnosis := enrollmentdiag.ClassifyEST(enrollmentdiag.StepAuthorize, http.StatusForbidden, rerr)
			if s.refusalCause != nil && diagnosis.Cause == enrollmentdiag.CauseTemplateACLDenied {
				diagnosis = enrollmentdiag.Diagnose(enrollmentdiag.ProtocolEST, enrollmentdiag.StepAuthorize, s.refusalCause(rerr))
			}
			s.emitFailure(r, diagnosis,
				estOperationRef(r, opType, csrDER), s.diagnosticIdentityRef(csrDER))
			if !s.recordDecision(w, r, opType, "deny", rerr.Error()) {
				return
			}
			http.Error(w, "enrollment refused", http.StatusForbidden)
			return
		}
		p7, err := crypto.DegeneratePKCS7([][]byte{leafDER})
		if err != nil {
			http.Error(w, "encode error", http.StatusInternalServerError)
			return
		}
		if !s.recordDecision(w, r, opType, "allow", "") {
			return
		}
		writePKCS7(w, p7)
	}
}

func estOperationRef(r *http.Request, opType string, csrDER []byte) string {
	if key := strings.TrimSpace(r.Header.Get("Idempotency-Key")); key != "" {
		return opType + ":" + key
	}
	return estFallbackIdempotencyKey(opType, csrDER)
}

func (s *Server) emitFailure(r *http.Request, diagnosis enrollmentdiag.Diagnosis, operationRef, identityRef string) {
	if s.onFailure == nil || r == nil {
		return
	}
	s.onFailure(r.Context(), diagnosis.WithEvidence(enrollmentdiag.Evidence{
		OperationRef: operationRef, IdentityRef: identityRef, EndpointRef: strings.TrimSpace(r.Host),
	}))
}

func (s *Server) diagnosticIdentityRef(csrDER []byte) string {
	if info, err := s.inspectCSR(csrDER); err == nil && len(info.DNSNames) > 0 {
		if name := strings.ToLower(strings.TrimSpace(info.DNSNames[0])); name != "" {
			return "dns:" + name
		}
	}
	return "csr-sha256:" + crypto.SHA256Hex(csrDER)
}

func (s *Server) verifyChannelBinding(csrDER []byte) error {
	if !s.channelBindingRequired && len(s.channelBindingCertificateDER) == 0 {
		return nil
	}
	return crypto.VerifyESTChannelBinding(csrDER, s.channelBindingCertificateDER, s.channelBindingRequired)
}

func writeChannelBindingError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, crypto.ErrESTChannelBindingMissing):
		http.Error(w, "est: channel binding required", http.StatusBadRequest)
	case errors.Is(err, crypto.ErrESTChannelBindingMismatch):
		http.Error(w, "est: channel binding mismatch", http.StatusConflict)
	default:
		http.Error(w, "est: channel binding invalid", http.StatusBadRequest)
	}
}

func (s *Server) allowPrincipalEnrollment(r *http.Request, csrDER []byte) (bool, error) {
	if s.principalLimit <= 0 || s.principalLimiter == nil {
		return true, nil
	}
	info, err := s.inspectCSR(csrDER)
	if err != nil {
		return false, err
	}
	key := s.profile + "|" + info.CommonName + "|" + requestIP(r)
	return s.principalLimiter.Allow(key, s.principalLimit, s.principalWindow), nil
}

func (s *Server) serverKeygenHandler(w http.ResponseWriter, r *http.Request) {
	const opType = "est-serverkeygen"
	if isMTLSRoute(r.Context()) {
		s.refuseMTLSEnrollment(w, r, opType)
		return
	}
	if !s.serverKeygenEnabled || s.serverKeygen == nil {
		if !s.recordDecision(w, r, opType, "deny", "serverkeygen disabled") {
			return
		}
		http.NotFound(w, r)
		return
	}
	_, authentication, authorized := s.authorize(w, r, opType)
	if !authorized {
		return
	}
	csrDER, err := parseEnrollBodyWithVerifier(r.Body, s.verifyCSR)
	if err != nil {
		if errors.Is(err, bodylimit.ErrTooLarge) {
			if !s.recordDecision(w, r, opType, "deny", "request body too large") {
				return
			}
			http.Error(w, "est: request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if !s.recordDecision(w, r, opType, "deny", err.Error()) {
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	result, rerr := s.runServerKeygenBounded(r.Context(), func(ctx context.Context) (ServerKeygenResult, error) {
		if s.authorizeEnrollment != nil {
			admitted, err := s.authorizeEnrollment(ctx, r.WithContext(ctx), authentication, csrDER, s.profile, opType, nil)
			if err != nil {
				return ServerKeygenResult{}, err
			}
			if admitted == nil {
				return ServerKeygenResult{}, errors.New("est: missing enrollment authorization")
			}
			ctx = admitted
		}
		idem := r.Header.Get("Idempotency-Key")
		if idem == "" {
			idem = estFallbackIdempotencyKey(opType, csrDER)
		} else {
			// A client-chosen key lives in its own namespace so it cannot
			// name another protocol's issuance key (C0457).
			idem = "est-client:" + idem
		}
		return s.serverKeygen.ServerKeygen(ctx, csrDER, s.profile, opType, idem)
	})
	if errors.Is(rerr, bulkhead.ErrRejected) {
		if !s.recordDecision(w, r, opType, "shed", "bulkhead full") {
			return
		}
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if reason, retryAfter, undecided := enrollmentdiag.Undecided(rerr); undecided {
		if !s.recordDecision(w, r, opType, "shed", reason) {
			return
		}
		w.Header().Set("Retry-After", retryAfter)
		http.Error(w, "est: "+reason+"; retry", http.StatusServiceUnavailable)
		return
	}
	if rerr != nil {
		if !s.recordDecision(w, r, opType, "deny", rerr.Error()) {
			return
		}
		http.Error(w, "serverkeygen refused", http.StatusForbidden)
		return
	}
	if len(result.CertificateDER) == 0 || len(result.EnvelopedKeyDER) == 0 {
		if !s.recordDecision(w, r, opType, "deny", "empty serverkeygen result") {
			return
		}
		http.Error(w, "serverkeygen unavailable", http.StatusInternalServerError)
		return
	}
	if err := crypto.IsEnvelopedData(result.EnvelopedKeyDER); err != nil {
		if !s.recordDecision(w, r, opType, "deny", "invalid CMS envelope") {
			return
		}
		http.Error(w, "serverkeygen encode error", http.StatusInternalServerError)
		return
	}
	certsOnly, err := crypto.DegeneratePKCS7([][]byte{result.CertificateDER})
	if err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
		return
	}
	if !s.recordDecision(w, r, opType, "allow", "") {
		return
	}
	if err := writeServerKeygenMultipart(w, certsOnly, result.EnvelopedKeyDER); err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
		return
	}
}

type limitedAuthenticator interface {
	Authenticator
	TooManyFailures(*http.Request) bool
	RecordFailure(*http.Request)
}

// refuseMTLSEnrollment answers an enrollment or server-side keygen on the
// mutual-TLS listener, which serves re-enrollment only (CR-059).
func (s *Server) refuseMTLSEnrollment(w http.ResponseWriter, r *http.Request, opType string) {
	s.emitFailure(r, enrollmentdiag.Diagnose(enrollmentdiag.ProtocolEST, enrollmentdiag.StepAccount, enrollmentdiag.CauseESTReenrollOnly),
		r.Method+" "+r.URL.Path, "mtls:reenroll-only")
	if !s.recordDecision(w, r, opType, "deny", "the mutual-TLS listener serves re-enrollment only") {
		return
	}
	http.Error(w, "the mutual-TLS listener serves re-enrollment only; enroll on the main listener", http.StatusForbidden)
}

// authorize returns the verified client leaf for mutual-TLS renewals. A token
// request that is authorized returns a nil leaf.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, opType string) ([]byte, AuthenticationResult, bool) {
	if isMTLSRoute(r.Context()) {
		leafDER, err := crypto.VerifyTLSClientCertificate(r.TLS, s.mtlsClientCAsDER)
		if err != nil {
			s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepAccount, http.StatusUnauthorized, err),
				r.Method+" "+r.URL.Path, "client-certificate:rejected")
			if !s.recordDecision(w, r, opType, "deny", "mTLS client certificate rejected") {
				return nil, AuthenticationResult{}, false
			}
			http.Error(w, "mTLS client certificate required", http.StatusUnauthorized)
			return nil, AuthenticationResult{}, false
		}
		// CR-059, CR-058: only an active EST certificate the selected CA issued
		// into this mount's tenant renews; a missing check refuses.
		if s.mtlsClientCertificate == nil {
			err = errors.New("est: no mutual-TLS client certificate check is configured")
		} else {
			err = s.mtlsClientCertificate(r.Context(), leafDER)
		}
		if err != nil {
			s.denyMTLSClientCertificate(w, r, opType)
			return nil, AuthenticationResult{}, false
		}
		return leafDER, AuthenticationResult{Allowed: true}, true
	}
	if limiter, ok := s.auth.(limitedAuthenticator); ok && limiter.TooManyFailures(r) {
		s.emitFailure(r, enrollmentdiag.ClassifyEST(enrollmentdiag.StepAccount, http.StatusTooManyRequests, nil),
			r.Method+" "+r.URL.Path, "principal:rate-limited")
		if !s.recordDecision(w, r, opType, "shed", "basic auth failures over limit") {
			return nil, AuthenticationResult{}, false
		}
		http.Error(w, "too many failed enrollment attempts", http.StatusTooManyRequests)
		return nil, AuthenticationResult{}, false
	}
	result := AuthenticationResult{StatusCode: http.StatusUnauthorized}
	if s.auth != nil {
		result = s.auth.Authenticate(r)
	}
	if !result.Allowed {
		if limiter, ok := s.auth.(limitedAuthenticator); ok {
			limiter.RecordFailure(r)
		}
		status := result.StatusCode
		if status < http.StatusBadRequest || status >= http.StatusInternalServerError {
			status = http.StatusUnauthorized
		}
		challenge := strings.TrimSpace(result.Challenge)
		if challenge != "" && !strings.ContainsAny(challenge, "\r\n") {
			setWWWAuthenticate(w, challenge)
		}
		// The console and stock clients can first ask for a challenge
		// without sending credentials or a CSR. Audit that exchange. A
		// supplied credential or any body must still produce a diagnosis.
		// Use server framing: HTTP/2 gives even an empty request a body
		// reader. Unknown lengths and streamed requests remain failures.
		if opType == estOpEnroll && result.DenialCause == enrollmentdiag.CauseESTKeyRequired &&
			status == http.StatusUnauthorized && len(r.Header.Values("Authorization")) == 0 &&
			r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
			if !s.recordDecision(w, r, opType, "challenge", "empty request for an EST Bearer challenge") {
				return nil, AuthenticationResult{}, false
			}
		} else {
			diagnosis := enrollmentdiag.ClassifyEST(enrollmentdiag.StepAccount, status, nil)
			if result.DenialCause != "" {
				diagnosis = enrollmentdiag.Diagnose(enrollmentdiag.ProtocolEST, enrollmentdiag.StepAccount, result.DenialCause)
			}
			s.emitFailure(r, diagnosis, r.Method+" "+r.URL.Path, "principal:unauthorized")
		}
		http.Error(w, "unauthorized", status)
		return nil, AuthenticationResult{}, false
	}
	return nil, result, true
}

func (s *Server) denyMTLSClientCertificate(w http.ResponseWriter, r *http.Request, opType string) {
	s.emitFailure(r, enrollmentdiag.Diagnose(enrollmentdiag.ProtocolEST, enrollmentdiag.StepAccount, enrollmentdiag.CauseClientCertRejected),
		r.Method+" "+r.URL.Path, "client-certificate:not-active")
	if !s.recordDecision(w, r, opType, "deny", "mTLS client certificate is not an active certificate of this tenant") {
		return
	}
	http.Error(w, "client certificate is not an active certificate of this mount's tenant", http.StatusForbidden)
}

// setWWWAuthenticate preserves the conventional RFC field spelling on the
// HTTP/1 wire. Header names are case-insensitive, but the pinned libest
// reference client compares this name case-sensitively and rejects Go's normal
// "Www-Authenticate" canonicalization. Direct map assignment is therefore an
// interoperability boundary, not a second authentication policy.
func setWWWAuthenticate(w http.ResponseWriter, challenge string) {
	header := w.Header()
	delete(header, http.CanonicalHeaderKey("WWW-Authenticate"))
	header["WWW-Authenticate"] = []string{challenge}
}

func estFallbackIdempotencyKey(opType string, csrDER []byte) string {
	return opType + ":" + crypto.SHA256Hex(csrDER)
}

// runBounded executes fn on the pool (AN-7); a nil pool runs inline.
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

func (s *Server) runServerKeygenBounded(ctx context.Context, fn func(context.Context) (ServerKeygenResult, error)) (ServerKeygenResult, error) {
	if s.pool == nil {
		return fn(ctx)
	}
	type res struct {
		result ServerKeygenResult
		err    error
	}
	done := make(chan res, 1)
	if err := s.pool.Submit(func() {
		defer func() {
			if rec := recover(); rec != nil {
				done <- res{ServerKeygenResult{}, fmt.Errorf("protocol task panicked: %v", rec)}
			}
		}()
		d, e := fn(ctx)
		done <- res{d, e}
	}); err != nil {
		return ServerKeygenResult{}, bulkhead.ErrRejected
	}
	r := <-done
	return r.result, r.err
}

// recordDecision withholds the normal response until the configured log has acknowledged it.
func (s *Server) recordDecision(w http.ResponseWriter, r *http.Request, opType, decision, reason string) bool {
	if err := s.audit(r.Context(), opType, decision, reason); err != nil {
		http.Error(w, "est: audit unavailable", http.StatusServiceUnavailable)
		return false
	}
	return true
}

// audit emits an AN-2 enrollment event (actor attached from ctx). A nil log is a
// no-op.
func (s *Server) audit(ctx context.Context, opType, decision, reason string) error {
	if s.log == nil {
		return nil
	}
	payload, _ := json.Marshal(struct {
		Op       string `json:"op"`
		Decision string `json:"decision"`
		Reason   string `json:"reason,omitempty"`
		Profile  string `json:"profile,omitempty"`
	}{opType, decision, reason, s.profile})
	// CORRECT-004: account for a dropped audit emit (metric + WARN) instead of
	// swallowing the append error with `_, _ =`.
	return auditsink.Emit(ctx, auditsink.AuditorFunc(func(ctx context.Context, et, tid string, d []byte) error {
		_, err := s.log.Append(ctx, events.Event{Type: et, TenantID: tid, Data: d})
		return err
	}), nil, "protocol.est."+opType, tenantFromCtx(ctx), payload)
}

// tenantFromCtx resolves the tenant the EST endpoint serves. EST endpoints are
// tenant-scoped by their mount (S15.0); when unset (standalone/tests) the event is
// honestly unattributed to a tenant.
func tenantFromCtx(ctx context.Context) string {
	if t, ok := ctx.Value(tenantKey{}).(string); ok {
		return t
	}
	return ""
}

type tenantKey struct{}

// WithTenant tags ctx with the tenant an EST request serves (used by the live mount).
func WithTenant(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, tenantKey{}, tenant)
}
