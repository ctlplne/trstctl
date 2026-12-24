// SPDX-License-Identifier: BUSL-1.1

package scep

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/protocols/bodylimit"
)

const (
	// EventRequestObserved records a tenant-bound SCEP request after any configured
	// challenge is validated and before issuance. It is the immutable requested-stage
	// evidence used by the MDM trace; a transaction id in a correlation row is
	// only a join key and cannot substitute for this event.
	EventRequestObserved = "protocol.scep.request.observed"
	// EventIssuanceObserved records the terminal issuance outcome for that exact
	// transaction. Successful values include the minted certificate identity;
	// failures include a bounded operator-facing reason and no invented cert.
	EventIssuanceObserved = "protocol.scep.issuance.observed"
)

// AttemptEvidence is the public, secret-free event payload that joins an MDM
// device to one SCEP attempt. DeviceSerial is taken from the verified CSR common
// name (the documented Intune/Jamf profile convention), never from an MDM row.
// The certificate fields exist only after the enroller returned a parseable leaf.
type AttemptEvidence struct {
	TransactionID          string    `json:"transaction_id"`
	DeviceSerial           string    `json:"device_serial"`
	Profile                string    `json:"profile,omitempty"`
	EnrollmentAuthorized   bool      `json:"enrollment_authorized,omitempty"`
	Outcome                string    `json:"outcome"`
	Detail                 string    `json:"detail,omitempty"`
	CertificateSerial      string    `json:"certificate_serial,omitempty"`
	CertificateFingerprint string    `json:"certificate_fingerprint,omitempty"`
	CertificateNotAfter    time.Time `json:"certificate_not_after,omitempty"`
}

// ErrRenewalSignerRejected identifies a refused device credential. Other
// admission failures, including missing configuration, have no such proof.
var ErrRenewalSignerRejected = errors.New("scep: previous device certificate not accepted")
var errRenewalAdmission = errors.New("scep: renewal authorization unavailable")

// Enroller brokers a SCEP enrollment to the platform issuance path: it validates the CSR
// against profileName (S8.1) and mints a certificate idempotently (AN-5/AN-6). Same
// contract as the EST Enroller; a real implementation wraps the issuance service, tests
// inject a double.
type Enroller interface {
	Enroll(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) (leafDER []byte, err error)
}

// ChallengeRequest is the full input to a SCEP challenge-password decision.
type ChallengeRequest struct {
	TenantID      string
	Challenge     string
	CSRDER        []byte
	TransactionID string
}

// ChallengeRefusal says why a challenge validator refused a challenge.
type ChallengeRefusal string

const (
	ChallengeReused      ChallengeRefusal = "reused"
	ChallengeUnknown     ChallengeRefusal = "unknown"
	ChallengeExpired     ChallengeRefusal = "expired"
	ChallengeUnavailable ChallengeRefusal = "unavailable"
)

// ChallengeError is a challenge refusal with its kind. A validator that returns
// any other error is recorded as ChallengeUnknown.
type ChallengeError struct {
	Kind ChallengeRefusal
	Err  error
	// Record writes the refusal's decision event. The server calls it only
	// for a refusal it is willing to retain.
	Record func(context.Context)
}

func (e *ChallengeError) Error() string { return e.Err.Error() }
func (e *ChallengeError) Unwrap() error { return e.Err }

// ChallengeValidator validates a SCEP challengePassword before issuance.
type ChallengeValidator func(context.Context, ChallengeRequest) error

// ChallengeProfileValidator authenticates a challenge and selects the issuing
// profile bound to its verified MDM policy. An empty result uses ProfileName.
type ChallengeProfileValidator func(context.Context, ChallengeRequest) (string, error)

// Server is the RFC 8894 SCEP endpoint set (GetCACaps, GetCACert, PKIOperation), served
// under /scep. The S15.0 assembly mounts Handler() in the live control plane.
type Server struct {
	enroller         Enroller
	caChain          [][]byte // CA chain (DER) for GetCACert
	raCertDER        []byte   // RA/CA cert for CMS decrypt + reply signing
	raKeyPKCS8       []byte   // RA/CA RSA key (PKCS#8) — loaded from the sealed server RA identity
	profile          string
	pool             *bulkhead.Pool
	log              *events.Log
	challenge        ChallengeValidator // optional MDM challenge-password validator (S8.5)
	challengeProfile ChallengeProfileValidator
	deviceLimit      int
	deviceWindow     time.Duration
	deviceLimiter    *deviceWindowCounter
	messageFailures  *failureWindow
	challengeRecords *failureWindow
	onFailure        func(context.Context, enrollmentdiag.Diagnosis)
	onRefusal        func(string)
	refusalCause     func(error) enrollmentdiag.Cause
	verifyCSR        func([]byte) error
	inspectCSR       func([]byte) (crypto.CSRInfo, error)
	identity         func() *Identity
	enrollmentChain  func(context.Context) ([][]byte, error)
	admitRenewal     func(context.Context, string, *crypto.SCEPRequest) (context.Context, error)
	mux              *http.ServeMux
}

// Identity is what a SCEP server answers with at one moment (C0153, C0156):
// the certificates GetCACert returns, the certificate and key that open request
// envelopes, and the certificate and signer that sign replies. The served
// composition uses one key to decrypt and another, held by the signer, to
// sign, and swaps the whole identity when it is renewed.
type Identity struct {
	// ChainDER is GetCACert's answer: the encryption certificate, the
	// reply-signing certificate, then the issuing CA.
	ChainDER [][]byte
	// RecipientCertDER and RecipientKeyPKCS8 open the request envelope.
	RecipientCertDER  []byte
	RecipientKeyPKCS8 []byte
	// SignerCertDER and Signer sign the reply.
	SignerCertDER []byte
	Signer        crypto.DigestSigner
}

// current returns the identity for one request. With no Identity provider it
// is the fixed pair from Config, one key doing both jobs.
func (s *Server) current() *Identity {
	if s.identity != nil {
		return s.identity()
	}
	return &Identity{ChainDER: s.caChain, RecipientCertDER: s.raCertDER, RecipientKeyPKCS8: s.raKeyPKCS8}
}

// signReply signs a CertRep with the identity that opened the request.
func (id *Identity) signReply(leaf []byte, req *crypto.SCEPRequest) ([]byte, error) {
	if id.Signer != nil {
		return crypto.BuildSCEPSuccessWithSigner(leaf, id.SignerCertDER, id.Signer, req)
	}
	return crypto.BuildSCEPSuccess(leaf, id.RecipientCertDER, id.RecipientKeyPKCS8, req)
}

// Config wires a Server. RACertDER/RAKeyPKCS8 are the RSA key pair SCEP uses for CMS
// transport (decrypt the request envelope, sign the reply) — deliberately distinct from
// the platform CA signing key in the isolated signer (AN-4): SCEP's transport key never
// enters the signer process. The served composition persists this identity sealed at
// rest so SCEP clients can cache GetCACert material across restarts/replicas.
type Config struct {
	// AdmitRenewal checks the CMS signer and CSR after challenge validation
	// and before signing. The served mount binds the original local issuer.
	AdmitRenewal func(context.Context, string, *crypto.SCEPRequest) (context.Context, error)
	Enroller     Enroller
	CAChainDER   [][]byte
	RACertDER    []byte
	RAKeyPKCS8   []byte
	ProfileName  string
	Pool         *bulkhead.Pool // AN-7; nil runs inline
	Log          *events.Log    // AN-2; nil disables audit
	// ChallengeValidator, when set, validates the SCEP challengePassword (from the CSR)
	// before issuance — the Intune/JAMF MDM gate (S8.5). nil means no challenge required.
	ChallengeValidator ChallengeValidator
	// ChallengeProfileValidator selects the profile from the verified challenge.
	// Served policy-backed SCEP uses this instead of a global default profile.
	ChallengeProfileValidator ChallengeProfileValidator
	// MaxEnrollmentsPerDevice caps enrollments per tenant/profile/device subject in
	// DeviceRateLimitWindow. Zero disables the limiter; served deployments should
	// use a non-zero cap for MDM-backed profiles so one device cannot flood issuance.
	MaxEnrollmentsPerDevice int
	DeviceRateLimitWindow   time.Duration
	// FailureDiagnosis receives typed refusal evidence for tenant-scoped durable
	// projection by the served assembly.
	FailureDiagnosis func(context.Context, enrollmentdiag.Diagnosis)
	// RefusalCause lets the issuer name a typed profile or name refusal behind
	// the coarse HTTP answer.
	RefusalCause func(error) enrollmentdiag.Cause
	// RefusalCount observes fixed preauthorization stages without retaining
	// caller-supplied transaction or device identifiers.
	RefusalCount func(string)
	// CSRVerifier/CSRInspector are the feature-neutral production seams for
	// subject algorithms the core parser cannot check (a pure ML-DSA PKCS#10),
	// mirroring EST and CMP. The CMS transport stays RSA and core-verified;
	// only the enveloped CSR's verification and name inspection are delegated.
	// Nil keeps the core parser.
	CSRVerifier  func([]byte) error
	CSRInspector func([]byte) (crypto.CSRInfo, error)
	// Identity, when set, supplies the certificates and keys per request and
	// replaces CAChainDER, RACertDER and RAKeyPKCS8. A nil result answers
	// "unavailable".
	Identity func() *Identity
	// EnrollmentChain adds the current leaf issuer chain when a separate
	// authority signs device certificates. Keep the RA certificates first.
	EnrollmentChain func(context.Context) ([][]byte, error)
}

// New builds the SCEP server.
func New(cfg Config) *Server {
	s := &Server{
		enroller: cfg.Enroller, caChain: cfg.CAChainDER, raCertDER: cfg.RACertDER,
		raKeyPKCS8: cfg.RAKeyPKCS8, profile: cfg.ProfileName, pool: cfg.Pool, log: cfg.Log,
		challenge: cfg.ChallengeValidator, challengeProfile: cfg.ChallengeProfileValidator,
		deviceLimit:  cfg.MaxEnrollmentsPerDevice,
		deviceWindow: cfg.DeviceRateLimitWindow, deviceLimiter: newDeviceWindowCounter(nil), messageFailures: newFailureWindow(nil), challengeRecords: newFailureWindow(nil), onFailure: cfg.FailureDiagnosis,
		onRefusal: cfg.RefusalCount, refusalCause: cfg.RefusalCause,
		verifyCSR: cfg.CSRVerifier, inspectCSR: cfg.CSRInspector, identity: cfg.Identity,
		enrollmentChain: cfg.EnrollmentChain,
		admitRenewal:    cfg.AdmitRenewal,
	}
	if s.inspectCSR == nil {
		s.inspectCSR = crypto.InspectCSR
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/scep", s.handle)
	mux.HandleFunc("/scep/pkiclient.exe", s.handle) // the path many SCEP clients default to
	s.mux = mux
	return s
}

// Handler returns the SCEP http.Handler.
func (s *Server) Handler() http.Handler { return s.mux }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

const maxPKIBody = 1 << 18 // 256 KiB; a pkiMessage is small — bound untrusted input.

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Query().Get("operation") {
	case "GetCACaps":
		s.getCACaps(w)
	case "GetCACert":
		s.getCACert(w, r)
	case "PKIOperation":
		s.pkiOperation(w, r)
	default:
		http.Error(w, "scep: unknown operation", http.StatusBadRequest)
	}
}

func (s *Server) getCACaps(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "Renewal\nPOSTPKIOperation\nSHA-256\nSHA-512\nAES\nSCEPStandard\n")
}

func (s *Server) getCACert(w http.ResponseWriter, r *http.Request) {
	var chain [][]byte
	if id := s.current(); id != nil {
		chain = id.ChainDER
	}
	if len(chain) > 0 && s.enrollmentChain != nil {
		issuers, err := s.enrollmentChain(r.Context())
		if err != nil {
			http.Error(w, "scep: CA unavailable", http.StatusServiceUnavailable)
			return
		}
		chain = withoutRepeats(append(chain[:len(chain):len(chain)], issuers...))
	}
	switch len(chain) {
	case 0:
		http.Error(w, "scep: CA unavailable", http.StatusServiceUnavailable)
	case 1:
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		_, _ = w.Write(chain[0])
	default:
		p7, err := crypto.DegeneratePKCS7(chain)
		if err != nil {
			http.Error(w, "scep: CA unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-ra-cert")
		_, _ = w.Write(p7)
	}
}

// withoutRepeats drops a certificate that an earlier one in the list repeats:
// the identity and the profile can both name the issuing CA.
func withoutRepeats(chain [][]byte) [][]byte {
	out := make([][]byte, 0, len(chain))
	for _, der := range chain {
		if !slices.ContainsFunc(out, func(seen []byte) bool { return bytes.Equal(seen, der) }) {
			out = append(out, der)
		}
	}
	return out
}

func (s *Server) pkiOperation(w http.ResponseWriter, r *http.Request) {
	body, err := readPKIMessage(r)
	if err != nil {
		s.countRefusal("body")
		if errors.Is(err, bodylimit.ErrTooLarge) {
			http.Error(w, "scep: request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// A source that keeps sending messages that fail is refused before the RA
	// key is used again (C0153, C0156).
	source := tenantFromCtx(r.Context()) + "|" + netsec.ClientLimiterKey(r)
	if s.messageFailures.blocked(source) {
		s.countRefusal("message_rate")
		http.Error(w, "scep: too many failed requests; retry later", http.StatusTooManyRequests)
		return
	}
	// One identity serves the whole request: the reply is signed by the
	// generation that opened it, even if a renewal lands in between.
	identity := s.current()
	if identity == nil {
		http.Error(w, "scep: CA unavailable", http.StatusServiceUnavailable)
		return
	}
	req, err := crypto.ParseSCEPRequestWithVerifier(body, identity.RecipientCertDER, identity.RecipientKeyPKCS8, s.verifyCSR)
	if err != nil {
		s.messageFailures.record(source)
		s.countRefusal("message")
		// A message that cannot be read leaves no record, so an unauthenticated sender cannot
		// fill the tenant's history. A message that was read far enough to see that its signing
		// key is too weak is a device with a settings problem, and the operator hears about it.
		if detail := enrollmentdiag.KeyRefusalDetail(err); detail != "" {
			// Anyone can sign a message with a key of their own, so these records share one row
			// and a few of them a minute, whatever the number of senders.
			if window := tenantFromCtx(r.Context()) + "|anyone"; !s.challengeRecords.blocked(window) {
				s.challengeRecords.record(window)
				s.emitFailure(r, enrollmentdiag.ClassifySCEP(enrollmentdiag.StepOrder, "badRequest", err), "scep:pkiOperation", "")
			} else {
				s.countRefusal("challenge_unrecorded")
			}
			http.Error(w, "scep: bad request: "+detail, http.StatusBadRequest)
			return
		}
		http.Error(w, "scep: bad request", http.StatusBadRequest)
		return
	}
	deviceSerial, err := scepDeviceSerial(s.inspectCSR, req.CSRDER)
	if err != nil {
		s.countRefusal("csr")
		http.Error(w, "scep: bad request", http.StatusBadRequest)
		return
	}
	identityRef := scepIdentityRef(s.inspectCSR, req.CSRDER, deviceSerial)
	profile := s.profile
	baseEvidence := AttemptEvidence{
		TransactionID: req.TransactionID, DeviceSerial: deviceSerial, Profile: profile,
	}
	if s.challenge != nil || s.challengeProfile != nil {
		pw, _ := crypto.ChallengePasswordFromCSR(req.CSRDER)
		challengeReq := ChallengeRequest{
			TenantID:      tenantFromCtx(r.Context()),
			Challenge:     pw,
			CSRDER:        req.CSRDER,
			TransactionID: req.TransactionID,
		}
		var cerr error
		if s.challengeProfile != nil {
			var selected string
			selected, cerr = s.challengeProfile(r.Context(), challengeReq)
			if selected != "" {
				profile = selected
			}
		} else {
			cerr = s.challenge(r.Context(), challengeReq)
		}
		if cerr != nil {
			s.countRefusal("challenge")
			s.recordChallengeRefusal(r, req.TransactionID, identityRef, cerr)
			http.Error(w, "scep: challenge rejected", http.StatusForbidden)
			return
		}
		baseEvidence.Profile = profile
	}
	baseEvidence.EnrollmentAuthorized = s.challenge != nil || s.challengeProfile != nil
	requestEvidence := baseEvidence
	requestEvidence.Outcome = "ok"
	requestEvidence.Detail = "The SCEP request was authorized and bound to this transaction and device serial."
	needsRenewal := req.RequiresRenewalAdmission()
	if needsRenewal {
		requestEvidence.Detail = "The renewal request passed the initial request checks. The previous device certificate still needs verification."
	}
	s.emitAttempt(r.Context(), EventRequestObserved, requestEvidence)
	allowed, err := s.allowDeviceEnrollment(r.Context(), req.CSRDER, profile)
	if err != nil {
		_ = s.auditProfile(r.Context(), "deny", "invalid csr", req.TransactionID, profile)
		failed := baseEvidence
		failed.Outcome = "failed"
		failed.Detail = "The certificate request did not satisfy the device enrollment checks."
		s.emitAttempt(r.Context(), EventIssuanceObserved, failed)
		s.emitFailure(r, enrollmentdiag.Diagnose(enrollmentdiag.ProtocolSCEP, enrollmentdiag.StepOrder, enrollmentdiag.CauseRequestMalformed),
			"scep:"+req.TransactionID, identityRef)
		http.Error(w, "scep: bad request", http.StatusBadRequest)
		return
	}
	if !allowed {
		_ = s.auditProfile(r.Context(), "shed", "device rate limit", req.TransactionID, profile)
		failed := baseEvidence
		failed.Outcome = "failed"
		failed.Detail = "The per-device SCEP rate limit refused this attempt; wait for the configured window before retrying."
		s.emitAttempt(r.Context(), EventIssuanceObserved, failed)
		s.emitFailure(r, enrollmentdiag.Diagnose(enrollmentdiag.ProtocolSCEP, enrollmentdiag.StepOrder, enrollmentdiag.CauseRateLimited),
			"scep:"+req.TransactionID, identityRef)
		http.Error(w, "scep: device rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	issuedEvidence := baseEvidence
	reply, rerr := s.runBounded(r.Context(), func(ctx context.Context) ([]byte, error) {
		if needsRenewal {
			if s.admitRenewal == nil {
				return nil, errRenewalAdmission
			}
			admitted, err := s.admitRenewal(ctx, profile, req)
			if errors.Is(err, ErrRenewalSignerRejected) {
				return nil, ErrRenewalSignerRejected
			}
			if err != nil || admitted == nil {
				return nil, errRenewalAdmission
			}
			ctx = admitted
		}
		// The transaction id makes a retried enrollment idempotent (AN-5).
		leaf, err := s.enroller.Enroll(ctx, req.CSRDER, profile, "scep", scepIdempotencyKey(req))
		if err != nil {
			return nil, err
		}
		info, err := certinfo.Inspect(leaf)
		if err != nil {
			return nil, errors.New("scep: enroller returned an invalid certificate")
		}
		issuedEvidence.Outcome = "ok"
		issuedEvidence.Detail = "The signer-backed issuance path minted this certificate for the SCEP transaction."
		issuedEvidence.CertificateSerial = info.SerialNumber
		issuedEvidence.CertificateFingerprint = info.SHA256Fingerprint
		issuedEvidence.CertificateNotAfter = info.NotAfter.UTC()
		return identity.signReply(leaf, req)
	})
	reason, retryAfter, undecided := enrollmentdiag.Undecided(rerr)
	switch {
	case errors.Is(rerr, bulkhead.ErrRejected):
		_ = s.auditProfile(r.Context(), "shed", "bulkhead full", req.TransactionID, profile)
		failed := baseEvidence
		failed.Outcome = "failed"
		failed.Detail = "The bounded SCEP worker pool was full; retry this same transaction."
		s.emitAttempt(r.Context(), EventIssuanceObserved, failed)
		s.emitFailure(r, enrollmentdiag.ClassifySCEP(enrollmentdiag.StepIssue, "badRequest", rerr),
			"scep:"+req.TransactionID, identityRef)
		http.Error(w, "busy", http.StatusServiceUnavailable)
	case undecided:
		_ = s.auditProfile(r.Context(), "shed", reason, req.TransactionID, profile)
		failed := baseEvidence
		failed.Outcome = "failed"
		failed.Detail = "Nothing was decided: " + reason + ". Retry this same transaction."
		s.emitAttempt(r.Context(), EventIssuanceObserved, failed)
		s.emitFailure(r, enrollmentdiag.ClassifySCEP(enrollmentdiag.StepIssue, "", rerr),
			"scep:"+req.TransactionID, identityRef)
		w.Header().Set("Retry-After", retryAfter)
		http.Error(w, "scep: "+reason+"; retry", http.StatusServiceUnavailable)
	case errors.Is(rerr, ErrRenewalSignerRejected), errors.Is(rerr, errRenewalAdmission):
		_ = s.auditProfile(r.Context(), "deny", rerr.Error(), req.TransactionID, profile)
		failed := baseEvidence
		failed.Outcome = "failed"
		failed.Detail = "Renewal authorization was unavailable. Check the enrollment profile and issuer before retrying."
		cause := enrollmentdiag.CauseUnknown
		if errors.Is(rerr, ErrRenewalSignerRejected) {
			failed.Detail = "The renewal certificate was refused. Check the device names, original issuer, validity and revocation status before retrying."
			cause = enrollmentdiag.CauseClientCertRejected
		}
		s.emitAttempt(r.Context(), EventIssuanceObserved, failed)
		s.emitFailure(r, enrollmentdiag.Diagnose(enrollmentdiag.ProtocolSCEP, enrollmentdiag.StepAuthorize, cause), "scep:"+req.TransactionID, identityRef)
		http.Error(w, "scep: enrollment refused", http.StatusForbidden)
	case rerr != nil:
		_ = s.auditProfile(r.Context(), "deny", rerr.Error(), req.TransactionID, profile)
		failed := baseEvidence
		failed.Outcome = "failed"
		failed.Detail = "The signer-backed issuance path refused this request; inspect the profile and signer evidence before retrying."
		keyDetail := enrollmentdiag.KeyRefusalDetail(rerr)
		if keyDetail != "" {
			failed.Detail = "The subject key was refused: " + keyDetail + "."
		}
		s.emitAttempt(r.Context(), EventIssuanceObserved, failed)
		diagnosis := enrollmentdiag.ClassifySCEP(enrollmentdiag.StepIssue, "badRequest", rerr)
		if s.refusalCause != nil && diagnosis.Cause == enrollmentdiag.CauseUnknown {
			if cause := s.refusalCause(rerr); cause != enrollmentdiag.CauseUnknown {
				diagnosis = enrollmentdiag.Diagnose(enrollmentdiag.ProtocolSCEP, enrollmentdiag.StepAuthorize, cause)
			}
		}
		s.emitFailure(r, diagnosis, "scep:"+req.TransactionID, identityRef)
		if keyDetail != "" {
			http.Error(w, "scep: enrollment refused: "+keyDetail, http.StatusForbidden)
			return
		}
		http.Error(w, "scep: enrollment refused", http.StatusForbidden)
	default:
		// M0085: like EST, withhold the reply when the allow decision cannot be
		// recorded. The device retries the same transaction.
		if err := s.auditProfile(r.Context(), "allow", "", req.TransactionID, profile); err != nil {
			http.Error(w, "scep: audit unavailable", http.StatusServiceUnavailable)
			return
		}
		s.emitAttempt(r.Context(), EventIssuanceObserved, issuedEvidence)
		w.Header().Set("Content-Type", "application/x-pki-message")
		_, _ = w.Write(reply)
	}
}

// recordChallengeRefusal leaves the audit event and the enrollment failure row
// for a challenge that was not accepted. The row says whether the challenge
// was used before, has expired, or is not one this tenant issued.
func (s *Server) recordChallengeRefusal(r *http.Request, txid, identityRef string, err error) {
	kind := ChallengeUnknown
	var refusal *ChallengeError
	if errors.As(err, &refusal) {
		kind = refusal.Kind
	}
	// A challenge that verified, then was reused or had expired, came from a
	// sender that holds a real one, so its record names the transaction and
	// device. Any other refusal comes from anyone who can reach the endpoint,
	// and those share one row. Neither may fill the tenant's history: whatever
	// the number of senders, a few refusals of each kind a minute leave a
	// record, and the metric counts the others.
	operationRef, sender := "scep:"+txid, "holder"
	if kind != ChallengeReused && kind != ChallengeExpired {
		operationRef, identityRef, sender = "scep:challenge", "", "anyone"
	}
	window := tenantFromCtx(r.Context()) + "|" + sender
	if s.challengeRecords.blocked(window) {
		s.countRefusal("challenge_unrecorded")
		return
	}
	s.challengeRecords.record(window)
	if refusal != nil && refusal.Record != nil {
		refusal.Record(r.Context())
	}
	_ = s.auditProfile(r.Context(), "deny", "challenge "+string(kind), txid, s.profile)
	s.emitFailure(r, enrollmentdiag.ChallengeRefused(string(kind)), operationRef, identityRef)
}

func (s *Server) countRefusal(stage string) {
	if s.onRefusal != nil {
		s.onRefusal(stage)
	}
}

func (s *Server) emitFailure(r *http.Request, diagnosis enrollmentdiag.Diagnosis, operationRef, identityRef string) {
	if s.onFailure == nil || r == nil {
		return
	}
	s.onFailure(r.Context(), diagnosis.WithEvidence(enrollmentdiag.Evidence{
		OperationRef: operationRef, IdentityRef: identityRef, EndpointRef: strings.TrimSpace(r.Host),
	}))
}

func scepIdentityRef(inspect func([]byte) (crypto.CSRInfo, error), csrDER []byte, deviceSerial string) string {
	if info, err := inspect(csrDER); err == nil && len(info.DNSNames) > 0 {
		if name := strings.ToLower(strings.TrimSpace(info.DNSNames[0])); name != "" {
			return "dns:" + name
		}
	}
	return "device:" + deviceSerial
}

func scepDeviceSerial(inspect func([]byte) (crypto.CSRInfo, error), csrDER []byte) (string, error) {
	info, err := inspect(csrDER)
	if err != nil {
		return "", err
	}
	serial := strings.ToUpper(strings.TrimSpace(info.CommonName))
	if serial == "" {
		return "", errors.New("scep: device CSR common name is empty")
	}
	if len(serial) > 128 {
		return "", errors.New("scep: device CSR common name exceeds 128 bytes")
	}
	return serial, nil
}

// readPKIMessage reads the pkiMessage DER from a POST body or a base64 GET "message".
func readPKIMessage(r *http.Request) ([]byte, error) {
	if r.Method == http.MethodPost {
		b, err := bodylimit.ReadAll(r.Body, maxPKIBody)
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			return nil, errors.New("scep: empty PKIOperation body")
		}
		return b, nil
	}
	msg := r.URL.Query().Get("message")
	if msg == "" {
		return nil, errors.New("scep: missing message")
	}
	// FUZZ-005: the GET form decodes the base64 `message` directly, bypassing the
	// POST body cap. Reject an over-cap encoded value BEFORE base64 decode (the
	// decoded DER is bounded by maxPKIBody, and base64 inflates by 4/3), so a
	// hostile GET cannot allocate an unbounded decode buffer. Surface ErrTooLarge
	// so the handler maps it to 413 exactly like the POST path.
	if len(msg) > base64.StdEncoding.EncodedLen(maxPKIBody) {
		return nil, bodylimit.ErrTooLarge
	}
	der, err := base64.StdEncoding.DecodeString(msg)
	if err != nil {
		return nil, errors.New("scep: message is not valid base64")
	}
	return der, nil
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

func (s *Server) allowDeviceEnrollment(ctx context.Context, csrDER []byte, profile string) (bool, error) {
	if s.deviceLimit <= 0 {
		return true, nil
	}
	info, err := s.inspectCSR(csrDER)
	if err != nil {
		return false, err
	}
	subject := info.CommonName
	if subject == "" && len(info.DNSNames) > 0 {
		subject = info.DNSNames[0]
	}
	if subject == "" {
		subject = base64.StdEncoding.EncodeToString(csrDER)
	}
	key := tenantFromCtx(ctx) + "|" + profile + "|" + subject
	return s.deviceLimiter.Allow(key, s.deviceLimit, s.deviceWindow), nil
}

func (s *Server) audit(ctx context.Context, decision, reason, txid string) {
	_ = s.auditProfile(ctx, decision, reason, txid, s.profile)
}

func (s *Server) auditProfile(ctx context.Context, decision, reason, txid, profile string) error {
	if s.log == nil {
		return nil
	}
	payload, _ := json.Marshal(struct {
		Op            string `json:"op"`
		Decision      string `json:"decision"`
		Reason        string `json:"reason,omitempty"`
		TransactionID string `json:"transaction_id,omitempty"`
		Profile       string `json:"profile,omitempty"`
	}{"scep-enroll", decision, reason, txid, profile})
	// CORRECT-004: account for a dropped audit emit (metric + WARN) instead of
	// swallowing the append error with `_, _ =`.
	return auditsink.Emit(ctx, auditsink.AuditorFunc(func(ctx context.Context, et, tid string, d []byte) error {
		_, err := s.log.Append(ctx, events.Event{Type: et, TenantID: tid, Data: d})
		return err
	}), nil, "protocol.scep.enroll", tenantFromCtx(ctx), payload)
}

func (s *Server) emitAttempt(ctx context.Context, eventType string, evidence AttemptEvidence) {
	if s.log == nil {
		return
	}
	payload, err := json.Marshal(evidence)
	if err != nil {
		return
	}
	_ = auditsink.Emit(ctx, auditsink.AuditorFunc(func(ctx context.Context, et, tid string, d []byte) error {
		_, err := s.log.Append(ctx, events.Event{Type: et, TenantID: tid, Data: d})
		return err
	}), nil, eventType, tenantFromCtx(ctx), payload)
}

type tenantKey struct{}

func tenantFromCtx(ctx context.Context) string {
	if t, ok := ctx.Value(tenantKey{}).(string); ok {
		return t
	}
	return ""
}

// WithTenant tags ctx with the tenant a SCEP request serves (used by the live mount).
func WithTenant(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, tenantKey{}, tenant)
}

// scepIdempotencyKey is the issuance dedup key. The transactionID is chosen by
// the client, so it also binds the exact CSR: a retry still collapses, while a
// different request that reuses the ID gets its own issuance (C0403).
func scepIdempotencyKey(req *crypto.SCEPRequest) string {
	return "scep:" + req.TransactionID + ":" + crypto.SHA256Hex(req.CSRDER)
}
