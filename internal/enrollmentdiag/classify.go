// SPDX-License-Identifier: BUSL-1.1

package enrollmentdiag

import (
	"context"
	"errors"
	"net"
	"strings"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
)

// Turning a real failure into a diagnosis (epic I4).
//
// The vocabulary next door has been complete for a while and had no callers:
// every value defined, every remediation written, and nothing in the served
// binary ever producing one. That is worth naming rather than quietly fixing,
// because a diagnosis catalog with no classifier is the same shape of defect
// it exists to describe — a capability that looks finished from the inside.
//
// The classifier's whole job is to be conservative. A wrong diagnosis is worse
// than none: it sends an operator to the DNS zone when the responder was
// unreachable, and they lose an hour before they think to doubt the tool. So
// this matches on conditions that are unambiguous and returns CauseUnknown for
// everything else, which the catalog already treats as a first-class answer
// rather than a fallback.

// ClassifyACME diagnoses an ACME failure from the problem type the server
// returned and the step that was running.
//
// The urn:ietf:params:acme:error:* types are a closed set defined by RFC 8555,
// which is what makes this safe to switch on: the server is telling us in a
// vocabulary it and we both agreed to, rather than in prose we would be guessing
// at.
// ErrChallengeNotVisible marks a validation failure where the authority could
// not read the challenge at all, as opposed to reading a wrong value.
var ErrChallengeNotVisible = errors.New("enrollmentdiag: challenge not visible")

// Undecided reports whether an enrollment ended without a verdict, because the signer did
// not answer or time ran out, with the reason for the audit log and how many seconds the
// client should wait. Such a client must hear that it may ask again: a refusal tells a
// device to stop, and stands in the audit log as a denial nobody made.
func Undecided(err error) (reason, retryAfter string, undecided bool) {
	switch {
	case errors.Is(err, crypto.ErrSignerUnavailable):
		return "the signer did not answer", "5", true
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "enrollment did not finish before its deadline", "1", true
	}
	return "", "", false
}

func ClassifyACME(step Step, problemType string, err error) Diagnosis {
	if errors.Is(err, crypto.ErrSignerUnavailable) {
		return Diagnose(ProtocolACME, StepIssue, CauseSignerUnavailable)
	}
	if errors.Is(err, profile.ErrApprovalRequired) {
		return Diagnose(ProtocolACME, StepAuthorize, CauseApprovalRequired)
	}
	if step == StepIssue && crypto.IsLeafValidityViolation(err) {
		return Diagnose(ProtocolACME, step, CauseValidityNotPermitted)
	}
	var failure *ChallengeFailure
	if errors.As(err, &failure) {
		return failure.diagnose(step)
	}
	var clientRecord *ClientRecordFailure
	if errors.As(err, &clientRecord) {
		d := Diagnose(ProtocolACME, orDefault(step, StepValidation), CauseChallengeNotVisible)
		d.Summary, d.Remediation = clientRecord.words()
		return d
	}
	switch normalizeProblem(problemType) {
	case "dns", "connection":
		// The authority could not reach or resolve the challenge. It is NOT
		// "your record is wrong": an unreachable resolver and a missing record
		// produce the same type here, and the remediation for
		// challenge_not_visible covers looking at both.
		return Diagnose(ProtocolACME, orDefault(step, StepValidation), CauseChallengeNotVisible)
	case "incorrectresponse", "unauthorized":
		if step == StepAccount || step == StepAuthorize {
			return Diagnose(ProtocolACME, step, CauseEABUnauthorized)
		}
		// C0450: the response says only "validation failed"; the cause still
		// tells an operator whether the challenge was unreachable or wrong.
		if errors.Is(err, ErrChallengeNotVisible) || isUnreachable(err) {
			return Diagnose(ProtocolACME, orDefault(step, StepValidation), CauseChallengeNotVisible)
		}
		return Diagnose(ProtocolACME, orDefault(step, StepValidation), CauseChallengeWrongValue)
	case "ratelimited":
		return Diagnose(ProtocolACME, orDefault(step, StepOrder), CauseRateLimited)
	case "rejectedidentifier", "unsupportedidentifier":
		return Diagnose(ProtocolACME, orDefault(step, StepOrder), CauseNameNotPermitted)
	case "externalaccountrequired":
		return Diagnose(ProtocolACME, StepAccount, CauseEABUnauthorized)
	}
	// No recognized problem type. Before giving up, a transport failure is
	// unambiguous enough to name on its own.
	if isUnreachable(err) {
		return Diagnose(ProtocolACME, orDefault(step, StepOrder), CauseResponderUnreachable)
	}
	return Diagnose(ProtocolACME, orDefault(step, StepUnknownStep), CauseUnknown)
}

// ClassifyEST diagnoses an EST failure from the HTTP status and step.
//
// EST carries far less structure than ACME — the RFC 7030 surface is mostly
// status codes — so this classifies less and reaches CauseUnknown sooner. That
// asymmetry is honest: a protocol that says less about why it refused should
// produce fewer confident diagnoses, not the same number with worse evidence.
func ClassifyEST(step Step, status int, err error) Diagnosis {
	switch {
	case errors.Is(err, crypto.ErrSignerUnavailable):
		return Diagnose(ProtocolEST, StepIssue, CauseSignerUnavailable)
	case isCommonFailure(err):
		d, _ := classifyCommon(ProtocolEST, step, err)
		return d
	case isUnreachable(err):
		return Diagnose(ProtocolEST, orDefault(step, StepAccount), CauseResponderUnreachable)
	case status == 401:
		// The client did not authenticate. For EST that is the TLS client
		// certificate or the HTTP credential, both of which the remediation
		// for client_cert_rejected names.
		return Diagnose(ProtocolEST, StepAccount, CauseClientCertRejected)
	case status == 403:
		// Authenticated and not permitted, which is a policy decision rather
		// than a credential problem — a different place to look.
		return Diagnose(ProtocolEST, orDefault(step, StepAuthorize), CauseTemplateACLDenied)
	case status == 429:
		return Diagnose(ProtocolEST, orDefault(step, StepOrder), CauseRateLimited)
	}
	return Diagnose(ProtocolEST, orDefault(step, StepUnknownStep), CauseUnknown)
}

func isCommonFailure(err error) bool {
	_, ok := classifyCommon(ProtocolEST, "", err)
	return ok
}

// classifyCommon places the failures every protocol shares: the worker pool
// was full, the deadline passed, the request's key was refused, a renewal did
// not keep its identity, or the issuer refused a name or the profile.
func classifyCommon(p Protocol, step Step, err error) (Diagnosis, bool) {
	switch {
	case err == nil:
		return Diagnosis{}, false
	case errors.Is(err, bulkhead.ErrRejected):
		return Diagnose(p, orDefault(step, StepIssue), CauseCapacityFull), true
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return Diagnose(p, orDefault(step, StepIssue), CauseTimedOut), true
	case RefusedKey(err):
		d := Diagnose(p, orDefault(step, StepIssue), CauseKeyRefused)
		if detail := KeyRefusalDetail(err); detail != "" {
			d.Summary = "The key in the request was refused: " + detail + "."
		}
		return d, true
	case errors.Is(err, crypto.ErrCSRNotBoundToIdentity):
		return identityMismatch(p, step, err), true
	}
	return Diagnosis{}, false
}

// RefusedKey reports whether err refuses the key of a request: a weak or compromised
// key, a key type the server does not support, or a key below what the rule asks for.
func RefusedKey(err error) bool {
	return crypto.RefusedSubjectKey(err) || profile.KeyRefusalDetail(err) != ""
}

// KeyRefusalDetail says which key was refused and why, or returns "".
func KeyRefusalDetail(err error) string {
	if detail := crypto.SubjectKeyRefusalDetail(err); detail != "" {
		return detail
	}
	return profile.KeyRefusalDetail(err)
}

// identityMismatch names what differs between a renewal request and the
// certificate that authenticated it. The wrapped error carries the two
// values, which come from the operator's own certificate and the request.
func identityMismatch(p Protocol, step Step, err error) Diagnosis {
	d := Diagnose(p, orDefault(step, StepAuthorize), CauseNameNotPermitted)
	detail := strings.TrimPrefix(err.Error(), crypto.ErrCSRNotBoundToIdentity.Error()+": ")
	d.Summary = "A renewal must keep the identity of the certificate that signs it: " + detail + "."
	d.Remediation = "Renew with a request that has the same subject and the same subject alternative names as the current certificate; only the key may change. " +
		"To change a name, enroll again on the main listener instead of renewing."
	return d
}

// ClassifySCEP diagnoses a SCEP failure from its failInfo and step.
//
// The failInfo values are a closed set from RFC 8894, but a deliberately coarse
// one: badRequest covers most of what can go wrong. So only the values that map
// to exactly one remediation are classified.
func ClassifySCEP(step Step, failInfo string, err error) Diagnosis {
	if errors.Is(err, crypto.ErrSignerUnavailable) {
		return Diagnose(ProtocolSCEP, StepIssue, CauseSignerUnavailable)
	}
	if errors.Is(err, profile.ErrApprovalRequired) {
		return Diagnose(ProtocolSCEP, StepAuthorize, CauseApprovalRequired)
	}
	if d, ok := classifyCommon(ProtocolSCEP, step, err); ok {
		return d
	}
	switch strings.ToLower(strings.TrimSpace(failInfo)) {
	case "badalg", "badmessagecheck":
		// The request did not verify. For SCEP that is the challenge password
		// or the self-signed request signature.
		return Diagnose(ProtocolSCEP, orDefault(step, StepAccount), CauseClientCertRejected)
	case "badcertid":
		return Diagnose(ProtocolSCEP, orDefault(step, StepOrder), CauseNameNotPermitted)
	}
	if isUnreachable(err) {
		return Diagnose(ProtocolSCEP, orDefault(step, StepAccount), CauseResponderUnreachable)
	}
	// badRequest and badTime are deliberately NOT classified. badRequest is the
	// catch-all a SCEP server returns for most refusals, so mapping it to any
	// single cause would be inventing a diagnosis from a value that carries
	// none.
	return Diagnose(ProtocolSCEP, orDefault(step, StepUnknownStep), CauseUnknown)
}

// CMPReason is the closed server-side reason attached at a CMP refusal
// boundary. CMP's wire error is intentionally coarse, so the handler records
// the exact branch it took rather than asking this classifier to interpret an
// error string.
type CMPReason string

const (
	CMPReasonProtectionRejected CMPReason = "protection_rejected"
	CMPReasonIdentityMismatch   CMPReason = "identity_mismatch"
	CMPReasonCapacityRejected   CMPReason = "capacity_rejected"
	// CMPReasonBadRequest is a body that is empty, too large or not a PKIMessage
	// this server accepts.
	CMPReasonBadRequest CMPReason = "bad_request"
	// CMPReasonTrustMissing and CMPReasonTrustInvalid: no client trust anchors
	// are configured, or the configured file does not parse.
	CMPReasonTrustMissing CMPReason = "trust_missing"
	CMPReasonTrustInvalid CMPReason = "trust_invalid"
	CMPReasonUnknown      CMPReason = "unknown"
	// CMPReasonProtectionMissing: the request carried no protection
	// certificate. CMPReasonChainIncomplete: it carried the certificate but
	// not the CA that issued it.
	CMPReasonProtectionMissing CMPReason = "protection_missing"
	CMPReasonChainIncomplete   CMPReason = "chain_incomplete"
)

// CMPReasons lists every closed reason except CMPReasonUnknown. Each one is
// placed at a specific cause.
func CMPReasons() []CMPReason {
	return []CMPReason{
		CMPReasonProtectionRejected, CMPReasonIdentityMismatch, CMPReasonCapacityRejected,
		CMPReasonBadRequest, CMPReasonTrustMissing, CMPReasonTrustInvalid,
		CMPReasonProtectionMissing, CMPReasonChainIncomplete,
	}
}

// ClassifyCMP diagnoses a CMP refusal from the handler's closed reason code.
// Unrecognized codes are unknown on purpose: protocol prose and wrapped error
// strings are not reliable evidence for sending an operator to a credential,
// policy, or capacity control.
func ClassifyCMP(step Step, reason CMPReason, err error) Diagnosis {
	if errors.Is(err, crypto.ErrSignerUnavailable) {
		return Diagnose(ProtocolCMP, StepIssue, CauseSignerUnavailable)
	}
	if errors.Is(err, profile.ErrApprovalRequired) {
		return Diagnose(ProtocolCMP, StepAuthorize, CauseCMPApprovalRequired)
	}
	if d, ok := classifyCommon(ProtocolCMP, step, err); ok {
		return d
	}
	switch reason {
	case CMPReasonBadRequest:
		d := Diagnose(ProtocolCMP, orDefault(step, StepOrder), CauseRequestMalformed)
		d.Summary = "The request is not a PKIMessage this server accepts."
		d.Remediation = "Send a DER PKIMessage by HTTP POST with Content-Type application/pkixcmp. Only a p10cr is answered; kur, ir and cr are not served yet. The body must arrive whole."
		return d
	case CMPReasonTrustMissing:
		d := Diagnose(ProtocolCMP, orDefault(step, StepAccount), CauseTrustAnchorsMissing)
		d.Summary = "No CMP client trust anchors are configured, so every request is refused."
		return d
	case CMPReasonTrustInvalid:
		d := Diagnose(ProtocolCMP, orDefault(step, StepAccount), CauseTrustAnchorsMissing)
		d.Summary = "The CMP client trust anchor file could not be read, so every request is refused."
		d.Remediation = "Check that protocols.cmp_client_trust_anchor_file is a PEM bundle of certificates, then restart the control plane."
		return d
	case CMPReasonProtectionRejected:
		return Diagnose(ProtocolCMP, orDefault(step, StepAccount), CauseClientCertRejected)
	case CMPReasonProtectionMissing:
		return Diagnose(ProtocolCMP, orDefault(step, StepAccount), CauseCMPNoProtection)
	case CMPReasonChainIncomplete:
		return Diagnose(ProtocolCMP, orDefault(step, StepAccount), CauseCMPIntermediate)
	case CMPReasonIdentityMismatch:
		d := Diagnose(ProtocolCMP, orDefault(step, StepAuthorize), CauseNameNotPermitted)
		d.Summary = "The request does not match the identity on the CMP protection certificate."
		if _, detail, found := strings.Cut(errText(err), crypto.ErrCSRNotBoundToIdentity.Error()+": "); found {
			d.Summary = "The request does not match the identity on the CMP protection certificate: " + detail + "."
		}
		d.Remediation = "Compare the complete DER-encoded subject, including string types and organizational units. Identical printed names can have different encodings. Check each requested SAN against the protection certificate before retrying."
		return d
	case CMPReasonCapacityRejected:
		return Diagnose(ProtocolCMP, orDefault(step, StepIssue), CauseCapacityFull)
	}
	if isUnreachable(err) {
		return Diagnose(ProtocolCMP, orDefault(step, StepIssue), CauseResponderUnreachable)
	}
	return Diagnose(ProtocolCMP, orDefault(step, StepUnknownStep), CauseUnknown)
}

// ClassifyADCS diagnoses an AD CS failure from the Windows error text.
//
// Text matching, which is exactly the kind of thing this package is otherwise
// careful about — so it matches only on the two stable, unambiguous phrases the
// CA emits, and returns unknown for everything else rather than pattern-matching
// its way to a guess.
func ClassifyADCS(step Step, detail string, err error) Diagnosis {
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "denied by policy module") ||
		strings.Contains(lower, "0x80094800") || // CERTSRV_E_UNSUPPORTED_CERT_TYPE
		strings.Contains(lower, "0x80094012"): // CERTSRV_E_TEMPLATE_DENIED
		return Diagnose(ProtocolADCS, orDefault(step, StepAuthorize), CauseTemplateACLDenied)
	case strings.Contains(lower, "0x80094801") || // CERTSRV_E_NO_CERT_TYPE
		strings.Contains(lower, "no certificate template"):
		return Diagnose(ProtocolADCS, orDefault(step, StepAuthorize), CauseTemplateACLDenied)
	}
	if isUnreachable(err) {
		return Diagnose(ProtocolADCS, orDefault(step, StepAccount), CauseResponderUnreachable)
	}
	return Diagnose(ProtocolADCS, orDefault(step, StepUnknownStep), CauseUnknown)
}

// ClassifyRevocation diagnoses a revocation-reachability failure.
//
// Its own entry point because revocation fails independently of enrollment: a
// certificate can issue perfectly and still be unusable to a relying party that
// cannot check it, and the two failures send an operator to different places.
func ClassifyRevocation(err error) Diagnosis {
	if isUnreachable(err) {
		return Diagnose(ProtocolACME, StepRevocation, CauseResponderUnreachable)
	}
	return Diagnose(ProtocolACME, StepRevocation, CauseUnknown)
}

// normalizeProblem reduces an ACME problem type to its distinguishing word.
func normalizeProblem(problemType string) string {
	t := strings.ToLower(strings.TrimSpace(problemType))
	if idx := strings.LastIndex(t, ":"); idx >= 0 {
		t = t[idx+1:]
	}
	return t
}

// isUnreachable reports whether an error is a transport failure.
//
// Deliberately narrow. A timeout or a refused connection is unambiguous; an
// arbitrary error containing the word "connection" is not, and treating it as
// one would put "the responder is unreachable" in front of an operator whose
// responder is answering fine.
func isUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

// orDefault substitutes a step when the caller could not name one.
func orDefault(step, fallback Step) Step {
	if strings.TrimSpace(string(step)) == "" {
		return fallback
	}
	return step
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ClientCertRefused diagnoses a client certificate that the EST mutual-TLS
// listener refused during the handshake. reason is "unknown_issuer", "expired"
// or anything else for another failure.
func ClientCertRefused(reason string) Diagnosis {
	d := Diagnose(ProtocolEST, StepAccount, CauseClientCertRejected)
	switch reason {
	case "unknown_issuer":
		d.Summary = "A device presented a client certificate that the enrollment CA did not issue."
		d.Remediation = "Check that the device renews with the certificate EST issued to it, and that it was not replaced by a certificate from another CA. A device without a valid certificate enrolls again on the main EST address with its access key."
	case "expired":
		d.Summary = "A device presented a client certificate that has expired."
		d.Remediation = "Enroll the device again on the main EST address with its access key. To avoid this, renew on the mutual-TLS address before the certificate ends."
	}
	return d
}
