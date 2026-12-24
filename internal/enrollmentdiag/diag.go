// SPDX-License-Identifier: BUSL-1.1

// Package enrollmentdiag turns a failed enrollment into a specific step, a
// specific cause, and something to do about it (epic I4).
//
// `trstctl doctor` diagnoses the control plane's own health. It has never
// diagnosed the customer's PKI failures, which are the ones people actually hit:
// an ACME order that fails validation, an EST request refused by a template ACL,
// a SCEP challenge the CA rejects. What those produced was a protocol error
// string — accurate, and useless to the person holding it.
//
// The gap is not information, it is LOCATION. "urn:ietf:params:acme:error:unauthorized"
// tells you the CA said no; it does not tell you the TXT record never became
// visible from the CA's resolver, which is the actual thing to go and fix. A
// diagnosis is a step plus a cause plus a next action, and a system that has the
// first two and withholds the third has produced a log line, not a diagnosis.
//
// The design constraint worth stating: the cause set is CLOSED, and there is an
// explicit unknown in it. A diagnostic that guesses is worse than one that says
// it does not know — an operator sent to check DNS because the system pattern-
// matched an error string will spend an hour there before doubting it, and the
// hour is the cost of a confident wrong answer.
package enrollmentdiag

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// Protocol names the enrollment surface a trace belongs to.
type Protocol string

const (
	ProtocolACME Protocol = "acme"
	ProtocolEST  Protocol = "est"
	ProtocolSCEP Protocol = "scep"
	ProtocolCMP  Protocol = "cmp"
	ProtocolADCS Protocol = "adcs"
)

// VerificationKind names an already-existing evidence workflow that can check
// whether the operator's repair landed. Diagnostics never invent an executor:
// the durable mutation dispatches one of these through the normal signed job
// fabric.
type VerificationKind string

const (
	// VerificationEndpoint is D2's relay-side TLS handshake. It proves that the
	// exact network target is reachable and records what it served.
	VerificationEndpoint VerificationKind = "endpoint.verify"
)

// Evidence is the bounded, secret-free join material attached at the refusal
// boundary. The references answer three separate questions: which operation
// failed, which requested identity it concerned, and which endpoint should be
// checked after repair.
type Evidence struct {
	OperationRef           string
	IdentityRef            string
	EndpointRef            string
	VerificationKind       VerificationKind
	VerificationAddress    string
	VerificationServerName string
}

// Step is where in an enrollment the failure happened.
//
// Ordered within a protocol, because "which step" is only meaningful relative to
// the ones that succeeded: a failure at validation means account and order both
// worked, and that narrows the search more than the failure itself does.
type Step string

const (
	StepAccount     Step = "account"     // ACME account / EST or SCEP client auth
	StepOrder       Step = "order"       // order or request creation
	StepChallenge   Step = "challenge"   // challenge provisioning
	StepValidation  Step = "validation"  // the authority checking the challenge
	StepAuthorize   Step = "authorize"   // template ACL / EAB / policy authorization
	StepIssue       Step = "issue"       // signing
	StepChainBuild  Step = "chain_build" // assembling the served chain
	StepRevocation  Step = "revocation"  // CRL/OCSP reachability
	StepUnknownStep Step = "unknown"     // the failure could not be placed
)

// Cause is the closed set of diagnoses.
//
// Closed on purpose. Every value here has a remediation somebody can act on; a
// free-text cause would let the system emit prose that reads like a diagnosis
// and names nothing to do.
type Cause string

const (
	CauseChallengeNotVisible  Cause = "challenge_not_visible"
	CauseChallengeWrongValue  Cause = "challenge_wrong_value"
	CauseChallengeRejected    Cause = "challenge_rejected"
	CauseRequestMalformed     Cause = "request_malformed"
	CauseTrustAnchorsMissing  Cause = "trust_anchors_missing"
	CauseTimedOut             Cause = "enrollment_timed_out"
	CauseKeyRefused           Cause = "subject_key_refused"
	CauseTemplateACLDenied    Cause = "template_acl_denied"
	CauseEABUnauthorized      Cause = "eab_unauthorized"
	CauseClientCertRejected   Cause = "client_cert_rejected"
	CauseESTKeyRequired       Cause = "est_key_required"
	CauseESTKeyRejected       Cause = "est_key_rejected"
	CauseESTScopeDenied       Cause = "est_scope_denied"
	CauseCMPRenewalPath       Cause = "cmp_renewal_path_denied"
	CauseCMPApprovalRequired  Cause = "cmp_approval_required"
	CauseCMPNoProtection      Cause = "cmp_protection_certificate_missing"
	CauseCMPIntermediate      Cause = "cmp_intermediate_missing"
	CauseApprovalRequired     Cause = "approval_required"
	CauseProfileBinding       Cause = "profile_binding_required"
	CauseProfileRefused       Cause = "profile_refused"
	CauseESTReenrollOnly      Cause = "est_reenroll_only"
	CauseResponderUnreachable Cause = "responder_unreachable"
	CauseChainIncomplete      Cause = "chain_incomplete"
	CauseNameNotPermitted     Cause = "name_not_permitted"
	CauseValidityNotPermitted Cause = "validity_not_permitted"
	CauseRateLimited          Cause = "rate_limited"
	CauseCapacityFull         Cause = "capacity_full"
	CauseSignerUnavailable    Cause = "signer_unavailable"
	// CauseUnknown is a first-class value, not a fallback nobody meant. A
	// diagnostic that guesses costs an operator an hour in the wrong place
	// before they think to doubt it, so "we could not place this" is a better
	// answer than a confident wrong one.
	CauseUnknown Cause = "unknown"
)

// Diagnosis is one plain-language explanation with an action.
type Diagnosis struct {
	Protocol Protocol `json:"protocol"`
	Step     Step     `json:"step"`
	Cause    Cause    `json:"cause"`
	// Summary is what happened, in the operator's terms rather than the
	// protocol's.
	Summary string `json:"summary"`
	// Remediation is what to do. Empty only for CauseUnknown, where inventing
	// one would be the whole failure mode this package exists to avoid.
	Remediation string `json:"remediation,omitempty"`
	// ProveFixedRef points at the verification that would demonstrate the fix
	// actually took — D2's handshake evidence rather than a second enrollment
	// attempt, because a successful retry proves issuance worked and says
	// nothing about whether the endpoint serves it.
	ProveFixedRef          string           `json:"prove_fixed_ref,omitempty"`
	OperationRef           string           `json:"operation_ref,omitempty"`
	IdentityRef            string           `json:"identity_ref,omitempty"`
	EndpointRef            string           `json:"endpoint_ref,omitempty"`
	VerificationKind       VerificationKind `json:"verification_kind,omitempty"`
	VerificationAddress    string           `json:"verification_address,omitempty"`
	VerificationServerName string           `json:"verification_server_name,omitempty"`
}

// catalog is the single table mapping a cause to its words.
//
// One table rather than a switch at each call site: the remediation text is the
// product here, and text that lives in three places diverges in two of them.
var catalog = map[Cause]struct{ summary, remediation string }{
	CauseChallengeNotVisible: {
		"The authority could not see the challenge this system published.",
		"The record was written but the authority's resolver did not return it. Check propagation " +
			"from an external resolver rather than an internal one — a split-horizon DNS view is " +
			"the usual cause, and it looks correct from inside.",
	},
	CauseChallengeWrongValue: {
		"The authority saw a challenge value that did not match the one expected.",
		"A stale record from a previous attempt is usually still present. Remove the old value " +
			"rather than adding the new one alongside it.",
	},
	CauseChallengeRejected: {
		"The SCEP challenge password was refused.",
		"Fetch a fresh challenge for this device from the MDM or the policy's challenge page and enroll again. A challenge works once and expires.",
	},
	CauseRequestMalformed: {
		"The request is not a message this enrollment protocol accepts.",
		"Check that the client speaks this protocol with a request type this server answers, and that the body arrives whole and unmodified. The Protocols page names what each protocol serves.",
	},
	CauseTrustAnchorsMissing: {
		"The server has no certificates that a client's protection certificate must chain to, so it refuses every request.",
		"Set protocols.cmp_client_trust_anchor_file to a PEM bundle of the CA certificates your devices' protection certificates chain to, then restart the control plane.",
	},
	CauseTimedOut: {
		"Enrollment did not finish before its deadline, so nothing was decided about this request.",
		"The client may send the same request again. If this repeats, check System health for a slow signer or database.",
	},
	CauseKeyRefused: {
		"The key in the request was refused.",
		"Generate a new key for the device and enroll again. The audit log names the failed check.",
	},
	CauseTemplateACLDenied: {
		"The authority refused the request under its certificate template's access control.",
		"The enrolling account needs Enroll permission on that template. This is set on the " +
			"template in the CA, not in trstctl, and a template that works for one account " +
			"routinely refuses another.",
	},
	CauseEABUnauthorized: {
		"External Account Binding was rejected, so the account was never authorized.",
		"The EAB key id or HMAC does not match what the authority holds, or the binding has " +
			"already been consumed. Issue a fresh binding rather than reusing one.",
	},
	CauseClientCertRejected: {
		"The client certificate presented for enrollment was refused.",
		"Check that it chains to a root the authority trusts and has not expired. An enrollment " +
			"certificate that worked last month is a common expiry surprise.",
	},
	CauseESTKeyRequired: {
		"The device sent an enrollment request without an access key.",
		"Use a Bearer access key with certs:issue permission for this organization. Keep it out of command arguments and logs.",
	},
	CauseESTKeyRejected: {
		"EST could not authenticate the supplied credential.",
		"Check that the Bearer access key is current and belongs to the organization configured for EST.",
	},
	CauseESTScopeDenied: {
		"The access key lacks permission to issue certificates.",
		"Use an authorized access key scoped to certs:issue for this organization. Read access alone cannot enroll a device.",
	},
	CauseCMPRenewalPath: {
		"The certificate's original enrollment method is missing or is not allowed to renew through CMP.",
		"Check the issuance record and protocols.cmp_renewal_enrollment_protocols. Use the approved renewal method for this device. Do not widen the list to clear the error.",
	},
	CauseCMPNoProtection: {
		"The request carried no protection certificate, so the server could not tell who sent it.",
		"Sign the request with the device certificate and send that certificate with it. With openssl cmp, pass -cert and -key, and add -extracerts with the certificates of the CAs that issued it.",
	},
	CauseCMPIntermediate: {
		"The request's protection certificate arrived without the CA certificate that issued it, and the server does not trust that CA directly.",
		"Send the issuing CA certificates with the request. With openssl cmp, add -extracerts with a file of the intermediate CA certificates. Or add the issuing CA to protocols.cmp_client_trust_anchor_file and restart the control plane.",
	},
	CauseApprovalRequired: {
		"This certificate request requires human approval.",
		"Submit the request through the certificate approval workflow. Keep the profile's approval requirement enabled.",
	},
	CauseCMPApprovalRequired: {
		"This profile requires a human approval that a CMP request cannot provide.",
		"Use the approved certificate request workflow for this profile. Keep the approval requirement enabled.",
	},
	CauseProfileBinding: {
		"Enrollment needs an explicit certificate profile.",
		"Select the intended active profile with ca.default_profile and restart the control plane. Check the issuer, approvals and other protocols sharing that default before retrying.",
	},
	CauseProfileRefused: {
		"The active certificate profile does not permit this request.",
		"Compare the enrollment protocol, key type, key size, lifetime and requested uses with the active profile before retrying.",
	},
	CauseESTReenrollOnly: {
		"This EST listener accepts only renewals with an existing client certificate.",
		"Use the main EST listener for initial enrollment. Send a renewal to simplereenroll with the active device certificate.",
	},
	CauseResponderUnreachable: {
		"The revocation responder could not be reached from this vantage.",
		"Reachability is per-vantage: a responder visible to the control plane may be blocked from " +
			"the segment that actually needs it. Probe from the relay in that segment before " +
			"concluding the responder is down.",
	},
	CauseChainIncomplete: {
		"The served chain is missing an intermediate, so some clients cannot build a path.",
		"Clients that already cache the intermediate will succeed and hide this. Test with a " +
			"cold trust store, not a machine that has connected before.",
	},
	CauseNameNotPermitted: {
		"The requested name is outside what this authority or profile permits.",
		"Check the profile's permitted DNS suffixes and the issuing CA's name constraints. A name " +
			"that used to work may have been narrowed by a constraint added upstream. When several tenants " +
			"share the built-in CA, it signs only names the deployment operator assigned to the tenant.",
	},
	CauseRateLimited: {
		"The authority rate-limited this request.",
		"Back off rather than retrying — a retry loop against a rate limit extends the window. " +
			"Public CAs count failures as well as successes.",
	},
	CauseValidityNotPermitted: {
		"Issuance was refused because the certificate lifetime cannot fit the bound profile's maximum validity.",
		"Check the active certificate profile and issuance backdate. Maximum validity covers the full " +
			"NotBefore-to-NotAfter interval, including backdating; leave usable time for deployment and renewal. " +
			"Correct the profile or requested lifetime within your policy, then retry enrollment.",
	},
	CauseCapacityFull: {
		"The bounded enrollment worker pool was full, so this attempt was refused before signing.",
		"Wait for the current enrollment work to drain, then retry the same transaction. If this " +
			"repeats, inspect protocol queue depth and worker capacity before increasing either limit.",
	},
	CauseSignerUnavailable: {
		"The signer did not answer, so nothing was decided about this request and no certificate was issued.",
		"Check that trstctl-signer runs and that it can open its key store or reach its KMS key; System health " +
			"shows it, and its log names the reason. The client may send the same request again.",
	},
	CauseUnknown: {
		"This failure could not be placed at a specific step.",
		// Deliberately empty. See CauseUnknown.
		"",
	},
}

// ChallengeRefused diagnoses a SCEP challenge that was refused. kind is
// "reused", "expired", "unavailable" or anything else for a challenge this
// tenant did not issue.
func ChallengeRefused(kind string) Diagnosis {
	d := Diagnose(ProtocolSCEP, StepAuthorize, CauseChallengeRejected)
	switch kind {
	case "reused":
		d.Summary = "The SCEP challenge was already used."
		d.Remediation = "A challenge works for one enrollment. Fetch a new one from the MDM or the policy's challenge page for this device. If the device never enrolled before, check who else received its challenge."
	case "expired":
		d.Summary = "The SCEP challenge has expired."
		d.Remediation = "Fetch a new challenge and enroll again; a challenge lasts one hour. If challenges expire at once, check the device clock."
	case "unavailable":
		d.Summary = "The SCEP challenge could not be checked, so nothing was decided."
		d.Remediation = "The store that makes a challenge single-use did not answer. Check System health, then enroll again with the same challenge."
	default:
		d.Summary = "The SCEP challenge is not one this tenant issued, or it failed its checks."
		d.Remediation = "Check that the device points at this tenant's SCEP address and that the challenge comes from this tenant's MDM policy: its challenge page, or the connector whose trust anchor is configured here."
	}
	return d
}

// Diagnose builds a diagnosis for a known protocol, step and cause.
func Diagnose(p Protocol, step Step, cause Cause) Diagnosis {
	entry, known := catalog[cause]
	if !known {
		// An unrecognized cause is reported AS unknown rather than passed
		// through, so a caller cannot smuggle free text into a closed set.
		entry = catalog[CauseUnknown]
		cause = CauseUnknown
		step = StepUnknownStep
	}
	return Diagnosis{
		Protocol: p, Step: step, Cause: cause,
		Summary: entry.summary, Remediation: entry.remediation,
	}
}

// WithProveFixed attaches the verification reference that would demonstrate the
// fix landed.
func (d Diagnosis) WithProveFixed(ref string) Diagnosis {
	d.ProveFixedRef = bounded(strings.TrimSpace(ref), 512)
	return d
}

// WithEvidence attaches exact, bounded references captured by the protocol
// handler. It strips line breaks because these values flow into operator views
// and signed job intents; one request must never turn one field into two.
func (d Diagnosis) WithEvidence(e Evidence) Diagnosis {
	d.OperationRef = bounded(e.OperationRef, 512)
	d.IdentityRef = bounded(e.IdentityRef, 512)
	d.EndpointRef = bounded(e.EndpointRef, 512)
	d.VerificationKind = e.VerificationKind
	d.VerificationAddress = bounded(e.VerificationAddress, 512)
	d.VerificationServerName = bounded(e.VerificationServerName, 253)
	return d
}

// EndpointEvidence normalizes an HTTP Host into the exact D2 target. A host
// without an explicit port is HTTPS port 443 because every production
// enrollment mount is TLS. Invalid/empty input returns empty values, which
// prevents a later prove-fixed action from guessing a network destination.
func EndpointEvidence(host string) (ref, address, serverName string) {
	ref = bounded(strings.TrimSpace(host), 512)
	if ref == "" {
		return "", "", ""
	}
	hostOnly, port, err := net.SplitHostPort(ref)
	if err != nil {
		if strings.Contains(ref, ":") && net.ParseIP(strings.Trim(ref, "[]")) == nil {
			return ref, "", ""
		}
		hostOnly, port = strings.Trim(ref, "[]"), "443"
	}
	hostOnly = strings.Trim(hostOnly, "[]")
	if hostOnly == "" || port == "" {
		return ref, "", ""
	}
	address = net.JoinHostPort(hostOnly, port)
	if net.ParseIP(hostOnly) == nil {
		serverName = strings.ToLower(strings.TrimSuffix(hostOnly, "."))
	}
	return ref, address, serverName
}

func bounded(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == 0 {
			return -1
		}
		return r
	}, strings.TrimSpace(value))
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

// Actionable reports whether this diagnosis tells the reader what to do.
//
// Used by the console to separate rows worth acting on from rows that only say
// something went wrong. The distinction is the entire point of the package, so
// it is a method rather than a check callers each write differently.
func (d Diagnosis) Actionable() bool {
	return d.Cause != CauseUnknown && strings.TrimSpace(d.Remediation) != ""
}

// KnownCause keeps event validation and support exports on the same closed
// vocabulary as the operator guidance. Never accept a free-form cause.
func KnownCause(value string) bool {
	_, known := catalog[Cause(value)]
	return known
}

// Causes lists the closed set, for the console's filter and for the guard test
// that every cause has words.
func Causes() []Cause {
	out := make([]Cause, 0, len(catalog))
	for c := range catalog {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Describe renders a diagnosis as one line for a support bundle.
func (d Diagnosis) Describe() string {
	if !d.Actionable() {
		return fmt.Sprintf("%s/%s: %s", d.Protocol, d.Step, d.Summary)
	}
	return fmt.Sprintf("%s/%s (%s): %s — %s", d.Protocol, d.Step, d.Cause, d.Summary, d.Remediation)
}
