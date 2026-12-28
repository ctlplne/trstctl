// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"errors"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
)

// The canonical job receipt statement (epic A1).
//
// A signature is only as good as the agreement on what was signed. If the two
// sides build the bytes differently — one joins with a comma, the other with a
// newline; one includes the attempt, the other forgot — every signature fails
// and the failure looks like an attack. So the statement is built HERE, once,
// by both sides, from the same function.
//
// What goes in is chosen by one rule: the server must already know the value,
// independently of the report. The tenant and the agent name come from the
// certificate the caller authenticated with, never from a request field. That
// is what makes the signature a binding rather than a decoration — an attacker
// who could name the tenant in the statement could sign for any tenant they
// liked with their own valid agent key.
//
// Free-text detail is included as a DIGEST, not as text. The statement stays
// bounded regardless of how much an agent has to say about a failure, and the
// text is still committed to: an operator reading a receipt can prove the
// failure message they are looking at is the one the agent signed.

// receiptStatementVersion prefixes every statement. A future change to the
// field set changes this line, so an old signature can never be mistaken for a
// new statement's — it simply fails to verify, which is the correct outcome.
const (
	receiptStatementVersionV1 = "trstctl-agent-job-receipt/v1"
	receiptStatementVersionV2 = "trstctl-agent-job-receipt/v2"
	// v3 adds the adopted pre-trstctl predecessor a host agent retained on its
	// first deploy to a target (A45). Absent, the v1/v2 bytes are unchanged.
	receiptStatementVersionV3 = "trstctl-agent-job-receipt/v3"
)

// JobReceiptStatement is everything a receipt commits to.
type JobReceiptStatement struct {
	// TenantID and AgentCommonName come from the peer certificate on the
	// server side and from the agent's own identity on the agent side. They are
	// never taken from the request body.
	TenantID        string
	AgentCommonName string
	JobID           int64
	// Attempt is the claim generation. Without it, a receipt for attempt 1
	// could be replayed against attempt 2 of the same job after a lease lapse
	// and a requeue — the same job id, a different piece of work.
	Attempt int
	Outcome string
	// EvidenceDigest binds the receipt to whatever transcript the agent kept.
	EvidenceDigest string
	// DetailDigest commits to the operator-facing text without carrying it.
	DetailDigest string
	// CredentialFingerprint and Custody turn a successful agent-generated
	// issuance into a per-certificate custody attestation (B5). They are absent
	// on every non-issuance job, preserving the v1 statement byte-for-byte.
	CredentialFingerprint string
	Custody               custody.Record
	// AdoptedPredecessorFingerprint names the pair the agent found installed
	// before its first deploy to the target and retained as the rollback
	// predecessor (A45). Signed, so the control plane's rollback evidence
	// rests on the agent's attestation rather than on an unsigned body field.
	AdoptedPredecessorFingerprint string
	// IssuedAtUnix is when the agent signed. The server bounds it against its
	// own clock so an old signed receipt cannot be held and replayed later.
	IssuedAtUnix int64
}

// Canonical renders the statement as the exact bytes that get signed.
//
// One field per line, in a fixed order, each written as name=value. Line-based
// rather than JSON on purpose: JSON has more than one correct rendering of the
// same value (key order, integer formatting, escaping), and "more than one
// correct rendering" is how canonicalization bugs become signature failures
// nobody can reproduce.
//
// Values cannot contain a newline — Validate refuses them — so a value can
// never fake a field boundary.
func (s JobReceiptStatement) Canonical() []byte {
	var b strings.Builder
	b.WriteString(s.version())
	b.WriteByte('\n')
	write := func(name, value string) {
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(value)
		b.WriteByte('\n')
	}
	write("tenant", s.TenantID)
	write("agent", s.AgentCommonName)
	write("job", strconv.FormatInt(s.JobID, 10))
	write("attempt", strconv.Itoa(s.Attempt))
	write("outcome", s.Outcome)
	write("evidence", s.EvidenceDigest)
	write("detail", s.DetailDigest)
	if s.hasCustody() {
		write("credential_fingerprint", s.CredentialFingerprint)
		write("key_origin", string(s.Custody.Origin))
		write("key_storage", string(s.Custody.Storage))
		write("key_exportable", string(s.Custody.Exportable))
		write("key_generated_by", s.Custody.GeneratedBy)
	}
	if s.AdoptedPredecessorFingerprint != "" {
		write("adopted_predecessor", s.AdoptedPredecessorFingerprint)
	}
	write("issued_at", strconv.FormatInt(s.IssuedAtUnix, 10))
	return []byte(b.String())
}

// ErrReceiptStatementInvalid is returned for a statement that cannot be
// canonicalized unambiguously.
var ErrReceiptStatementInvalid = errors.New("transport: job receipt statement is not canonicalizable")

// Validate refuses a statement whose fields would make the canonical form
// ambiguous or empty.
//
// The newline check is the one that matters: a tenant id containing a newline
// could otherwise write its own "outcome=executed" line into the statement, and
// the signature would be perfectly valid over bytes that mean something other
// than what the struct says.
func (s JobReceiptStatement) Validate() error {
	// A detached signature authenticates bytes, not their fitness for the
	// projector. Keep every agent-controlled line below its receipt bound so
	// a validly signed failure cannot poison the shared event tail.
	if len(s.TenantID) > 128 || len(s.AgentCommonName) > 255 || len(s.Outcome) > 64 ||
		len(s.EvidenceDigest) > 128 || len(s.CredentialFingerprint) > 128 ||
		len(s.Custody.GeneratedBy) > 255 ||
		(s.DetailDigest != "" && !validLowerHexFingerprint(s.DetailDigest)) {
		return ErrReceiptStatementInvalid
	}
	if strings.TrimSpace(s.TenantID) == "" {
		return errors.New("transport: receipt statement has no tenant")
	}
	if strings.TrimSpace(s.AgentCommonName) == "" {
		return errors.New("transport: receipt statement has no agent")
	}
	if s.JobID <= 0 {
		return errors.New("transport: receipt statement has no job")
	}
	if strings.TrimSpace(s.Outcome) == "" {
		return errors.New("transport: receipt statement has no outcome")
	}
	if s.hasCustody() {
		if strings.TrimSpace(s.CredentialFingerprint) == "" || !s.Custody.Complete() ||
			!custody.ValidOrigin(s.Custody.Origin) || !custody.ValidStorage(s.Custody.Storage) ||
			!custody.ValidExportability(s.Custody.Exportable) {
			return errors.New("transport: receipt statement has incomplete credential custody")
		}
	}
	if s.AdoptedPredecessorFingerprint != "" && !validLowerHexFingerprint(s.AdoptedPredecessorFingerprint) {
		return errors.New("transport: receipt statement's adopted predecessor is not a SHA-256 fingerprint")
	}
	for _, v := range []string{
		s.TenantID, s.AgentCommonName, s.Outcome, s.EvidenceDigest, s.DetailDigest,
		s.CredentialFingerprint, string(s.Custody.Origin), string(s.Custody.Storage),
		string(s.Custody.Exportable), s.Custody.GeneratedBy, s.AdoptedPredecessorFingerprint,
	} {
		if strings.ContainsAny(v, "\n\r") {
			return ErrReceiptStatementInvalid
		}
	}
	return nil
}

func (s JobReceiptStatement) hasCustody() bool {
	return s.CredentialFingerprint != "" || s.Custody.Recorded() || s.Custody.GeneratedBy != ""
}

func (s JobReceiptStatement) version() string {
	if s.AdoptedPredecessorFingerprint != "" {
		return receiptStatementVersionV3
	}
	if s.hasCustody() {
		return receiptStatementVersionV2
	}
	return receiptStatementVersionV1
}

func validLowerHexFingerprint(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, r := range v {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// DetailDigest is the commitment to a report's operator-facing text.
//
// Empty detail digests to the empty string rather than to the hash of nothing:
// "the agent said nothing" and "the agent said something that happens to hash
// to e3b0c442..." should not render identically in a receipt an operator reads.
//
// Hashing goes through internal/crypto like every other hash in this codebase
// (AN-3) — there is no such thing as a hash that is too small to belong behind
// the boundary, because the boundary is what makes the inventory of primitives
// complete.
func DetailDigest(detail string) string {
	if detail == "" {
		return ""
	}
	return crypto.SHA256Hex([]byte(detail))
}

// Closed-set rollback failure reasons (epic D4).
//
// A relay's failure detail is not free text — it is one of these — because the
// control plane classifies it into a served status, and a status must never
// claim more than happened. The specific thing that must not be claimed is
// CONTACT: five of these reasons are refusals the relay makes before it opens a
// socket, and recording them as "the attempt ran against the target" would tell
// an operator the appliance rejected something it never heard about.
//
// The set lives here, in the wire contract, for the same reason the canonical
// receipt statement does: the side that emits these and the side that
// interprets them cannot be allowed to drift.
const (
	// Refusals made locally, before any connection to the target.
	RollbackRefusedBadPayload               = "job payload is not a rollback intent"
	RollbackRefusedNotExecutable            = "connector is not executable by this agent"
	RollbackRefusedCannotRebind             = "this connector cannot roll back by re-binding"
	RollbackRefusedNoRebindBinding          = "this target names no binding its connector can re-bind through"
	RollbackRefusedNoPredecessor            = "no predecessor is recorded for this target"
	RollbackRefusedNoCredential             = "credential redemption was not granted" // #nosec G101 -- an operator-facing refusal phrase matching the secret-name heuristic; no credential value present (CWE-798)
	RollbackRefusedNoLockedMemory           = "redeemed material could not be taken into locked memory"
	RollbackRefusedNoHostRestore            = "this host connector has no local restore runner"
	RollbackRefusedNoHostState              = "this agent has no host predecessor store configured"
	RollbackRefusedNoHostProfile            = "this agent has no host exec profile configured for restore and reload"
	RollbackRefusedHostPredecessorMissing   = "the requested predecessor is not retained on this host agent"
	RollbackRefusedHostStateUnavailable     = "host predecessor state could not be opened on this agent"
	RollbackRefusedAuthorization            = "control plane no longer authorizes this rollback attempt"
	RollbackRefusedAuthorizationUnavailable = "current rollback authorization could not be checked"
	// A denied capability means the sandbox blocked the operation — including,
	// for a network connector, the dial itself. It is classified as no-contact
	// because claiming contact on a blocked dial would be the same lie.
	RollbackRefusedCapability = "connector attempted an operation outside its declared capabilities"

	// Failures that happened AGAINST the target: the relay reached it.
	RollbackFailedPredecessorGone = "the predecessor certificate is no longer installed on the target"
	RollbackFailedAtTarget        = "connector rollback failed against the target"
	// Both phrases are closed. Neither contains an appliance response.
	DeviceSaveUnconfirmed = "device change may be live but saving was not confirmed. Check the listener and startup configuration before retrying"
	DeviceSaveBlocked     = "device save blocked. Check for pending changes and configuration read permission before retrying"
	TakedownKeyNotRemoved = "nothing was removed: the appliance does not say that the key object is a software key, and it may be held in hardware"
)

// RollbackExecutedLegacyObject is the executed-report detail a relay sends when
// no fingerprint-named predecessor existed and the re-bind went to the object
// installed under the target-derived name from before fingerprint naming
// (A45). Its contents were not re-read; the listener must be verified.
// RenewRefusedNoPQCProbe is the closed phrase a host agent reports when an
// ML-DSA host migration reaches it without tls_probe_openssl in its exec
// profile (B6-1); the control plane carries it into the migration finding.
const RenewRefusedNoPQCProbe = "PQC host migration requires tls_probe_openssl in the host execution profile before deployment"

// AgentLog says where an agent's log is, for the sentences that send a person
// to read it.
const AgentLog = `the agent's log on that host (Linux: journalctl -u trstctl-agent; macOS: /var/log/trstctl-agent.log; ` +
	`Windows: C:\ProgramData\trstctl\logs\agent.log)`

// The host install phrases name which step failed after a certificate was
// issued (B6-2): the identity has a live certificate the estate is not
// serving, and the repair differs by step. The agent's own log carries the
// underlying error; these receipts carry only the step.
const (
	RenewInstallFailed           = "a certificate was issued for this host but could not be installed"
	RenewInstallRefusedMaterial  = "a certificate was issued for this host, but its agent refused the certificate or the key before it changed a file; the agent's log names the reason"
	RenewInstallRefusedWrite     = "a certificate was issued for this host but the host sandbox refused writing it to the target's paths"
	RenewInstallFailedConfigTest = "a certificate was issued for this host but the connector's configuration test refused it"
	// RenewInstallSignInRefused is a reload that signs in to a local management
	// interface and was refused its password.
	RenewInstallSignInRefused = "a certificate was issued for this host but the local management interface refused the password; trying too often can lock the account"
	RenewInstallFailedReload  = "a certificate was issued for this host but the reload action failed"
)

// HostRefusalAdvice says what to change after a host refused a renewal for a reason that no
// repetition repairs, or "" for any other text. text is the host's phrase, or a sentence of the
// delivery history that ends with it.
func HostRefusalAdvice(text string) string {
	text, lines := SplitHostDetail(text)
	switch {
	case strings.HasSuffix(text, HostHeldKeyRefusedDetail) && len(lines) > 0 && strings.HasPrefix(lines[0], HeldKeyUnvouchedReason):
		return "If your team made that certificate, for example a placeholder, choose Try again and confirm that it is yours (command line: trstctl-cli identities issuance-retry). If nobody on your team made it, treat this as an incident."
	case strings.HasSuffix(text, HostHeldKeyNotHeldDetail), strings.HasSuffix(text, HostHeldKeyRefusedDetail):
		return "Treat this as a security incident until you know why the host reported a certificate that is not its own. When you know, choose Try again."
	case strings.HasSuffix(text, HostHeldKeyChangedDetail):
		return "Scan the host again, then choose Try again."
	case strings.HasSuffix(text, HostHeldKeyUnreadableDetail), strings.HasSuffix(text, HostHeldKeyEncryptedDetail):
		return "Give the site one unencrypted key file that the agent may read, not a link, then choose Try again. If the old key is lost, confirm the certificate as yours when you try again."
	case strings.HasSuffix(text, HostHeldKeyUnsupportedDetail):
		return "Upgrade the agent on this host, or choose a connector that installs one certificate file and one key file, then choose Try again."
	case strings.HasSuffix(text, RenewInstallRefusedWrite), strings.HasSuffix(text, HostRenewNoExecProfileDetail):
		return "Add the directory of the target's certificate and key files to allowed_roots in the host profile of the agent, check that no part of the path is a symlink and that the agent may write there, then choose Try again, or for a renewal, retry the renewal."
	case strings.HasSuffix(text, RenewInstallRefusedMaterial):
		return "Read " + AgentLog + " for the reason, correct it on the host, then choose Try again, or for a renewal, retry the renewal."
	case strings.HasSuffix(text, RenewRefusedNoPQCProbe):
		return "Install the present version of the agent on this host: it checks an ML-DSA certificate itself. An older version, and any version for a composite certificate, needs tls_probe_openssl in its host profile, set to the absolute path of an OpenSSL that supports ML-DSA (the path itself, not a symbolic link), restart the agent, then retry the renewal of the identity."
	}
	return ""
}

// The closed phrases of a host that could not install or remove a trust file. Only TrustFileNotVerified
// leaves open whether the host wrote something; the others say that it did not.
const (
	TrustFileRefusedPath = "the host profile of this agent does not allow the path of the trust file"
	TrustFileNoFolder    = "the folder of the trust file does not exist on the host"
	TrustFileOccupied    = "the path of the trust file holds something else, which was left as it is"
	TrustFileNotWritable = "the agent may not write in the folder of the trust file"
	TrustFileNotVerified = "trust distribution did not verify"
	// What was wrong with the certificate the job carried; the host wrote nothing.
	TrustAnchorNotOne   = "the job did not carry exactly one certificate, and a trust file takes one"
	TrustAnchorNotCA    = "the certificate in the job is not a CA certificate"
	TrustAnchorNotNamed = "the certificate in the job is not the one the run names"
)

// TrustFileCause returns the cause that a host reported for a trust file, or "" for any text that is
// none of the closed phrases. unchanged says that the host wrote nothing.
func TrustFileCause(detail string) (cause string, unchanged bool) {
	switch detail {
	case TrustFileRefusedPath, TrustFileNoFolder, TrustFileOccupied, TrustFileNotWritable, HostRenewNoExecProfileDetail,
		TrustAnchorNotOne, TrustAnchorNotCA, TrustAnchorNotNamed:
		return detail, true
	}
	return "", false
}

const RollbackExecutedLegacyObject = "re-bound to the legacy target-named object; its contents were not re-read"

// Right-size refusals and failures (A64) follow the same contact discipline:
// the first three are decided before the entitlement endpoint is contacted.
const (
	RightSizeRefusedBadPayload   = "job payload is not a right-size intent"
	RightSizeRefusedNoCredential = "entitlement credential redemption was not granted" // #nosec G101 -- an operator-facing refusal phrase matching the secret-name heuristic; no credential value present (CWE-798)
	RightSizeRefusedNoEndpoint   = "no entitlement endpoint was redeemed for this attempt"
	RightSizeFailedAtEndpoint    = "entitlement mutation or readback failed at the endpoint"
)

// Takedown refusals and failures (A43) follow the same contact discipline.
const (
	TakedownRefusedBadPayload    = "job payload is not a takedown intent"
	TakedownRefusedUnsupported   = "this connector cannot remove an installed object by name"
	TakedownRefusedNoFingerprint = "no fingerprint names the object to remove"
	TakedownFailedAtTarget       = "connector takedown failed against the target"
)

// TakedownReasonContactedTarget reports whether a takedown failure reason
// means the relay actually reached the appliance. Unknown reasons answer
// false, the fail-closed direction.
func TakedownReasonContactedTarget(reason string) bool {
	return reason == TakedownFailedAtTarget || reason == DeviceSaveUnconfirmed || reason == TakedownKeyNotRemoved
}

// RollbackReasonContactedTarget reports whether a rollback failure reason means
// the relay actually reached the appliance.
//
// An unrecognized reason answers FALSE. That is the fail-closed direction: an
// unknown phrase from a newer or older agent must not cause the control plane to
// assert contact it cannot substantiate.
func RollbackReasonContactedTarget(reason string) bool {
	switch reason {
	case RollbackFailedPredecessorGone, RollbackFailedAtTarget, DeviceSaveUnconfirmed, DeviceSaveBlocked:
		return true
	default:
		return false
	}
}

// RollbackReasonIsPermanent reports whether a rollback failure will fail the same
// way on every future attempt.
//
// The claim path has no attempts predicate, so work that is requeued is retried
// on every poll — and each rollback attempt redeems an appliance credential out
// of the seal. A failure that can never succeed must therefore leave the queue,
// or the system holds credential material outside the seal forever in service of
// an operation that cannot complete.
//
// An unrecognized reason answers FALSE: retrying costs a poll cycle, whereas
// wrongly retiring work that would have succeeded loses it silently.
func RollbackReasonIsPermanent(reason string) bool {
	switch reason {
	case RollbackFailedPredecessorGone,
		RollbackRefusedBadPayload,
		RollbackRefusedNotExecutable,
		RollbackRefusedCannotRebind,
		RollbackRefusedNoRebindBinding,
		RollbackRefusedNoPredecessor,
		RollbackRefusedNoHostRestore,
		RollbackRefusedNoHostState,
		RollbackRefusedAuthorization,
		RollbackRefusedHostPredecessorMissing:
		return true
	default:
		// Not permanent: a credential that was not granted may be granted, a
		// locked-memory failure may pass, a capability denial may be a
		// misconfiguration an operator fixes, and a failure at the target may
		// be transient.
		return false
	}
}
