// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/listenersessions"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/agent/verify"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

const postDeployConvergenceWindow = 3 * time.Second

const hostHandshakeInterval = 200 * time.Millisecond

// Use the same minimum for post-reload verification, rollback adoption and
// confirming a requester-installed pair. A single new worker can hide old ones.
func requiredHostHandshakes(name string) int {
	switch name {
	case "nginx", "apache", "haproxy":
		return 3
	default:
		return 1
	}
}

// A keystore with an explicit reload command keeps the normal handoff
// window. A watched store has no command to signal that a reload started.
func watchesKeystore(intent DeployIntent) bool {
	if intent.Connector != "java-keystore" {
		return false
	}
	var target HostTargetConfig
	return json.Unmarshal(intent.TargetConfig, &target) == nil &&
		target.KeystorePath != "" && target.ReloadAction == ""
}

// watchesFiles holds for a files destination that names no reload action: the service sees
// the new files by itself.
func watchesFiles(intent DeployIntent) bool {
	var target HostTargetConfig
	return intent.Connector == "files" && json.Unmarshal(intent.TargetConfig, &target) == nil && target.ReloadAction == ""
}

// Verifying a deploy against the listener it just changed (epic D2).
//
// This runs in the one window where it can: after the connector wrote its files
// and ran its reload, and before the redeemed material is destroyed. Nothing
// downstream has the certificate any more — defer destroy() ends its life when
// runJob returns — so a check that ran later would have to be TOLD what to
// expect, and would be verifying against a description rather than against the
// bytes that were actually deployed.
//
// The step it observes is the one nothing else does. A connector's reload is a
// single exec call inside its own Deploy method; if it fails, or if the service
// ignores it, the connector still returns success and every downstream record
// says the certificate is live. That is the gap: not "did we write the file"
// but "is the process serving what we wrote".
//
// It is deliberately NOT an endpoint.verify job. That kind is gated to network
// agents because it is a vantage observation — connect as a client would, from
// across the segment — and this is the opposite: the agent looking at its own
// machine, with material a claimed job would never be allowed to hold. Widening
// the vantage gate to fit this in would break the reasoning that makes the gate
// worth having.

// postDeployVerification handshakes the deployed listener and reports what it
// found.
//
// The returned outcome and detail replace the plain success report when
// verification ran. A zero VerifyAddress means the operator configured no
// listener address, and that yields NO verification rather than a passing one —
// stated in the detail so an operator reading a deploy receipt can tell "not
// checked" from "checked and fine".
func postDeployVerification(ctx context.Context, intent DeployIntent, material Material) (outcome, detail, evidence string) {
	return postDeployVerificationWithNative(ctx, intent, material, "")
}

func postDeployVerificationWithNative(ctx context.Context, intent DeployIntent, material Material, executable string) (outcome, detail, evidence string) {
	if intent.VerifyAddress == "" {
		// Honest silence. Reporting OutcomeVerified here would be the exact
		// overclaim the epic exists to remove, one layer down.
		return OutcomeExecuted, "", ""
	}
	servingPEM, err := servingCertificatePEM(material)
	if err != nil {
		return OutcomeExecuted, "", ""
	}

	// The expectation comes from the bytes that were just written, leaf and
	// issuers alike (servingCertificatePEM, B10-L1), not from the intent's
	// fingerprint field. Both should agree; building from the material means a
	// disagreement between them cannot silently become a verification against
	// the wrong expectation, and a listener serving none of the delivered
	// issuers is seen rather than reported as serving the deployment.
	expect, err := certinfo.ExpectationFromChain(servingPEM)
	if err != nil {
		return transport.OutcomeVerifyFailed,
			"deployed certificate could not be inspected to build a verification expectation", ""
	}

	probeCtx, cancel := context.WithTimeout(ctx, verify.DefaultTimeout+2*time.Second)
	defer cancel()
	// The probe may fall back to the system OpenSSL, which dials outside the
	// agent, so the destination is checked against the agent's egress policy
	// first (C0263), as the dry-run and posture probes already do.
	if err := egress().CheckHostPort(probeCtx, intent.VerifyAddress); err != nil {
		return transport.OutcomeVerifyFailed,
			"verification address refused by the agent egress policy", ""
	}
	handshakeTimeout := time.Second
	if intent.KeyCustody == HostKeyCustodyTPM || executable != "" || strings.HasPrefix(strings.TrimSpace(intent.SubjectKeyAlgorithm), "ML-DSA") {
		// A TPM can serialize key operations. A post-quantum certificate takes two
		// connections, the Go handshake and the reader after it (the agent's own, or a
		// configured OpenSSL), and they share one deadline. Give all attempts the
		// verifier's budget inside the ten-second outer bound.
		handshakeTimeout = verify.DefaultTimeout
	}

	request := verify.Request{
		NativeProbeExecutable: executable,
		Address:               intent.VerifyAddress,
		ServerName:            intent.VerifyServerName,
		Vantage:               transport.VantageLocal,
		Expect:                expect,
		Timeout:               handshakeTimeout,
		PreHandshake:          listenerNegotiation(intent.Connector, intent.VerifyAddress, verifyProtocolOf(intent.TargetConfig)),
	}
	// A graceful service reload can accept a connection on the predecessor
	// worker for a short handoff window after the reload command succeeds. A
	// single immediate probe turns that healthy transition into a false rollback
	// signal. Retry only inside this small, fixed window; a killed or ignored
	// reload still fails closed with the final signed observation.
	convergenceWindow := postDeployConvergenceWindow
	if intent.Connector == "elasticsearch" || intent.Connector == "traefik" || watchesKeystore(intent) || watchesFiles(intent) {
		// Elasticsearch polls both PEM and single-file keystores. Traefik
		// can throttle file events. A service that has no reload action watches
		// the files of its destination. A watcher can take five seconds to see
		// a change. Use the existing probe budget inside the same ten-second
		// bound. Only a matching live handshake can establish success.
		convergenceWindow = verify.DefaultTimeout
	}
	strictChain := StrictChainVerification(intent.TargetConfig)
	// During a graceful reload both generations can accept fresh connections.
	// Require a run of matching handshakes for these worker-based services.
	// A mismatch resets the run, never the deadline for retrying a mismatch.
	requiredMatches := requiredHostHandshakes(intent.Connector)
	if requiredMatches > 1 {
		// The old generation may keep accepting connections beyond three
		// seconds. Allow handoff within the existing probe budget.
		convergenceWindow = verify.DefaultTimeout
	}
	deadline := time.Now().Add(convergenceWindow)
	matches := 0
	var res verify.Result
verifyLoop:
	for {
		res, err = verify.Endpoint(probeCtx, request)
		if err != nil {
			break
		}
		if VerificationPasses(res.Transcript, strictChain) {
			matches++
			if matches == requiredMatches {
				break
			}
		} else {
			matches = 0
			if !time.Now().Before(deadline) {
				break
			}
		}
		select {
		case <-probeCtx.Done():
			err = probeCtx.Err()
			break verifyLoop
		case <-time.After(hostHandshakeInterval):
		}
	}
	if err != nil {
		return transport.OutcomeVerifyFailed, "post-deploy verification could not run: " +
			transport.SanitizeProbeError(err), ""
	}
	if verr := res.Transcript.Validate(); verr != nil {
		// A transcript that cannot be canonicalized cannot be signed, and an
		// unsigned verification is not evidence. Report the failure rather than
		// reporting a verdict nothing backs.
		return transport.OutcomeVerifyFailed, "verification transcript was not reportable", ""
	}

	// The SAME report shape the relay sweep uses, with one result. One wire
	// shape means one server-side decoder: a second one would drift, and the
	// one that drifts is always the one exercised less — which here would be
	// the local vantage, the only witness that a reload took effect.
	report := EndpointVerifyReport{Results: []EndpointVerifyResult{{
		// The endpoint identity comes from the control plane's own target id,
		// never from anything the agent chose. An agent that could name the
		// endpoint could overwrite another one's state.
		EndpointID: intent.TargetID,
		Transcript: res.Transcript,
		Detail:     res.Verdict.Detail,
	}}}
	encoded, err := json.Marshal(report)
	if err != nil {
		return transport.OutcomeVerifyFailed, "verification report could not be encoded", ""
	}
	evidence = res.Transcript.Digest()

	if !VerificationPasses(res.Transcript, strictChain) {
		// This is what justifies a rollback: the files landed and the listener
		// is still not serving them. Distinct from OutcomeFailed, which means
		// the deploy itself did not complete — rolling back a deploy that never
		// applied would undo something that was never done.
		return transport.OutcomeVerifyFailed, string(encoded), evidence
	}
	return transport.OutcomeVerified, string(encoded), evidence
}

// strictChainKey is the target option that makes a chain-only mismatch fail
// verification (B10-L1).
const strictChainKey = "strict_chain"

// StrictChainVerification reports whether the target's configuration asks a
// chain-only mismatch to fail deploy and rollback verification.
func StrictChainVerification(targetConfig json.RawMessage) bool {
	if len(targetConfig) == 0 {
		return false
	}
	var fields map[string]any
	if json.Unmarshal(targetConfig, &fields) != nil {
		return false
	}
	strict, _ := fields[strictChainKey].(bool)
	return strict
}

// VerificationPasses is the one rule deploy and rollback verification share
// (B10-L1): the listener was reached and serves the expected leaf, inside its
// validity window; a fingerprint, SAN or validity mismatch fails. A chain-only
// mismatch — the right leaf served with other issuers, as a TLS terminator
// serving its own chain does — passes, named on the receipt and recorded as a
// posture finding, unless the target is strict.
func VerificationPasses(tr transport.ProbeTranscript, strictChain bool) bool {
	if !tr.Reached {
		return false
	}
	switch tr.Mismatch {
	case certinfo.MismatchNone:
		return true
	case certinfo.MismatchChain:
		return !strictChain
	default:
		return false
	}
}

// listenerSessionsDigestDomain separates a deploy's evidence digest that
// covers a session count from a bare transcript digest (A245-L2).
const listenerSessionsDigestDomain = "trstctl-deploy-listener-sessions/v1\n"

// DeploymentEvidenceDigest is what a deploy's signed receipt commits to: the
// handshake transcript's digest, or, when the host also counted the
// listener's sessions (A245-L2), that digest and the count together, so a
// count changed after signing no longer matches.
func DeploymentEvidenceDigest(result EndpointVerifyResult) string {
	digest := result.Transcript.Digest()
	if result.Sessions == nil {
		return digest
	}
	s := result.Sessions
	return crypto.SHA256Hex([]byte(fmt.Sprintf("%s%s\n%d %d %d %d %d %d", listenerSessionsDigestDomain, digest,
		s.Port, s.Established, s.HeldByOlder, s.Unattributed, s.SinceUnix, s.CheckedAtUnix)))
}

// listenerIsLocal reports whether host names this machine: a loopback or
// unspecified address, "localhost", or an address on one of its interfaces.
func listenerIsLocal(host string) bool {
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// observeListenerSessions is the host's session count; tests replace it.
var observeListenerSessions = listenersessions.Observe

// withListenerSessions adds the host's count of its listener's sessions to a
// verified deploy's report (A245-L2): the established connections on the
// verified address's port, and how many a process started before the deploy
// began holds. A platform or listener it cannot count leaves the report as
// it was — not observed, never an empty count.
func withListenerSessions(intent DeployIntent, detail, evidence string, deployStarted time.Time) (string, string) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(intent.VerifyAddress))
	if err != nil {
		return detail, evidence
	}
	// C0049: the agent's own /proc speaks only for a listener on this host.
	if intent.Connector == "k8s_secret" || !listenerIsLocal(host) {
		return detail, evidence
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return detail, evidence
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 {
		return detail, evidence
	}
	obs, err := observeListenerSessions(port, deployStarted)
	if err != nil || !obs.Valid() {
		return detail, evidence
	}
	report.Results[0].Sessions = &obs
	encoded, err := json.Marshal(report)
	if err != nil {
		return detail, evidence
	}
	return string(encoded), DeploymentEvidenceDigest(report.Results[0])
}
