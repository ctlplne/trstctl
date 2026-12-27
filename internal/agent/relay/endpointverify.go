// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/agent/listenersessions"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/agent/verify"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/netsec"
)

// The relay vantage: seeing an endpoint as a client sees it (epic D2).
//
// This is the half of verification the host cannot do. A host agent checking
// its own listener proves the file landed and the service reloaded; it says
// nothing about whether anything else can reach the endpoint, and for an
// appliance there is no host agent at all — nothing runs on an F5. A network
// agent connecting across the segment is the only witness for those, and the
// only one whose success means "a client could get this".
//
// It redeems nothing. Like the revocation probe and the segment sweep, it reads
// what a listener publicly presents, so it is routed before the credential step
// — an attempt that redeems material it has no use for burns the attempt's one
// redemption for nothing.

// KindEndpointVerify is the claimable kind for network-vantage verification.
//
// The control plane has gated this to network agents since A2, with the
// reasoning that it is a vantage observation. That gate is correct and this
// executor is written to fit it rather than to widen it: the host's own
// post-deploy check is not a claimed job at all, because it needs the deployed
// material and a claimed job would never be allowed to hold it.
const KindEndpointVerify = "endpoint.verify"

// KindEndpointLocalVerify is the same look, by a host's own agent, at a listener of its own
// machine. An address such as 127.0.0.1:443 means another machine to every relay, so nobody
// else can repeat the check that the agent made when it delivered. The host's agent looks at
// nothing but its own machine, and its report says that it looked from there.
const KindEndpointLocalVerify = "endpoint.local_verify"

// LocalAddress reports whether address means the machine that looks at it.
func LocalAddress(address string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// ownName reports whether every address behind a listener's name belongs to this machine,
// so that looking there reaches no other one.
func ownName(ctx context.Context, address string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil || host == "" {
		return false
	}
	lookup, cancel := context.WithTimeout(ctx, verify.DefaultTimeout)
	defer cancel()
	found, err := net.DefaultResolver.LookupIPAddr(lookup, host)
	if err != nil || len(found) == 0 {
		return false
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, ip := range found {
		if !interfaceAddress(own, ip.IP) {
			return false
		}
	}
	return true
}

func interfaceAddress(own []net.Addr, ip net.IP) bool {
	return slices.ContainsFunc(own, func(a net.Addr) bool {
		network, ok := a.(*net.IPNet)
		return ok && network.IP.Equal(ip)
	})
}

// ownMachineOnly refuses a connection that would leave this machine. It sees the address
// that the socket connects to, whatever a name resolved to a moment before.
func ownMachineOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	host, _, _ = strings.Cut(host, "%")
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return nil
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	if ip == nil || !interfaceAddress(own, ip) {
		return errors.New("a host checks only listeners of its own machine")
	}
	return nil
}

// EndpointVerifyIntent is the payload for one verification sweep.
//
// A LIST, because a sweep across a segment amortises one claim over many
// endpoints; claiming a job per listener would spend more on the protocol than
// on the work.
type EndpointVerifyIntent struct {
	Endpoints []EndpointExpectation `json:"endpoints"`
	// Vantage is local for a host's look at its own listeners (KindEndpointLocalVerify) and
	// empty for a relay's sweep.
	Vantage transport.Vantage `json:"vantage,omitempty"`
	// TimeoutSeconds bounds each handshake. Zero uses the package default.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	// Pilot names the PQC pilot wave this sweep is the probe for (A28). The
	// relay probes exactly as for any sweep; the control plane routes the
	// signed report to the pilot's assessment instead of the endpoint
	// verification read model.
	Pilot *EndpointVerifyPilot `json:"pilot,omitempty"`
	// Exposure marks a live reachability probe of NHI endpoints the exposure
	// posture found (A102). The endpoints come from discovery metadata, not
	// operator configuration, so the relay connects only to public addresses
	// (netsec's SSRF guard, checked on the address each socket connects to)
	// and carries no expectation: the report says what answered, if anything.
	Exposure *EndpointVerifyExposure `json:"exposure,omitempty"`
}

// EndpointVerifyExposure binds a sweep to one exposure probe request.
type EndpointVerifyExposure struct {
	RequestID string `json:"request_id"`
	RunID     string `json:"run_id"`
}

// EndpointVerifyPilot binds a sweep to one pilot wave.
type EndpointVerifyPilot struct {
	PilotID string `json:"pilot_id"`
	Wave    int    `json:"wave"`
}

// EndpointExpectation is one listener and what it should be serving.
type EndpointExpectation struct {
	// EndpointID identifies the row this observation belongs to, so a report
	// can be matched back without the control plane trusting the address.
	EndpointID string `json:"endpoint_id"`
	Address    string `json:"address"`
	ServerName string `json:"server_name,omitempty"`
	// Connector selects a known application's TLS negotiation. Empty retains
	// direct TLS for legacy jobs; PostgreSQL requires its SSLRequest exchange.
	Connector string `json:"connector,omitempty"`
	// Protocol is the destination's verify_protocol, when it has one.
	Protocol string `json:"protocol,omitempty"`
	// Fingerprint is the expected leaf SHA-256, hex.
	Fingerprint string `json:"fingerprint"`
	// DNSNames and ChainFingerprints are optional. Absent means NOT CHECKED —
	// never means "expected to be empty", which is why the report says which
	// comparisons ran.
	DNSNames          []string `json:"dns_names,omitempty"`
	ChainFingerprints []string `json:"chain_fingerprints,omitempty"`
}

// EndpointVerifyReport is what the relay reports back.
type EndpointVerifyReport struct {
	Results []EndpointVerifyResult `json:"results"`
}

// EndpointVerifyResult is one endpoint's outcome.
//
// It carries the transcript rather than a summary of it: the control plane
// re-derives the digest from these bytes and checks it against the one inside
// the agent's signed statement. A summary would leave the signature committing
// to something the server cannot reconstruct.
type EndpointVerifyResult struct {
	EndpointID string                    `json:"endpoint_id"`
	Transcript transport.ProbeTranscript `json:"transcript"`
	// Detail is the operator-facing explanation, already sanitized.
	Detail string `json:"detail,omitempty"`
	// ApplianceReadback is what the appliance itself reported having installed
	// right after a deploy (E2). Only a deploy's report carries it, never a
	// sweep; nil when the family cannot be asked.
	ApplianceReadback *ApplianceReadback `json:"appliance_readback,omitempty"`
	// Sessions is a host's own count, right after a verified deploy or
	// renewal, of the established connections on the listener's port and how
	// many a process older than the deploy holds (A245-L2). Only a host
	// deploy's report carries it; the signed evidence covers it.
	Sessions *listenersessions.Observation `json:"sessions,omitempty"`
}

// ApplianceReadback is the device's answer beside the handshake: the verdict
// (a connector.ReadbackVerdict; empty when the device did not answer) and the
// operator-facing sentence.
type ApplianceReadback struct {
	Verdict string `json:"verdict,omitempty"`
	Detail  string `json:"detail"`
}

// runEndpointVerify probes every endpoint in the intent and reports the lot.
//
// One report for the whole sweep, and the job outcome is EXECUTED whenever the
// sweep ran — even when every endpoint diverged. A divergence is a finding, not
// a job failure: reporting it as a failure would put the job back on the queue
// to be retried forever against a listener that is simply serving the wrong
// certificate, and the retry would never fix it.
func runEndpointVerify(ctx context.Context, ch Channel, job Job) bool {
	var intent EndpointVerifyIntent
	if err := decodeJobPayload(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "job payload is not an endpoint verification intent")
		return false
	}
	if len(intent.Endpoints) == 0 {
		// An empty sweep is a control-plane bug, and reporting it as a clean
		// run would record "nothing diverged" for a sweep that looked at
		// nothing — the false-assurance shape this epic exists to remove.
		report(ctx, ch, job, OutcomeFailed, "endpoint verification intent named no endpoints")
		return false
	}

	vantage := transport.VantageRelay
	if job.Kind == KindEndpointLocalVerify {
		vantage = transport.VantageLocal
		for _, want := range intent.Endpoints {
			if !LocalAddress(want.Address) && !ownName(ctx, want.Address) {
				report(ctx, ch, job, OutcomeFailed, "a host checks only listeners of its own machine")
				return false
			}
		}
	}

	timeout := verify.DefaultTimeout
	if intent.TimeoutSeconds > 0 {
		timeout = time.Duration(intent.TimeoutSeconds) * time.Second
	}

	var dialControl func(string, string, syscall.RawConn) error
	switch {
	case job.Kind == KindEndpointLocalVerify:
		dialControl = ownMachineOnly
	case intent.Exposure != nil:
		dialControl = netsec.SafeDialControl
	}
	out := EndpointVerifyReport{Results: make([]EndpointVerifyResult, 0, len(intent.Endpoints))}
	for _, want := range intent.Endpoints {
		res, err := verify.Endpoint(ctx, verify.Request{
			Address:      want.Address,
			ServerName:   want.ServerName,
			Vantage:      vantage,
			Timeout:      timeout,
			PreHandshake: listenerNegotiation(want.Connector, want.Address, want.Protocol),
			DialControl:  egressControl(dialControl),
			Expect: certinfo.Expectation{
				SHA256Fingerprint: want.Fingerprint,
				DNSNames:          want.DNSNames,
				ChainFingerprints: want.ChainFingerprints,
			},
		})
		if err != nil {
			// A malformed request for one endpoint does not abandon the rest of
			// the sweep. It is recorded as an unreached observation so the
			// endpoint does not silently vanish from the report — an endpoint
			// missing from a sweep reads as one that was fine.
			out.Results = append(out.Results, EndpointVerifyResult{
				EndpointID: want.EndpointID,
				Transcript: transport.ProbeTranscript{
					Address:        addressOrPlaceholder(want.Address),
					Vantage:        vantage,
					Error:          transport.SanitizeProbeError(err),
					ObservedAtUnix: time.Now().UTC().Unix(),
				},
				Detail: "endpoint could not be probed: " + transport.SanitizeProbeError(err),
			})
			continue
		}
		out.Results = append(out.Results, EndpointVerifyResult{
			EndpointID: want.EndpointID,
			Transcript: res.Transcript,
			Detail:     res.Verdict.Detail,
		})
	}

	detail, err := json.Marshal(out)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "endpoint verification report could not be encoded")
		return false
	}
	// The evidence digest covers the SWEEP, so the signed receipt commits to
	// the whole report rather than to one endpoint's transcript.
	reportWithEvidence(ctx, ch, job, OutcomeExecuted, string(detail), sweepDigest(out))
	return true
}

// sweepDigest commits to every transcript in the sweep, in report order.
func sweepDigest(rep EndpointVerifyReport) string {
	var b []byte
	for _, r := range rep.Results {
		b = append(b, r.Transcript.Canonical()...)
		b = append(b, '\n')
	}
	if len(b) == 0 {
		return ""
	}
	return transport.SweepDigest(b)
}

// addressOrPlaceholder keeps a transcript canonicalizable when the control
// plane sent an empty address: Validate refuses an empty one, and a result that
// cannot be reported would drop the endpoint from the sweep entirely.
func addressOrPlaceholder(addr string) string {
	if addr == "" {
		return "(no address supplied)"
	}
	return addr
}
