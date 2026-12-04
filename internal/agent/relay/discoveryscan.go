// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/discovery/mcpprobe"
	"trstctl.com/trstctl/internal/discovery/netscan"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/discovery/sshscan"
	"trstctl.com/trstctl/internal/sshinv"
)

// Network and SSH sweeps from inside the segment (epic C2).
//
// Network scanning has always run from the control plane's worker, which means
// it could only ever see what the control plane could route to. For a hosted
// deployment that is the public internet and nothing else — so the scan
// inventoried the estate's least interesting surface and reported it as the
// estate. The segments that actually hold unmanaged certificates are the ones
// behind a firewall: a management VLAN, a DMZ, a lab nobody admits owning.
//
// A relay already sits in those segments. Moving the sweep there is the whole
// epic, and the scanners needed no changes to allow it — they were already
// dependency-light, and the one thing keeping them out of the agent binary was
// a store-backed sink whose only caller was a control-plane test.
//
// The reserved-range guards travel with the scanner. They are not a
// control-plane policy that a relay escapes: netscan refuses loopback,
// link-local and multicast targets unless explicitly permitted, and it does
// that in the scanner itself, so it does it here too.

// KindDiscoveryRun is the job kind for a segment sweep.
const KindDiscoveryRun = "discovery.run"

// DiscoveryScanIntent is the shared, bounded relay command.
type DiscoveryScanIntent = segmentscan.Intent

// Discovery sweep modes.
const (
	DiscoveryModeTLS = segmentscan.ModeTLS
	DiscoveryModeSSH = segmentscan.ModeSSH
)

// DiscoveryFinding is one certificate or host key the relay found, in the
// metadata-only shape every other agent finding uses.
type DiscoveryFinding = segmentscan.Finding

// DiscoveryReport is what a relay returns for one sweep.
type DiscoveryReport = segmentscan.Report

// relayScanSink collects findings in memory for one sweep. The relay holds no
// database — findings travel back over the channel the agent opened, and the
// control plane is the only thing that writes them (AN-2).
type relayScanSink struct {
	mu        sync.Mutex
	findings  []DiscoveryFinding
	keepChain bool
}

func (s *relayScanSink) Record(_ context.Context, f netscan.Found) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	finding := discoveryFindingFromCert(f.Address, f.Cert)
	finding.SPKISHA256 = f.Keys.SPKISHA256
	finding.AuthorityKeyID = f.Keys.AuthorityKeyID
	finding.ChainSPKISHA256 = f.Keys.ChainSPKISHA256
	finding.ChainCertSHA256 = f.Keys.ChainCertSHA256
	finding.WeakKeyChecks = f.Keys.WeakKeyChecks
	finding.CertificateDER = f.Keys.LeafDER
	if s.keepChain {
		finding.ChainDER = f.Keys.ChainDER
	}
	if err := segmentscan.ValidateFinding(finding); err != nil {
		return err
	}
	s.findings = append(s.findings, finding)
	return nil
}

type relaySSHSink struct {
	mu       sync.Mutex
	findings []DiscoveryFinding
}

func (s *relaySSHSink) Record(_ context.Context, f sshinv.Found) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = append(s.findings, DiscoveryFinding{
		Address:     f.Location,
		Fingerprint: f.Fingerprint,
		KeyType:     f.KeyType,
	})
	return nil
}

func discoveryFindingFromCert(address string, info certinfo.Info) DiscoveryFinding {
	sans := append([]string(nil), info.DNSNames...)
	sans = append(sans, info.IPAddresses...)
	sans = append(sans, info.EmailAddresses...)
	sans = append(sans, info.URIs...)
	out := DiscoveryFinding{
		Address:       address,
		Fingerprint:   info.SHA256Fingerprint,
		Subject:       info.Subject,
		Issuer:        info.Issuer,
		Serial:        info.SerialNumber,
		KeyType:       info.KeyAlgorithm,
		SANs:          sans,
		PublicKeyBits: info.PublicKeyBits,
		IsCA:          info.IsCA,
	}
	if !info.NotBefore.IsZero() {
		out.NotBefore = info.NotBefore.UTC().Format("2006-01-02T15:04:05Z")
	}
	if !info.NotAfter.IsZero() {
		out.NotAfter = info.NotAfter.UTC().Format("2006-01-02T15:04:05Z")
	}
	return out
}

// Sweep runs one discovery sweep from this relay's vantage.
func Sweep(ctx context.Context, intent DiscoveryScanIntent) (DiscoveryReport, error) {
	targets := dedupeEndpoints(intent.Targets)
	if len(targets) == 0 {
		return DiscoveryReport{}, errors.New("relay: discovery sweep names no targets")
	}
	if intent.DryRun {
		return DiscoveryReport{Mode: intent.Mode, Findings: []DiscoveryFinding{}, Targets: len(targets)}, nil
	}
	switch intent.Mode {
	case DiscoveryModeTLS:
		sink := &relayScanSink{keepChain: intent.KeepChain}
		var opts []netscan.Option
		opts = append(opts,
			netscan.WithAllowRFC1918Targets(intent.AllowRFC1918 || intent.AllowReservedRanges),
			netscan.WithAllowLoopbackTargets(intent.AllowLoopback || intent.AllowReservedRanges),
			netscan.WithDialControl(egressControl(nil)),
		)
		// Close the scanner: it owns a worker pool, and dropping the reference
		// without closing leaks those goroutines for every discovery job the
		// relay runs. The SSH branch below already does this — the TLS branch
		// chained .Scan() straight off the constructor, so there was no handle
		// left to close.
		scanner := netscan.New(sink, opts...)
		defer scanner.Close()
		rep := scanner.Scan(ctx, targets)
		results := make([]segmentscan.TargetResult, 0, len(rep.TargetResults))
		for _, r := range rep.TargetResults {
			results = append(results, segmentscan.TargetResult{Target: r.Target, Status: r.Status, Error: r.Error})
		}
		failed, blocked := reclassifyReservedRangeRefusals(results, rep.Failed, rep.Blocked)
		out := DiscoveryReport{
			Mode: DiscoveryModeTLS, Findings: sortFindings(sink.findings),
			Targets: rep.Targets, Discovered: rep.Discovered,
			Failed: failed, Rejected: rep.Rejected, Blocked: blocked,
			TargetResults: results,
		}
		if intent.MCP {
			out.MCPFindings = sweepMCP(ctx, intent, targets)
		}
		return out, nil
	case DiscoveryModeSSH:
		sink := &relaySSHSink{}
		var opts []sshscan.Option
		opts = append(opts,
			sshscan.WithAllowRFC1918Targets(intent.AllowRFC1918 || intent.AllowReservedRanges),
			sshscan.WithAllowLoopbackTargets(intent.AllowLoopback || intent.AllowReservedRanges),
			sshscan.WithDialControl(egressControl(nil)),
		)
		scanner := sshscan.New(sink, opts...)
		defer scanner.Close()
		rep := scanner.Scan(ctx, targets)
		results := make([]segmentscan.TargetResult, 0, len(rep.TargetResults))
		for _, r := range rep.TargetResults {
			results = append(results, segmentscan.TargetResult{Target: r.Target, Status: r.Status, Error: r.Error})
		}
		failed, blocked := reclassifyReservedRangeRefusals(results, rep.Failed, rep.Blocked)
		return DiscoveryReport{
			Mode: DiscoveryModeSSH, Findings: sortFindings(sink.findings),
			Targets: rep.Targets, Discovered: rep.Discovered,
			Failed: failed, Rejected: rep.Rejected, Blocked: blocked,
			TargetResults: results,
		}, nil
	default:
		return DiscoveryReport{}, fmt.Errorf("relay: unknown discovery mode %q", intent.Mode)
	}
}

// reservedRangeRefusal is the text the scanners' reserved-range dial control
// returns when a host name resolved into a range the sweep may not probe.
const reservedRangeRefusal = "scan: resolved address is in a blocked reserved range"

// reclassifyReservedRangeRefusals reports a dial refused by the reserved-range
// control as blocked, the same outcome a literal reserved IP gets before any
// dial, instead of as a probe failure (C0553). It returns the adjusted counts.
func reclassifyReservedRangeRefusals(results []segmentscan.TargetResult, failed, blocked int) (int, int) {
	for i := range results {
		if results[i].Status == segmentscan.TargetFailed && strings.Contains(results[i].Error, reservedRangeRefusal) {
			results[i].Status = segmentscan.TargetBlocked
			failed--
			blocked++
		}
	}
	return failed, blocked
}

// sweepMCP looks for MCP endpoints on the sweep's targets (P7's network probe):
// the initialize request an MCP client opens with, no credential, nothing listed or
// called. Only the sweep's own literal addresses are approved, each re-checked when
// it is dialed, so a host-name target is probed only when it resolves to one of
// them; loopback and private addresses need the sweep's own permission, as for the
// TLS sweep, and the relay's declared outbound destinations still apply.
func sweepMCP(ctx context.Context, intent DiscoveryScanIntent, targets []string) []segmentscan.MCPFinding {
	approved := mcpApprovedPrefixes(intent, targets)
	if len(approved) == 0 {
		return nil
	}
	prober := &mcpprobe.Prober{Approved: approved, Control: egressControl(nil)}
	if intent.MCPCAPEM != "" {
		// The operator's private CA joins the system roots; verification is never off.
		transport, err := mtls.HTTPTransportWithSystemRootsAndCA([]byte(intent.MCPCAPEM))
		if err != nil {
			return nil
		}
		prober.Transport = transport
	}
	var found []segmentscan.MCPFinding
	_ = prober.Scan(ctx, targets, intent.MCPSchemes, mcpSweepConcurrency, func(target string, obs mcpprobe.Observation) {
		found = append(found, segmentscan.MCPFinding{Target: target, Fingerprint: obs.Fingerprint(), Observation: obs})
	}, nil)
	sort.Slice(found, func(i, j int) bool { return found[i].Target < found[j].Target })
	return found
}

// mcpSweepConcurrency bounds the MCP probes in flight in one sweep (AN-7).
const mcpSweepConcurrency = 4

func mcpApprovedPrefixes(intent DiscoveryScanIntent, targets []string) []netip.Prefix {
	allowLoopback := intent.AllowLoopback || intent.AllowReservedRanges
	allowPrivate := intent.AllowRFC1918 || intent.AllowReservedRanges
	seen := map[netip.Addr]struct{}{}
	var out []netip.Prefix
	for _, target := range targets {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if (addr.IsLoopback() && !allowLoopback) || (addr.IsPrivate() && !allowPrivate) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out
}

// sortFindings gives a sweep a stable order so two passes over an unchanged
// segment diff to nothing.
func sortFindings(in []DiscoveryFinding) []DiscoveryFinding {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Address != in[j].Address {
			return in[i].Address < in[j].Address
		}
		return in[i].Fingerprint < in[j].Fingerprint
	})
	return in
}

// runDiscoverySweep executes a discovery.run job.
//
// Like the other probe kinds, a sweep that found nothing is a successful JOB. An
// empty segment is an answer, and reporting it as a failure would requeue the
// sweep forever against a range that is genuinely empty.
func runDiscoverySweep(ctx context.Context, ch Channel, job Job) bool {
	var intent DiscoveryScanIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a discovery sweep intent")
		return false
	}
	sweep, err := Sweep(ctx, intent)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "discovery sweep could not run")
		return false
	}
	detail, err := json.Marshal(sweep)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "discovery findings could not be encoded")
		return false
	}
	report(ctx, ch, job, OutcomeExecuted, string(detail))
	return true
}
