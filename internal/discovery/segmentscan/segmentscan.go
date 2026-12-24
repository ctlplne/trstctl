// SPDX-License-Identifier: BUSL-1.1

// Package segmentscan defines the bounded command and report exchanged between
// the control plane and a network-role relay for network and SSH discovery.
// It deliberately contains no transport or store code: both sides validate the
// same JSON shape without either side importing the other's process package.
package segmentscan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/weakkey"
	"trstctl.com/trstctl/internal/discovery/mcpprobe"
	"trstctl.com/trstctl/internal/discovery/netscan"
)

const (
	ModeTLS = "tls"
	ModeSSH = "ssh"

	ExecutionRelay        = "relay"
	ExecutionControlPlane = "control_plane"
	RequiredRoleNetwork   = "network"
	MaxTargets            = 10_000
	maxFindings           = MaxTargets
	// maxHostKeysPerTarget bounds the findings of one SSH server: it holds one key for each type.
	maxHostKeysPerTarget = 8
	maxTextBytes         = mcpprobe.MaxObservationTextBytes
)

// Intent is the immutable discovery.run command. For relay-owned source kinds,
// the queued event and the outbox payload are the same bytes.
type Intent struct {
	ID       string `json:"id"`
	SourceID string `json:"source_id"`
	// JobKind is empty for historical/control-plane and ordinary segment-scan
	// events. Specialized relay commands set it so boot reconciliation restores
	// the same destination instead of guessing from mutable source state.
	JobKind       string   `json:"job_kind,omitempty"`
	ScheduleID    *string  `json:"schedule_id,omitempty"`
	RetryOfRunID  string   `json:"retry_of_run_id,omitempty"`
	DryRun        bool     `json:"dry_run"`
	RequestedBy   string   `json:"requested_by,omitempty"`
	Execution     string   `json:"execution,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	Targets       []string `json:"targets,omitempty"`
	AllowRFC1918  bool     `json:"allow_rfc1918,omitempty"`
	AllowLoopback bool     `json:"allow_loopback,omitempty"`
	// AllowReservedRanges is a decode-only compatibility field for pre-C2 unit
	// fixtures. Live queue producers use the two explicit policy switches above.
	AllowReservedRanges bool     `json:"allow_reserved_ranges,omitempty"`
	Segment             string   `json:"segment,omitempty"`
	RequiredAgentRole   string   `json:"required_agent_role,omitempty"`
	RequiredAgentID     string   `json:"required_agent_id,omitempty"`
	ExcludedTargets     int      `json:"excluded_targets,omitempty"`
	AppliedExclusions   []string `json:"applied_exclusions,omitempty"`
	// KeepChain asks a TLS sweep to return the public bytes of each served leaf
	// and its first issuers, so revocation can be probed for certificates known
	// only from scans (A211, opt-in).
	KeepChain bool `json:"keep_chain,omitempty"`
	// MCP asks a network sweep to also look for MCP endpoints on its targets and
	// record the authorization each requires (P7's network probe, opt-in), trying
	// MCPSchemes in order.
	MCP        bool     `json:"mcp,omitempty"`
	MCPSchemes []string `json:"mcp_schemes,omitempty"`
	// MCPCAPEM is an operator CA bundle (public certificates) the MCP probe trusts
	// beside the system roots, for endpoints under a private CA. The probe never
	// sends anything over a connection whose server identity did not verify.
	MCPCAPEM string `json:"mcp_ca_pem,omitempty"`
}

type sourceConfig struct {
	Targets        []string `json:"targets"`
	CIDRs          []string `json:"cidrs"`
	CIDR           string   `json:"cidr"`
	Ranges         []string `json:"ranges"`
	Ports          []int    `json:"ports"`
	ExcludeTargets []string `json:"exclude_targets"`
	ExcludeCIDRs   []string `json:"exclude_cidrs"`
	ExcludePorts   []int    `json:"exclude_ports"`
	AllowRFC1918   bool     `json:"allow_rfc1918"`
	AllowLoopback  bool     `json:"allow_loopback"`
	Segment        string   `json:"segment"`
	RelayAgentID   string   `json:"relay_agent_id"`
	MCP            bool     `json:"mcp"`
	MCPSchemes     []string `json:"mcp_schemes"`
	MCPCAPEM       string   `json:"mcp_ca_pem"`
}

// Resolve converts source configuration into the exact bounded relay command.
func Resolve(kind string, raw json.RawMessage) (Intent, error) {
	mode := ""
	switch strings.TrimSpace(kind) {
	case "network":
		mode = ModeTLS
	case "ssh":
		mode = ModeSSH
	default:
		return Intent{}, fmt.Errorf("segment scan: source kind %q is not relay-owned", kind)
	}
	var cfg sourceConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Intent{}, fmt.Errorf("segment scan: decode %s source config: %w", kind, err)
	}
	segment := strings.TrimSpace(cfg.Segment)
	if segment == "" {
		return Intent{}, errors.New("segment scan: network and SSH discovery sources require a declared segment")
	}
	if err := boundedText("segment", segment); err != nil {
		return Intent{}, err
	}
	relayAgentID := strings.TrimSpace(cfg.RelayAgentID)
	if relayAgentID != "" {
		if _, err := uuid.Parse(relayAgentID); err != nil {
			return Intent{}, errors.New("segment scan: relay_agent_id must be a UUID")
		}
	}
	for name, count := range map[string]int{
		"targets": len(cfg.Targets), "cidrs": len(cfg.CIDRs), "ranges": len(cfg.Ranges), "ports": len(cfg.Ports),
		"exclude_targets": len(cfg.ExcludeTargets), "exclude_ports": len(cfg.ExcludePorts),
	} {
		if count > MaxTargets {
			return Intent{}, fmt.Errorf("segment scan: %s has %d entries; maximum is %d", name, count, MaxTargets)
		}
	}
	if len(cfg.ExcludeCIDRs) > 256 {
		return Intent{}, errors.New("segment scan: exclude_cidrs has more than 256 entries")
	}

	targets := make([]string, 0, len(cfg.Targets))
	for _, target := range cfg.Targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(target); err != nil {
			return Intent{}, fmt.Errorf("segment scan: target %q must be host:port", target)
		}
		targets = append(targets, target)
	}
	cidrs := append([]string(nil), cfg.CIDRs...)
	if strings.TrimSpace(cfg.CIDR) != "" {
		cidrs = append(cidrs, cfg.CIDR)
	}
	ports := append([]int(nil), cfg.Ports...)
	if mode == ModeSSH && len(cidrs) > 0 && len(ports) == 0 {
		ports = []int{22}
	}
	uniquePorts := make([]int, 0, len(ports))
	seenPorts := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return Intent{}, fmt.Errorf("segment scan: port %d must be inside 1-65535", port)
		}
		if _, exists := seenPorts[port]; !exists {
			seenPorts[port] = struct{}{}
			uniquePorts = append(uniquePorts, port)
		}
	}
	ports = uniquePorts
	for _, cidr := range cidrs {
		expanded, err := netscan.ExpandRange(strings.TrimSpace(cidr), ports, MaxTargets-len(targets))
		if err != nil {
			return Intent{}, err
		}
		targets = append(targets, expanded...)
	}
	for _, addressRange := range cfg.Ranges {
		expanded, err := expandAddressRange(strings.TrimSpace(addressRange), ports, MaxTargets-len(targets))
		if err != nil {
			return Intent{}, err
		}
		targets = append(targets, expanded...)
	}
	targets = stableUnique(targets)
	targets, excluded, applied, err := applyExclusions(targets, cfg.ExcludeTargets, cfg.ExcludeCIDRs, cfg.ExcludePorts)
	if err != nil {
		return Intent{}, err
	}
	if len(targets) == 0 {
		if mode == ModeSSH {
			return Intent{}, errors.New("segment scan: SSH discovery source requires targets or cidrs")
		}
		return Intent{}, errors.New("segment scan: network discovery source requires targets or cidrs+ports")
	}
	if len(targets) > MaxTargets {
		return Intent{}, fmt.Errorf("segment scan: source has %d targets; maximum is %d", len(targets), MaxTargets)
	}
	schemes, err := mcpSchemes(mode, cfg)
	if err != nil {
		return Intent{}, err
	}
	if err := validateMCPCABundle(cfg); err != nil {
		return Intent{}, err
	}
	return Intent{
		Execution: ExecutionRelay, Mode: mode, Targets: targets,
		AllowRFC1918: cfg.AllowRFC1918, AllowLoopback: cfg.AllowLoopback,
		Segment: segment, RequiredAgentRole: RequiredRoleNetwork, RequiredAgentID: relayAgentID,
		ExcludedTargets: excluded, AppliedExclusions: applied,
		MCP: cfg.MCP, MCPSchemes: schemes, MCPCAPEM: cfg.MCPCAPEM,
	}, nil
}

// maxMCPCABundleBytes bounds the CA bundle a command carries to its relay.
const maxMCPCABundleBytes = 64 << 10

// validateMCPCABundle accepts a CA bundle only with mcp, bounded, holding at least
// one certificate.
func validateMCPCABundle(cfg sourceConfig) error {
	if cfg.MCPCAPEM == "" {
		return nil
	}
	if !cfg.MCP {
		return errors.New("segment scan: mcp_ca_pem needs mcp: true")
	}
	if len(cfg.MCPCAPEM) > maxMCPCABundleBytes {
		return fmt.Errorf("segment scan: mcp_ca_pem is larger than %d bytes", maxMCPCABundleBytes)
	}
	names, err := crypto.CertificateSubjectNameDERsFromPEM([]byte(cfg.MCPCAPEM))
	if err != nil || len(names) == 0 {
		return errors.New("segment scan: mcp_ca_pem holds no certificate")
	}
	return nil
}

// mcpSchemes validates a network source's MCP probe settings: only a network
// source probes for MCP endpoints, mcp_schemes needs mcp, and each scheme is https
// or http (https alone by default).
func mcpSchemes(mode string, cfg sourceConfig) ([]string, error) {
	if !cfg.MCP {
		if len(cfg.MCPSchemes) > 0 {
			return nil, errors.New("segment scan: mcp_schemes needs mcp: true")
		}
		return nil, nil
	}
	if mode != ModeTLS {
		return nil, errors.New("segment scan: only a network source probes for MCP endpoints")
	}
	if len(cfg.MCPSchemes) == 0 {
		return []string{"https"}, nil
	}
	out := make([]string, 0, 2)
	for _, scheme := range cfg.MCPSchemes {
		scheme = strings.ToLower(strings.TrimSpace(scheme))
		if scheme != "https" && scheme != "http" {
			return nil, fmt.Errorf("segment scan: mcp scheme %q is not https or http", scheme)
		}
		if !slices.Contains(out, scheme) {
			out = append(out, scheme)
		}
	}
	return out, nil
}

// ValidateDeclaredSegment proves that every normalized destination belongs to
// the operator-declared denominator. Hostnames must be declared exactly;
// literal addresses may be covered by an exact address, CIDR, or bounded range.
// DNS is deliberately not resolved here: the scanner revalidates the resolved
// address immediately before connect, which is the DNS-rebinding boundary.
func ValidateDeclaredSegment(intent Intent, declarations []string) error {
	if len(declarations) == 0 {
		return errors.New("segment scan: declared segment has no ranges")
	}
	for _, target := range intent.Targets {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return fmt.Errorf("segment scan: normalized target %q is invalid", target)
		}
		covered := false
		for _, declaration := range declarations {
			ok, declarationErr := declarationCovers(strings.TrimSpace(declaration), strings.Trim(host, "[]"), target)
			if declarationErr != nil {
				return declarationErr
			}
			if ok {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf("segment scan: normalized target %q is outside declared segment %q", target, intent.Segment)
		}
	}
	return nil
}

// ValidateDeclarations rejects ambiguous scope syntax at declaration time so a
// typo cannot become an apparently healthy but ineffective coverage boundary.
func ValidateDeclarations(declarations []string) error {
	for _, declaration := range declarations {
		value := strings.TrimSpace(declaration)
		if value == "" {
			return errors.New("segment scan: segment range must not be empty")
		}
		if strings.Contains(value, "/") {
			if _, err := netip.ParsePrefix(value); err != nil {
				return fmt.Errorf("segment scan: segment range %q must be a hostname, address, CIDR, or explicit address range", value)
			}
			continue
		}
		if strings.Contains(value, "-") {
			if _, _, err := parseAddressRange(value); err == nil {
				continue
			}
		}
		if _, err := netip.ParseAddr(value); err == nil {
			continue
		}
		if strings.ContainsAny(value, " \t\r\n/:") || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
			return fmt.Errorf("segment scan: segment range %q must be a hostname, address, CIDR, or explicit address range", value)
		}
	}
	return nil
}

func expandAddressRange(value string, ports []int, remaining int) ([]string, error) {
	if len(ports) == 0 {
		return nil, errors.New("segment scan: explicit address ranges require ports")
	}
	start, end, err := parseAddressRange(value)
	if err != nil {
		return nil, fmt.Errorf("segment scan: address range %q is invalid", value)
	}
	maxHosts := remaining / len(ports)
	hosts := 0
	for current := start; current.IsValid() && current.Compare(end) <= 0; current = current.Next() {
		hosts++
		if hosts > maxHosts {
			return nil, fmt.Errorf("segment scan: source has more than the maximum %d targets", MaxTargets)
		}
		if current == end {
			break
		}
	}
	out := make([]string, 0, hosts*len(ports))
	for current := start; ; current = current.Next() {
		if !current.IsValid() || current.Compare(end) > 0 {
			break
		}
		for _, port := range ports {
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("segment scan: port %d must be inside 1-65535", port)
			}
			if len(out) >= remaining {
				return nil, fmt.Errorf("segment scan: source has more than the maximum %d targets", MaxTargets)
			}
			out = append(out, net.JoinHostPort(current.String(), strconv.Itoa(port)))
		}
		if current == end {
			break
		}
	}
	return out, nil
}

func parseAddressRange(value string) (netip.Addr, netip.Addr, error) {
	left, right, ok := strings.Cut(value, "-")
	if !ok {
		return netip.Addr{}, netip.Addr{}, errors.New("missing range separator")
	}
	start, err := netip.ParseAddr(strings.TrimSpace(left))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	end, err := netip.ParseAddr(strings.TrimSpace(right))
	if err != nil || start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
		return netip.Addr{}, netip.Addr{}, errors.New("range endpoints must use the same address family in ascending order")
	}
	return start.Unmap(), end.Unmap(), nil
}

func applyExclusions(targets, targetRules, cidrRules []string, portRules []int) ([]string, int, []string, error) {
	exact := map[string]struct{}{}
	hosts := map[string]struct{}{}
	for _, raw := range targetRules {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(value); err == nil {
			exact[value] = struct{}{}
		} else {
			hosts[strings.Trim(value, "[]")] = struct{}{}
		}
	}
	prefixes := make([]netip.Prefix, 0, len(cidrRules))
	for _, raw := range cidrRules {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, 0, nil, fmt.Errorf("segment scan: exclude_cidrs entry %q is invalid", raw)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	ports := map[int]struct{}{}
	for _, port := range portRules {
		if port < 1 || port > 65535 {
			return nil, 0, nil, fmt.Errorf("segment scan: exclude_ports entry %d must be inside 1-65535", port)
		}
		ports[port] = struct{}{}
	}
	kept := make([]string, 0, len(targets))
	applied := map[string]struct{}{}
	for _, target := range targets {
		host, portText, _ := net.SplitHostPort(target)
		host = strings.Trim(host, "[]")
		port, _ := strconv.Atoi(portText)
		reason := ""
		if _, ok := exact[target]; ok {
			reason = "target:" + target
		} else if _, ok := hosts[host]; ok {
			reason = "host:" + host
		} else if _, ok := ports[port]; ok {
			reason = "port:" + portText
		} else if address, err := netip.ParseAddr(host); err == nil {
			for _, prefix := range prefixes {
				if prefix.Contains(address.Unmap()) {
					reason = "cidr:" + prefix.String()
					break
				}
			}
		}
		if reason != "" {
			applied[reason] = struct{}{}
			continue
		}
		kept = append(kept, target)
	}
	proof := make([]string, 0, len(applied))
	for value := range applied {
		proof = append(proof, value)
	}
	sort.Strings(proof)
	return kept, len(targets) - len(kept), proof, nil
}

// Covered reports whether any declared range covers an observed address,
// "host:port" or a bare host, by the same rule a sweep's targets are held to
// (A212): an exact hostname or address, a CIDR, or an explicit address range.
// DNS is not resolved, so a hostname is covered only by its own declaration.
func Covered(declarations []string, observed string) bool {
	host := observed
	target := observed
	if h, _, err := net.SplitHostPort(observed); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	for _, declaration := range declarations {
		if ok, err := declarationCovers(strings.TrimSpace(declaration), host, target); err == nil && ok {
			return true
		}
	}
	return false
}

func declarationCovers(declaration, host, target string) (bool, error) {
	if declaration == target || strings.EqualFold(declaration, host) {
		return true, nil
	}
	address, addressErr := netip.ParseAddr(host)
	if strings.Contains(declaration, "/") {
		prefix, err := netip.ParsePrefix(declaration)
		if err != nil {
			return false, fmt.Errorf("segment scan: declared range %q is invalid", declaration)
		}
		return addressErr == nil && prefix.Contains(address.Unmap()), nil
	}
	if start, end, err := parseAddressRange(declaration); err == nil {
		return addressErr == nil && address.Compare(start) >= 0 && address.Compare(end) <= 0, nil
	}
	return false, nil
}

// Finding is public credential metadata observed at one assigned target. No
// SSH public-key bytes, credentials, or arbitrary relay text are accepted by
// this protocol, and certificate bytes only when the sweep asked to keep them
// (KeepChain, A211).
type Finding struct {
	Address       string   `json:"address"`
	Fingerprint   string   `json:"fingerprint"`
	Subject       string   `json:"subject,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	Serial        string   `json:"serial,omitempty"`
	KeyType       string   `json:"key_type,omitempty"`
	SANs          []string `json:"sans,omitempty"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	PublicKeyBits int      `json:"public_key_bits,omitempty"`
	IsCA          bool     `json:"is_ca,omitempty"`
	// What the relay's checks found while it held the served chain (Part 4),
	// as hashes and closed check codes, never text: the control plane matches
	// the hashes against its own distrust list and words the reasons.
	SPKISHA256      string   `json:"spki_sha256,omitempty"`
	AuthorityKeyID  string   `json:"authority_key_id,omitempty"`
	ChainSPKISHA256 []string `json:"chain_spki_sha256,omitempty"`
	ChainCertSHA256 []string `json:"chain_cert_sha256,omitempty"`
	WeakKeyChecks   []string `json:"weak_key_checks,omitempty"`
	// CertificateDER and ChainDER are the leaf's and its first served issuers'
	// public bytes, present only when the sweep was asked to keep them;
	// ChainDER[i] is the certificate ChainCertSHA256[i] names.
	CertificateDER []byte   `json:"certificate_der,omitempty"`
	ChainDER       [][]byte `json:"chain_der,omitempty"`
}

// maxServedIssuers bounds the served chain a finding may describe.
const maxServedIssuers = 8

// Bounds on the public certificate bytes a finding may carry (A211).
const (
	maxKeptCertificateBytes = 16 << 10
	maxKeptIssuers          = 4
)

func isLowerHex(s string, min, max int) bool {
	if len(s) < min || len(s) > max || len(s)%2 != 0 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// validateKeyObservation checks the Part 4 fields: lowercase hex hashes and
// key identifiers, a bounded chain, known check codes.
func validateKeyObservation(f Finding) error {
	if f.SPKISHA256 != "" && !isLowerHex(f.SPKISHA256, 64, 64) {
		return errors.New("spki_sha256 must be 64 lowercase hex characters")
	}
	if f.AuthorityKeyID != "" && !isLowerHex(f.AuthorityKeyID, 2, 128) {
		return errors.New("authority_key_id must be lowercase hex")
	}
	if len(f.ChainSPKISHA256) > maxServedIssuers || len(f.ChainCertSHA256) > maxServedIssuers || len(f.ChainSPKISHA256) != len(f.ChainCertSHA256) {
		return errors.New("the served chain is unbounded or its hash lists differ in length")
	}
	for i := range f.ChainSPKISHA256 {
		if !isLowerHex(f.ChainSPKISHA256[i], 64, 64) || !isLowerHex(f.ChainCertSHA256[i], 64, 64) {
			return errors.New("served chain hashes must be 64 lowercase hex characters")
		}
	}
	if len(f.CertificateDER) > maxKeptCertificateBytes || len(f.ChainDER) > maxKeptIssuers ||
		len(f.ChainDER) > len(f.ChainCertSHA256) || (len(f.ChainDER) > 0 && len(f.CertificateDER) == 0) {
		return errors.New("the kept certificate bytes are unbounded or do not follow the served chain")
	}
	for _, der := range f.ChainDER {
		if len(der) == 0 || len(der) > maxKeptCertificateBytes {
			return errors.New("a kept issuer certificate is empty or too large")
		}
	}
	if len(f.WeakKeyChecks) > 16 {
		return errors.New("too many weak-key checks")
	}
	for _, code := range f.WeakKeyChecks {
		if _, ok := weakkey.DescribeCheck(code); !ok {
			return fmt.Errorf("unknown weak-key check %q", code)
		}
	}
	return nil
}

// Report is the relay's bounded observation result.
type Report struct {
	Mode       string    `json:"mode"`
	Findings   []Finding `json:"findings"`
	Targets    int       `json:"targets"`
	Discovered int       `json:"discovered"`
	Failed     int       `json:"failed"`
	Rejected   int       `json:"rejected"`
	Blocked    int       `json:"blocked"`
	// TargetResults names every assigned target's outcome so a partial sweep
	// says which listener failed or was blocked and why. Older relays omit it.
	TargetResults []TargetResult `json:"target_results,omitempty"`
	// MCPFindings are the MCP endpoints an MCP-enabled sweep found, at most one per
	// target. They are observations beside the TLS outcome, not target outcomes, so
	// the counters above do not include them.
	MCPFindings []MCPFinding `json:"mcp_findings,omitempty"`
}

// MCPFinding is one MCP endpoint a sweep found on an assigned target.
type MCPFinding struct {
	Target      string               `json:"target"`
	Fingerprint string               `json:"fingerprint"`
	Observation mcpprobe.Observation `json:"observation"`
}

const maxListedMCPValues = 32

// ErrInvalidMCPFindings identifies a deterministic MCP report rejection.
var ErrInvalidMCPFindings = errors.New("segment scan: invalid MCP findings")

// MCPValidationError identifies the finding and target that failed validation.
type MCPValidationError struct {
	Index  int
	Target string
	Reason string
}

func (e *MCPValidationError) Error() string {
	if e.Index < 0 {
		return "segment scan: " + e.Reason
	}
	return fmt.Sprintf("segment scan: MCP finding %d: %s", e.Index, e.Reason)
}

func (e *MCPValidationError) Unwrap() error { return ErrInvalidMCPFindings }

func invalidMCPFinding(index int, target, reason string) error {
	return &MCPValidationError{Index: index, Target: target, Reason: reason}
}

// validateMCPFindings binds each MCP observation to an assigned target, its
// endpoint to that target's host and port, and its fingerprint to its content.
func validateMCPFindings(intent Intent, report Report, assigned map[string]struct{}) error {
	if len(report.MCPFindings) == 0 {
		return nil
	}
	if !intent.MCP || intent.DryRun || len(report.MCPFindings) > len(intent.Targets) {
		return invalidMCPFinding(-1, "", "MCP findings the command did not ask for")
	}
	seen := make(map[string]struct{}, len(report.MCPFindings))
	for i, f := range report.MCPFindings {
		if _, ok := assigned[f.Target]; !ok {
			return invalidMCPFinding(i, f.Target, "names an unassigned target")
		}
		if _, dup := seen[f.Target]; dup {
			return invalidMCPFinding(i, f.Target, "repeats a target")
		}
		seen[f.Target] = struct{}{}
		o := f.Observation
		u, err := url.Parse(o.Endpoint)
		if err != nil || u.Host != f.Target || !slices.Contains(intent.MCPSchemes, u.Scheme) || u.User != nil {
			return invalidMCPFinding(i, f.Target, "endpoint is not on its target")
		}
		if o.Transport != "streamable-http" || (o.Auth != mcpprobe.AuthNone && o.Auth != mcpprobe.AuthOAuth && o.Auth != mcpprobe.AuthOther) {
			return invalidMCPFinding(i, f.Target, "unknown transport or authorization")
		}
		if len(o.AuthorizationServers) > maxListedMCPValues || len(o.ScopesSupported) > maxListedMCPValues {
			return invalidMCPFinding(i, f.Target, "lists too many values")
		}
		values := append([]string{o.Endpoint, o.ResourceMetadataURL, o.Resource, o.ProtocolVersion, o.ServerName, o.ServerVersion},
			append(append([]string(nil), o.AuthorizationServers...), o.ScopesSupported...)...)
		for _, v := range values {
			if err := boundedText("MCP observation", v); err != nil {
				return invalidMCPFinding(i, f.Target, err.Error())
			}
		}
		if o.ResourceMetadataURL != "" {
			if mu, err := url.Parse(o.ResourceMetadataURL); err != nil || (mu.Scheme != "https" && mu.Scheme != "http") || mu.User != nil {
				return invalidMCPFinding(i, f.Target, "resource metadata URL is malformed")
			}
		}
		if f.Fingerprint == "" || f.Fingerprint != o.Fingerprint() {
			return invalidMCPFinding(i, f.Target, "fingerprint does not cover its observation")
		}
	}
	return nil
}

// TargetResult is one assigned target's terminal outcome.
type TargetResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Target outcome statuses a relay may report.
const (
	TargetSucceeded = "succeeded"
	TargetFailed    = "failed"
	TargetBlocked   = "blocked"
	TargetRejected  = "rejected"
)

// maxTargetsNamedInReason bounds how many failed targets the run's error text
// names; the full per-target list travels in the completion event.
const maxTargetsNamedInReason = 3

// ErrFindingCountMismatch identifies a permanently invalid signed observation.
// A receiver may close its job as failed, but must never import its findings.
var ErrFindingCountMismatch = errors.New("segment scan: reported findings do not match discovered count")

// ValidateReport binds a report to the exact assigned command before any event
// or read model is changed.
func ValidateReport(intent Intent, report Report) error {
	if intent.Execution != ExecutionRelay || intent.RequiredAgentRole != RequiredRoleNetwork {
		return errors.New("segment scan: command is not relay-owned network work")
	}
	if report.Mode != intent.Mode || (report.Mode != ModeTLS && report.Mode != ModeSSH) {
		return errors.New("segment scan: report mode does not match command")
	}
	if report.Targets != len(intent.Targets) {
		return errors.New("segment scan: report target count does not match command")
	}
	if report.Targets < 0 || report.Discovered < 0 || report.Failed < 0 || report.Rejected < 0 || report.Blocked < 0 {
		return errors.New("segment scan: report counts must not be negative")
	}
	if !findingsMatchTargets(report) {
		return ErrFindingCountMismatch
	}
	// A dry run touches no target, so it has no outcome to count.
	if outcomes := report.Discovered + report.Failed + report.Rejected + report.Blocked; outcomes != report.Targets && !intent.DryRun {
		return errors.New("segment scan: report outcome counts do not cover assigned targets")
	}
	if intent.DryRun && (len(report.Findings) != 0 || report.Failed != 0 || report.Rejected != 0 || report.Blocked != 0) {
		return errors.New("segment scan: dry run reported target effects")
	}
	assigned := make(map[string]struct{}, len(intent.Targets))
	for _, target := range intent.Targets {
		assigned[target] = struct{}{}
	}
	seen := make(map[string]struct{}, len(report.Findings))
	for i, finding := range report.Findings {
		if _, ok := assigned[finding.Address]; !ok {
			return fmt.Errorf("segment scan: finding %d names an unassigned target", i)
		}
		if err := ValidateFinding(finding); err != nil {
			return fmt.Errorf("segment scan: finding %d: %w", i, err)
		}
		key := finding.Address + "\x00" + finding.Fingerprint
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("segment scan: finding %d duplicates an earlier observation", i)
		}
		seen[key] = struct{}{}
	}
	if err := validateMCPFindings(intent, report, assigned); err != nil {
		return err
	}
	return validateTargetResults(report, assigned)
}

// findingsMatchTargets says whether the findings come from as many targets as the report says
// answered. A TLS endpoint gives one certificate; an SSH server gives a finding for each type of
// host key it holds.
func findingsMatchTargets(report Report) bool {
	perTarget := 1
	if report.Mode == ModeSSH {
		perTarget = maxHostKeysPerTarget
	}
	if len(report.Findings) > perTarget*maxFindings {
		return false
	}
	answered := map[string]int{}
	for _, finding := range report.Findings {
		answered[finding.Address]++
		if answered[finding.Address] > perTarget {
			return false
		}
	}
	return len(answered) == report.Discovered
}

// ValidateFinding applies the same metadata bounds at the relay and receiver.
func ValidateFinding(finding Finding) error {
	if strings.TrimSpace(finding.Fingerprint) == "" {
		return errors.New("finding has no fingerprint")
	}
	for name, value := range map[string]string{
		"address": finding.Address, "fingerprint": finding.Fingerprint,
		"subject": finding.Subject, "issuer": finding.Issuer, "serial": finding.Serial,
		"key_type": finding.KeyType, "not_before": finding.NotBefore, "not_after": finding.NotAfter,
	} {
		if err := boundedText(name, value); err != nil {
			return err
		}
	}
	if finding.PublicKeyBits < 0 || len(finding.SANs) > 256 {
		return errors.New("finding has invalid public-key metadata")
	}
	if err := validateKeyObservation(finding); err != nil {
		return err
	}
	for _, san := range finding.SANs {
		if err := boundedText("SAN", san); err != nil {
			return err
		}
	}
	return nil
}

// validateTargetResults binds the optional per-target outcomes to the assigned
// targets and to the report's counters, so the event never carries a target the
// command did not name or an outcome the counts do not admit.
func validateTargetResults(report Report, assigned map[string]struct{}) error {
	if len(report.TargetResults) == 0 {
		return nil
	}
	if len(report.TargetResults) != report.Targets {
		return errors.New("segment scan: target results do not cover assigned targets")
	}
	counts := map[string]int{}
	named := make(map[string]struct{}, len(report.TargetResults))
	for i, result := range report.TargetResults {
		if _, ok := assigned[result.Target]; !ok {
			return fmt.Errorf("segment scan: target result %d names an unassigned target", i)
		}
		if _, duplicate := named[result.Target]; duplicate {
			return fmt.Errorf("segment scan: target result %d repeats a target", i)
		}
		named[result.Target] = struct{}{}
		switch result.Status {
		case TargetSucceeded, TargetFailed, TargetBlocked, TargetRejected:
		default:
			return fmt.Errorf("segment scan: target result %d has an unknown status", i)
		}
		if result.Status == TargetSucceeded && result.Error != "" {
			return fmt.Errorf("segment scan: target result %d succeeded with an error", i)
		}
		if err := boundedText("target error", result.Error); err != nil {
			return fmt.Errorf("segment scan: target result %d: %w", i, err)
		}
		counts[result.Status]++
	}
	if counts[TargetSucceeded] != report.Discovered || counts[TargetFailed] != report.Failed ||
		counts[TargetBlocked] != report.Blocked || counts[TargetRejected] != report.Rejected {
		return errors.New("segment scan: target results disagree with the report counts")
	}
	return nil
}

// Status derives the run outcome and an operator-readable reason. When the
// relay reported per-target outcomes, the reason names the targets that did not
// succeed (bounded; the full list is in the completion event).
func Status(report Report) (status, reason string) {
	if report.Failed+report.Rejected+report.Blocked == 0 {
		return "succeeded", ""
	}
	if report.Discovered > 0 {
		return "partial", "some relay discovery probes failed or were blocked" + failedTargetsSummary(report)
	}
	return "failed", "all relay discovery probes failed or were blocked" + failedTargetsSummary(report)
}

func failedTargetsSummary(report Report) string {
	var parts []string
	total := 0
	for _, result := range report.TargetResults {
		if result.Status == TargetSucceeded {
			continue
		}
		total++
		if len(parts) >= maxTargetsNamedInReason {
			continue
		}
		part := result.Target + " " + result.Status
		if result.Error != "" {
			part += " (" + result.Error + ")"
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return ""
	}
	summary := ": " + strings.Join(parts, "; ")
	if total > len(parts) {
		summary += fmt.Sprintf("; and %d more", total-len(parts))
	}
	return summary
}

func stableUnique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func boundedText(name, value string) error {
	if !utf8.ValidString(value) || len(value) > maxTextBytes {
		return fmt.Errorf("%s exceeds the metadata bound", name)
	}
	return nil
}
