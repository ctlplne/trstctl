// SPDX-License-Identifier: BUSL-1.1
package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
)

// KindEndpointInstallationCheck verifies an existing installation. It cannot
// deploy, reload, redeem a credential, sign a CSR or authorize a future key.
const KindEndpointInstallationCheck = "endpoint.installation_check"

// InstallationCheckIntent carries only the target fields needed to inspect
// this host. The review digest binds the operator's identity, certificate,
// issuer, owner and target snapshot without sending their records to the host.
type InstallationCheckIntent struct {
	CheckID         string           `json:"check_id"`
	ReviewSHA256    string           `json:"review_sha256"`
	RequiredAgentID string           `json:"required_agent_id"`
	TargetID        string           `json:"target_id"`
	TargetRevision  string           `json:"target_revision"`
	Connector       string           `json:"connector"`
	Files           HostTargetConfig `json:"files"`
	Address         string           `json:"address"`
	ServerName      string           `json:"server_name"`
	Fingerprint     string           `json:"fingerprint"`
	ChainDigest     string           `json:"chain_digest,omitempty"`
}

// BindHost selects the enrolled host and the exact listener from the same
// immutable target. Nothing from unrelated target configuration is forwarded.
func (c *InstallationCheckIntent) BindHost(name string, config json.RawMessage) error {
	agent, err := connector.TargetHostAgentID(config)
	if err != nil || agent == "" || !custody.TargetGeneratesKeyOnHost(name, config) {
		return errors.New("installation check requires an assigned host agent")
	}
	var target struct {
		HostTargetConfig
		Address    string `json:"verify_address"`
		ServerName string `json:"verify_server_name"`
	}
	if err := json.Unmarshal(config, &target); err != nil {
		return errors.New("installation check requires a file target and listener")
	}
	files, err := installationFiles(name, target.HostTargetConfig)
	if err != nil {
		return err
	}
	candidate := *c
	candidate.RequiredAgentID, candidate.Connector, candidate.Files = agent, name, files
	candidate.Address, candidate.ServerName = strings.TrimSpace(target.Address), strings.TrimSpace(target.ServerName)
	if !candidate.validListener() {
		return errors.New("installation check requires a verification address with a port and a server name")
	}
	*c = candidate
	return nil
}

func installationFiles(name string, target HostTargetConfig) (HostTargetConfig, error) {
	layout, err := hostPredecessorLayout(name, target)
	if err != nil {
		return HostTargetConfig{}, err
	}
	if layout.bundlePath != "" {
		return HostTargetConfig{CRTPath: layout.bundlePath}, nil
	}
	if layout.mirrorCertPath != "" {
		return HostTargetConfig{PostfixCertPath: layout.certPath, PostfixKeyPath: layout.keyPath, DovecotCertPath: layout.mirrorCertPath, DovecotKeyPath: layout.mirrorKeyPath}, nil
	}
	return HostTargetConfig{CertPath: layout.certPath, KeyPath: layout.keyPath}, nil
}

func (c InstallationCheckIntent) validListener() bool {
	host, port, err := net.SplitHostPort(c.Address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && host != "" && portErr == nil && n != 0 && c.ServerName != "" &&
		!strings.ContainsAny(c.Address+c.ServerName, " \t\r\n\x00") && !strings.Contains(c.ServerName, "*")
}

// Validate rejects an incomplete or ambiguous installation request.
func (c InstallationCheckIntent) Validate() error {
	for _, id := range []string{c.CheckID, c.TargetID, c.RequiredAgentID} {
		u, err := uuid.Parse(id)
		if err != nil || u == uuid.Nil || id != u.String() {
			return errors.New("installation check requires an exact check, target and agent")
		}
	}
	files, err := installationFiles(c.Connector, c.Files)
	if err != nil || files != c.Files || !c.validListener() || strings.TrimSpace(c.TargetRevision) == "" || strings.ContainsAny(c.TargetRevision, "\r\n") {
		return errors.New("installation check requires a reviewed target revision, file layout and listener")
	}
	if !installationDigest(c.Fingerprint) || !installationDigest(c.ReviewSHA256) || (c.ChainDigest != "" && !installationDigest(c.ChainDigest)) {
		return errors.New("installation check requires exact certificate and review digests")
	}
	return nil
}

func installationDigest(d string) bool {
	return len(d) == 64 && sha256Hex(d) && strings.ToLower(d) == d
}

// RequestDigest commits to the exact job, including the file names, without
// echoing the filesystem layout in a receipt.
func (c InstallationCheckIntent) RequestDigest() string {
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return crypto.SHA256Hex(raw)
}

// InstallationCheckReport records the host's observation, never a delivery.
type InstallationCheckReport struct {
	RequestSHA256 string                      `json:"request_sha256"`
	Probes        []transport.ProbeTranscript `json:"probes"`
}

// Digest binds the signed observation to its complete request.
func (r InstallationCheckReport) Digest() string {
	prefix := []byte("trstctl-installation-check/v1\n" + r.RequestSHA256 + "\n")
	for _, probe := range r.Probes {
		prefix = append(prefix, probe.Canonical()...)
	}
	return transport.SweepDigest(prefix)
}

// ValidateInstallationCheckReport is shared with the receiver. A soft chain
// warning cannot prove this listener serves the same chain as the files.
func ValidateInstallationCheckReport(c InstallationCheckIntent, r InstallationCheckReport, digest string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(r.RequestSHA256) != 64 || r.RequestSHA256 != c.RequestDigest() || r.Digest() != digest {
		return errors.New("installation evidence belongs to another request")
	}
	if len(r.Probes) != requiredHostHandshakes(c.Connector) {
		return errors.New("installation evidence lacks consecutive observations")
	}
	for _, p := range r.Probes {
		if err := c.validateProbe(p); err != nil {
			return err
		}
		first := r.Probes[0]
		if p.ObservedSANDigest != first.ObservedSANDigest || p.ObservedChainDigest != first.ObservedChainDigest ||
			p.NotBeforeUnix != first.NotBeforeUnix || p.NotAfterUnix != first.NotAfterUnix {
			return errors.New("installation observations disagree about the served chain")
		}
	}
	return nil
}

func (c InstallationCheckIntent) validateProbe(p transport.ProbeTranscript) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Vantage != transport.VantageLocal || p.Address != c.Address || p.ServerName != c.ServerName || !p.Reached || p.Error != "" || p.Mismatch != certinfo.MismatchNone ||
		p.ObservedFingerprint != c.Fingerprint || p.ExpectedFingerprint != c.Fingerprint ||
		p.ObservedAtUnix <= 0 || p.ObservedAtUnix < p.NotBeforeUnix || p.ObservedAtUnix >= p.NotAfterUnix || p.HandshakeMillis < 0 || p.ChainBytes <= 0 {
		return errors.New("installation evidence does not prove a valid leaf on the reviewed listener")
	}
	if p.ExpectedSANDigest != p.ObservedSANDigest || p.ExpectedChainDigest != p.ObservedChainDigest ||
		(p.ExpectedSANDigest != "" && (!installationDigest(p.ExpectedSANDigest) || !p.CheckedSANs)) ||
		(p.ExpectedChainDigest != "" && (!installationDigest(p.ExpectedChainDigest) || !p.CheckedChain)) ||
		(c.ChainDigest != "" && p.ObservedChainDigest != c.ChainDigest) {
		return errors.New("installation evidence does not prove the expected names and issuer chain")
	}
	return nil
}

const (
	installationInvalid    = "The installation check has no valid target and review. Review the destination again."
	installationUnreadable = "The host cannot read the configured files. Check the file paths and the host profile."
	installationMismatch   = "The installed key, certificate or chain failed the host checks. Check the requested fingerprint, server name and host policy."
	installationNotServing = "The listener did not serve the reviewed certificate and chain. Check the address, server name and loaded certificate."
)

func runInstallationCheck(ctx context.Context, ch Channel, profile connector.LocalOpsConfig, job Job) bool {
	var intent InstallationCheckIntent
	decoder := json.NewDecoder(bytes.NewReader(job.Payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&intent) != nil || decoder.Decode(new(any)) != io.EOF || intent.Validate() != nil {
		report(ctx, ch, job, OutcomeFailed, installationInvalid)
		return false
	}
	result, failure := observeInstallation(ctx, profile, intent)
	if ctx.Err() != nil {
		return false
	}
	if failure != "" {
		report(ctx, ch, job, OutcomeFailed, failure)
		return false
	}
	raw, err := json.Marshal(result)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, installationInvalid)
		return false
	}
	reportWithEvidence(ctx, ch, job, OutcomeExecuted, string(raw), result.Digest())
	return true
}

func observeInstallation(ctx context.Context, profile connector.LocalOpsConfig, c InstallationCheckIntent) (InstallationCheckReport, string) {
	var empty InstallationCheckReport
	public, failure := checkedInstallationFiles(profile, c)
	if failure != "" {
		return empty, failure
	}
	tr, err := verifyInstalledHostChain(ctx, profile, DeployIntent{Connector: c.Connector, VerifyAddress: c.Address, VerifyServerName: c.ServerName}, public)
	if err != nil {
		return empty, installationNotServing
	}
	result := InstallationCheckReport{RequestSHA256: c.RequestDigest(), Probes: tr}
	if ValidateInstallationCheckReport(c, result, result.Digest()) != nil {
		return empty, installationNotServing
	}
	return result, ""
}

// Release both key buffers before making the network call.
func checkedInstallationFiles(profile connector.LocalOpsConfig, c InstallationCheckIntent) ([]byte, string) {
	cert, key, err := readInstalledHostPredecessor(profile, c.Connector, c.Files)
	if err != nil {
		return nil, installationUnreadable
	}
	defer secret.Wipe(cert)
	defer secret.Wipe(key)
	pair, err := installedPredecessor(profile, c.Connector, c.Fingerprint, cert, key)
	if err != nil {
		return nil, installationMismatch
	}
	defer pair.wipe()
	if certinfo.VerifyHostname(pair.leafPEM, c.ServerName) != nil {
		return nil, installationMismatch
	}
	return bytes.Clone(pair.certPEM), ""
}

// InstallationFailureCode keeps untrusted host detail out of the installation record.
func InstallationFailureCode(detail string) string {
	switch detail {
	case installationInvalid:
		return "invalid_request"
	case installationUnreadable:
		return "unreadable_files"
	case installationMismatch:
		return "material_mismatch"
	case installationNotServing:
		return "listener_mismatch"
	default:
		return "host_refused"
	}
}
