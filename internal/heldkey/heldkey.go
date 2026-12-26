// SPDX-License-Identifier: BUSL-1.1

// Package heldkey decides when a host has to prove that it holds the key of a certificate
// it reported, and checks the proof. A certificate is public: an agent that reports one has
// proven nothing, and a new certificate for its names would let that host act as them.
package heldkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// The settings of a destination that concern the proof. ConfigDemand is written by a move
// or worked out from the scans. ConfigOldKeyLost is a person's word that the host is to get
// a certificate although the old key is gone: a new site, not a takeover.
const (
	ConfigDemand     = "possession_proof"
	ConfigOldKeyLost = "old_key_lost"
)

// AgentProves reports whether an agent says that it installs certificates on its host and
// can prove the key of the one it replaces.
func AgentProves(agent store.Agent) bool {
	var report transport.ExecutorReport
	if agent.OffboardedAt != nil || !slices.Contains(agent.Roles, "host") || json.Unmarshal(agent.Executors, &report) != nil {
		return false
	}
	ships := func(kind string) bool {
		return slices.ContainsFunc(report.Kinds, func(k transport.ExecutorKind) bool { return k.Kind == kind && len(k.MissingFlags) == 0 })
	}
	return ships(relay.KindEndpointRenew) && ships(transport.ExecutorKindHeldKeyProof)
}

// Authorities returns the certificates trstctl knows for one issuer name, from a source a
// scanned host cannot write: its own authorities and the certificates it read or a person
// imported. platformDER is the built-in issuing CA.
func Authorities(ctx context.Context, st *store.Store, tenantID, issuer string, platformDER []byte) ([][]byte, error) {
	var raw [][]byte
	if len(platformDER) > 0 {
		raw = append(raw, platformDER)
	}
	own, err := st.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, authority := range own {
		raw = append(raw, []byte(authority.CertificatePEM))
	}
	recorded, err := st.CertificatesNamed(ctx, tenantID, issuer)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, candidate := range append(raw, recorded...) {
		der, err := certinfo.LeafDER(candidate)
		if err != nil {
			continue
		}
		if info, err := certinfo.Inspect(der); err == nil && info.IsCA && info.Subject == issuer {
			out = append(out, der)
		}
	}
	return out, nil
}

// Request is the signing request a proof has to answer.
type Request struct {
	JobID   int64
	Attempt int
	CSRDER  []byte
	// DNSNames and IPAddresses are what the job may certify.
	DNSNames    []string
	IPAddresses []string
}

// Refusal is why a proof is not accepted, in words for the person who reads the alert.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

func refuse(format string, args ...any) error { return &Refusal{fmt.Sprintf(format, args...)} }

// Check accepts a proof only when the certificate is the one the job names, its key signed
// this very request, it names everything the job would certify, and no known certificate
// of its issuer disowns it. A *Refusal says why not; any other error is a failed read.
func Check(ctx context.Context, st *store.Store, tenantID string, platformDER []byte,
	demand transport.HeldKeyDemand, proof *transport.HeldKeyProof, req Request) error {
	if proof == nil {
		return refuse("it sent no proof that it holds the key")
	}
	if len(proof.CertificateDER) > crypto.MaxHeldKeyCertificateBytes {
		return refuse("the certificate it sent is too large")
	}
	info, err := certinfo.Inspect(proof.CertificateDER)
	if err != nil {
		return refuse("the certificate it sent cannot be read")
	}
	if !sameDigest(info.SHA256Fingerprint, demand.CertificateSHA256) ||
		demand.SPKISHA256 != "" && !sameDigest(info.SPKISHA256, demand.SPKISHA256) {
		return refuse("it sent another certificate than the one it reported")
	}
	statement := transport.HeldKeyStatement(demand, req.JobID, req.Attempt, req.CSRDER)
	if err := crypto.VerifyHeldKeyProof(proof.CertificateDER, statement, proof.Signature); err != nil {
		return refuse("it does not hold the key of the certificate that it reported")
	}
	if demand.Issuer != "" && info.Issuer != demand.Issuer {
		return refuse("the certificate it holds has another issuer than the one it reported")
	}
	if name, ok := covers(info, req.DNSNames, req.IPAddresses); !ok {
		return refuse("the certificate it holds does not name %s", name)
	}
	authorities, err := Authorities(ctx, st, tenantID, info.Issuer, platformDER)
	if err != nil {
		return err
	}
	switch crypto.StandingUnder(proof.CertificateDER, authorities) {
	case crypto.IssuerForged:
		return refuse("the certificate it reported was not signed by %s, although it says so", info.Issuer)
	case crypto.IssuerUnknown:
		if demand.IssuerSignatureRequired {
			return refuse("no known certificate of %s signed the certificate it reported", info.Issuer)
		}
	}
	return nil
}

// covers reports the first requested name that the certificate does not carry.
func covers(info certinfo.Info, dnsNames, ipAddresses []string) (string, bool) {
	held := map[string]bool{}
	for _, name := range info.DNSNames {
		held[strings.ToLower(name)] = true
	}
	if len(info.DNSNames) == 0 && len(info.IPAddresses) == 0 {
		held[strings.ToLower(commonName(info.Subject))] = true
	}
	for _, name := range dnsNames {
		if !held[strings.ToLower(strings.TrimSpace(name))] {
			return name, false
		}
	}
	for _, address := range ipAddresses {
		want := net.ParseIP(address)
		if !slices.ContainsFunc(info.IPAddresses, func(have string) bool { return want != nil && want.Equal(net.ParseIP(have)) }) {
			return address, false
		}
	}
	return "", true
}

func commonName(subject string) string {
	for _, part := range strings.Split(subject, ",") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(part), "CN="); ok {
			return name
		}
	}
	return ""
}

func sameDigest(a, b string) bool {
	normal := func(v string) string {
		return strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "sha256:"), ":", "")
	}
	return len(normal(a)) == 64 && normal(a) == normal(b)
}

// ErrUnreadableSettings is a destination whose settings cannot be read. Nothing is queued
// for it: a demand that cannot be read must not become no demand.
var ErrUnreadableSettings = errors.New("heldkey: the destination settings cannot be read")

// ForTarget returns what a job for this destination asks the host to prove, or nil. names
// are the DNS names the job may certify.
func ForTarget(ctx context.Context, st *store.Store, tenantID string, target store.DeploymentTarget, agentID string, names []string) (*transport.HeldKeyDemand, error) {
	var config struct {
		Demand          *transport.HeldKeyDemand `json:"possession_proof"`
		OldKeyLost      bool                     `json:"old_key_lost"`
		CertPath        string                   `json:"cert_path"`
		CRTPath         string                   `json:"crt_path"`
		PostfixCertPath string                   `json:"postfix_cert_path"`
	}
	if len(target.Config) > 0 && json.Unmarshal(target.Config, &config) != nil {
		return nil, ErrUnreadableSettings
	}
	// Files that trstctl wrote hold trstctl's certificate, not the one a scan found.
	delivered, err := st.TargetDelivered(ctx, tenantID, target.ID)
	if err != nil || delivered || config.OldKeyLost {
		return nil, err
	}
	demand := config.Demand
	if demand == nil {
		if !relay.CanProveHeldKey(target.Type) {
			return nil, nil
		}
		demand, err = scanned(ctx, st, tenantID, agentID, firstPath(config.CertPath, config.CRTPath, config.PostfixCertPath), names)
		if err != nil {
			return nil, err
		}
	}
	if demand != nil {
		demand.Organization, demand.Agent = tenantID, agentID
	}
	return demand, nil
}

func firstPath(paths ...string) string {
	for _, path := range paths {
		if path != "" {
			return path
		}
	}
	return ""
}

// scanned is the demand for a destination a person pointed at a certificate file that the
// host's own scan reported: the certificate there for one of the names being issued. A file
// that holds another name's certificate is the person's choice to overwrite, and the host's
// report had no part in it. An agent that cannot prove is not asked.
func scanned(ctx context.Context, st *store.Store, tenantID, agentID, path string, names []string) (*transport.HeldKeyDemand, error) {
	if path == "" || agentID == "" {
		return nil, nil
	}
	agent, err := st.GetAgent(ctx, tenantID, agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // an agent nobody has heard from can prove nothing
	}
	if err != nil {
		return nil, err
	}
	if !AgentProves(agent) {
		return nil, nil
	}
	findings, err := st.ListDiscoveryFindingsFiltered(ctx, tenantID, store.DiscoveryFindingFilter{
		Kind: "x509_certificate", Ref: path, State: "open"}, store.ZeroUUID, 100)
	if err != nil {
		return nil, err
	}
	// The newest report of the file speaks for what it holds now.
	slices.SortStableFunc(findings, func(a, b store.DiscoveryFinding) int { return b.LastSeenAt.Compare(a.LastSeenAt) })
	for _, finding := range findings {
		source, err := st.GetDiscoverySource(ctx, tenantID, finding.SourceID)
		if err != nil {
			return nil, err
		}
		var from struct {
			Agent      string `json:"agent"`
			SourceKind string `json:"source_kind"`
		}
		if source.Kind != "agent" || json.Unmarshal(source.Config, &from) != nil || from.Agent != agent.Name || from.SourceKind != "filesystem" {
			continue
		}
		var meta struct {
			SPKI   string `json:"spki_sha256"`
			Issuer string `json:"issuer"`
			SANs   string `json:"sans"`
			IsCA   string `json:"is_ca"`
		}
		if json.Unmarshal(finding.Metadata, &meta) != nil || meta.IsCA == "true" {
			continue
		}
		var reported []string
		_ = json.Unmarshal([]byte(meta.SANs), &reported)
		if slices.ContainsFunc(names, func(name string) bool {
			return slices.ContainsFunc(reported, func(have string) bool { return strings.EqualFold(name, have) })
		}) {
			return &transport.HeldKeyDemand{CertificateSHA256: finding.Fingerprint, SPKISHA256: meta.SPKI, Issuer: meta.Issuer}, nil
		}
	}
	return nil, nil
}
