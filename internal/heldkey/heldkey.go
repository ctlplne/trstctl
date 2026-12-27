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

// What vouches for an authority certificate that this installation runs itself.
const (
	IssuerFromPlatform  = "platform_ca"
	IssuerFromHierarchy = "certificate_authority"
)

// Authority is one certificate of an issuer and what vouches for it.
type Authority struct {
	DER    []byte
	Source string
}

// SourceInWords says for a person what vouches for an authority certificate.
func SourceInWords(source string) string {
	switch source {
	case IssuerFromPlatform:
		return "this installation's own issuing CA"
	case IssuerFromHierarchy:
		return "one of your certificate authorities"
	case store.IssuerFromImport:
		return "an authority certificate that a person imported"
	case store.IssuerFromSubordinate:
		return "a subordinate authority that this installation signed"
	case store.IssuerFromExternalChain:
		return "the certificate that your external CA returned as its issuer"
	}
	return source
}

// Authorities returns the certificates of one issuer name that somebody vouches for: the
// installation's own authorities, what a person imported and what a connected external CA
// named as its issuer. A certificate that only a host or a scan reported is not among them.
// platformDER is the built-in issuing CA.
func Authorities(ctx context.Context, st *store.Store, tenantID, issuer string, platformDER []byte) ([]Authority, error) {
	var candidates []store.VouchedCertificate
	if len(platformDER) > 0 {
		candidates = append(candidates, store.VouchedCertificate{Raw: platformDER, Source: IssuerFromPlatform})
	}
	own, err := st.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, authority := range own {
		candidates = append(candidates, store.VouchedCertificate{Raw: []byte(authority.CertificatePEM), Source: IssuerFromHierarchy})
	}
	recorded, err := st.VouchedIssuerCertificates(ctx, tenantID, issuer)
	if err != nil {
		return nil, err
	}
	var out []Authority
	for _, candidate := range append(candidates, recorded...) {
		for _, der := range certificatesIn(candidate.Raw) {
			if info, err := certinfo.Inspect(der); err == nil && info.IsCA && info.Subject == issuer {
				out = append(out, Authority{DER: der, Source: candidate.Source})
			}
		}
	}
	return out, nil
}

// certificatesIn returns each certificate of a DER certificate or a PEM chain.
func certificatesIn(raw []byte) [][]byte {
	if chain, err := certinfo.CertificateChainDER(raw); err == nil {
		return chain
	}
	if der, err := certinfo.LeafDER(raw); err == nil {
		return [][]byte{der}
	}
	return nil
}

// signer says what vouches for the authority that signed certDER, and how the
// certificate stands under all of them.
func signer(certDER []byte, authorities []Authority) (crypto.IssuerStanding, string) {
	all := make([][]byte, 0, len(authorities))
	for _, authority := range authorities {
		if crypto.StandingUnder(certDER, [][]byte{authority.DER}) == crypto.IssuerSigned {
			return crypto.IssuerSigned, authority.Source
		}
		all = append(all, authority.DER)
	}
	return crypto.StandingUnder(certDER, all), ""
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
// of its issuer disowns it. It returns what vouched for the authority certificate that
// signed the old certificate, or "" when none was needed and none is known. A *Refusal
// says why not; any other error is a failed read.
func Check(ctx context.Context, st *store.Store, tenantID string, platformDER []byte,
	demand transport.HeldKeyDemand, proof *transport.HeldKeyProof, req Request) (string, error) {
	if proof == nil {
		return "", refuse("it sent no proof that it holds the key")
	}
	if len(proof.CertificateDER) > crypto.MaxHeldKeyCertificateBytes {
		return "", refuse("the certificate it sent is too large")
	}
	info, err := certinfo.Inspect(proof.CertificateDER)
	if err != nil {
		return "", refuse("the certificate it sent cannot be read")
	}
	if !sameDigest(info.SHA256Fingerprint, demand.CertificateSHA256) ||
		demand.SPKISHA256 != "" && !sameDigest(info.SPKISHA256, demand.SPKISHA256) {
		return "", refuse("it sent another certificate than the one it reported")
	}
	statement := transport.HeldKeyStatement(demand, req.JobID, req.Attempt, req.CSRDER)
	if err := crypto.VerifyHeldKeyProof(proof.CertificateDER, statement, proof.Signature); err != nil {
		return "", refuse("it does not hold the key of the certificate that it reported")
	}
	if demand.Issuer != "" && info.Issuer != demand.Issuer {
		return "", refuse("the certificate it holds has another issuer than the one it reported")
	}
	if name, ok := covers(info, req.DNSNames, req.IPAddresses); !ok {
		return "", refuse("the certificate it holds does not name %s", name)
	}
	authorities, err := Authorities(ctx, st, tenantID, info.Issuer, platformDER)
	if err != nil {
		return "", err
	}
	standing, reliedOn := signer(proof.CertificateDER, authorities)
	switch standing {
	case crypto.IssuerForged:
		return "", refuse("the certificate it reported was not signed by %s, although it says so", info.Issuer)
	case crypto.IssuerUnknown:
		if demand.IssuerSignatureRequired {
			return "", refuse("no known certificate of %s signed the certificate it reported", info.Issuer)
		}
	}
	return reliedOn, nil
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
// are the DNS names the job may certify. Whether to ask follows from where the destination
// writes and what has been put there, never from what the host announces or leaves out.
func ForTarget(ctx context.Context, st *store.Store, tenantID string, target store.DeploymentTarget, agentID string, names []string) (*transport.HeldKeyDemand, error) {
	var config struct {
		Demand          *transport.HeldKeyDemand `json:"possession_proof"`
		OldKeyLost      bool                     `json:"old_key_lost"`
		CertPath        string                   `json:"cert_path"`
		CRTPath         string                   `json:"crt_path"`
		PostfixCertPath string                   `json:"postfix_cert_path"`
		DovecotCertPath string                   `json:"dovecot_cert_path"`
		BundlePath      string                   `json:"bundle_path"`
		VerifyAddress   string                   `json:"verify_address"`
	}
	if len(target.Config) > 0 && json.Unmarshal(target.Config, &config) != nil {
		return nil, ErrUnreadableSettings
	}
	if config.OldKeyLost {
		return nil, nil
	}
	// Files that trstctl wrote hold trstctl's certificate, not the one a scan found.
	if target.ID != "" {
		delivered, err := st.TargetDelivered(ctx, tenantID, target.ID)
		if err != nil || delivered {
			return nil, err
		}
	}
	demand := config.Demand
	if demand == nil {
		var paths []string
		for _, path := range []string{config.CertPath, config.CRTPath, config.PostfixCertPath, config.DovecotCertPath, config.BundlePath} {
			if path != "" {
				paths = append(paths, path)
			}
		}
		var err error
		if demand, err = scanned(ctx, st, tenantID, agentID, paths, names); err != nil {
			return nil, err
		}
		if demand != nil {
			if err := seenThere(ctx, st, tenantID, agentID, paths, config.VerifyAddress, demand); err != nil {
				return nil, err
			}
		}
	}
	if demand != nil {
		demand.Organization, demand.Agent = tenantID, agentID
	}
	return demand, nil
}

// Unprovable says why the host cannot give the proof that a job for this destination
// would ask for, or "" when it asks for none or the host can give it.
func Unprovable(ctx context.Context, st *store.Store, tenantID string, target store.DeploymentTarget, agentID string, names []string) (string, error) {
	demand, err := ForTarget(ctx, st, tenantID, target, agentID, names)
	if err != nil || demand == nil {
		return "", err
	}
	agent, err := st.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return "", err
	}
	switch {
	case !relay.CanProveHeldKey(target.Type):
		return "a host cannot prove the key of a certificate for this service", nil
	case !AgentProves(agent):
		return "the agent " + agent.Name + " does not report that it can prove the key; upgrade it", nil
	}
	return "", nil
}

// scanned is the demand for a destination that writes to a file in which the host's own
// scan reported a certificate. The report of the file decides only that a proof is asked
// for and of which certificate: a host that reports other names, or none, is asked all the
// same. Among several the one for a name being issued is meant, then any end certificate.
// The report is the host's own word, so the certificate has to be one that an authority
// somebody vouches for has signed: a host cannot answer with one that it made itself.
func scanned(ctx context.Context, st *store.Store, tenantID, agentID string, paths, names []string) (*transport.HeldKeyDemand, error) {
	if len(paths) == 0 || agentID == "" {
		return nil, nil
	}
	agent, err := st.GetAgent(ctx, tenantID, agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // an agent nobody has heard from has reported nothing
	}
	if err != nil {
		return nil, err
	}
	reports, err := st.AgentFileCertificates(ctx, tenantID, agent.Name, paths)
	if err != nil {
		return nil, err
	}
	var demand *transport.HeldKeyDemand
	best := 0
	for _, report := range reports {
		var meta struct {
			SPKI   string `json:"spki_sha256"`
			Issuer string `json:"issuer"`
			SANs   string `json:"sans"`
			IsCA   string `json:"is_ca"`
		}
		// A report that cannot be read still says that a certificate is there.
		_ = json.Unmarshal(report.Metadata, &meta)
		var reported []string
		_ = json.Unmarshal([]byte(meta.SANs), &reported)
		rank := 1
		if meta.IsCA != "true" {
			rank = 2
			if slices.ContainsFunc(names, func(name string) bool {
				return slices.ContainsFunc(reported, func(have string) bool { return strings.EqualFold(name, have) })
			}) {
				rank = 3
			}
		}
		if rank > best {
			best = rank
			demand = &transport.HeldKeyDemand{CertificateSHA256: report.Fingerprint, SPKISHA256: meta.SPKI, Issuer: meta.Issuer,
				IssuerSignatureRequired: true}
		}
	}
	return demand, nil
}

// seenThere asks for a certificate that was seen at the destination by somebody
// else than the host, where there is one, instead of the one the host names.
func seenThere(ctx context.Context, st *store.Store, tenantID, agentID string, paths []string, address string,
	demand *transport.HeldKeyDemand) error {
	seen, err := st.CertificatesSeenAtDestination(ctx, tenantID, agentID, paths, address)
	if err != nil || len(seen) == 0 || slices.Contains(seen, demand.CertificateSHA256) {
		return err
	}
	*demand = transport.HeldKeyDemand{CertificateSHA256: seen[0], IssuerSignatureRequired: true}
	return nil
}
