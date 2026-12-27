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

// Question reports a refusal that a person can lift by saying that the certificate is
// theirs: the host does hold its key.
func (r *Refusal) Question() bool {
	return strings.HasPrefix(r.Reason, transport.HeldKeyUnvouchedReason)
}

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
			return "", refuse("%s: it says that %s issued it", transport.HeldKeyUnvouchedReason, info.Issuer)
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
// writes and what has been put there, never from what the host announces or leaves out. A
// person's answer about exactly the certificate that is asked about changes the demand.
func ForTarget(ctx context.Context, st *store.Store, tenantID string, target store.DeploymentTarget, agentID string, names []string) (*transport.HeldKeyDemand, error) {
	demand, _, err := demanded(ctx, st, tenantID, target, agentID, names)
	if err != nil || demand == nil || target.ID == "" {
		return demand, err
	}
	answer, err := st.TargetCertificateAnswer(ctx, tenantID, target.ID)
	if err != nil || !sameDigest(answer.CertificateSHA256, demand.CertificateSHA256) {
		return demand, err
	}
	if answer.WordOnly {
		return nil, nil
	}
	demand.IssuerSignatureRequired = false
	return demand, nil
}

// demanded is what the destination asks for before anybody answered, with the settings
// paths of the files concerned.
func demanded(ctx context.Context, st *store.Store, tenantID string, target store.DeploymentTarget, agentID string, names []string) (*transport.HeldKeyDemand, []string, error) {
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
		return nil, nil, ErrUnreadableSettings
	}
	if config.OldKeyLost {
		return nil, nil, nil
	}
	// Files that trstctl wrote hold trstctl's certificate, not the one a scan found.
	if target.ID != "" {
		delivered, err := st.TargetDelivered(ctx, tenantID, target.ID)
		if err != nil || delivered {
			return nil, nil, err
		}
	}
	var paths []string
	for _, path := range []string{config.CertPath, config.CRTPath, config.PostfixCertPath, config.DovecotCertPath, config.BundlePath} {
		if path != "" {
			paths = append(paths, path)
		}
	}
	demand := config.Demand
	if demand == nil {
		var err error
		if demand, err = scanned(ctx, st, tenantID, agentID, paths, names); err != nil {
			return nil, nil, err
		}
		if demand != nil {
			if err := seenThere(ctx, st, tenantID, agentID, paths, config.VerifyAddress, demand); err != nil {
				return nil, nil, err
			}
		}
	}
	if demand != nil {
		demand.Organization, demand.Agent = tenantID, agentID
	}
	return demand, paths, nil
}

// Sighting is the certificate that stands where a destination is going to write, as the
// person who enrolls needs to see it.
type Sighting struct {
	Path              string
	CertificateSHA256 string
	Names             []string
	Issuer            string
	SelfSigned        bool
	// VouchedBy says what vouches for the authority that signed it, or is "" when no
	// known authority did.
	VouchedBy string
	// Unprovable says why the host cannot prove that it holds the key, or is "".
	Unprovable string
	// Host is the name of the agent whose scan saw the file.
	Host string
}

// NeedsWord reports whether only a person can say that this certificate is theirs: a proof
// of the key alone would be refused, or cannot be had.
func (s *Sighting) NeedsWord() bool { return s != nil && (s.VouchedBy == "" || s.Unprovable != "") }

// Look returns what the scan saw in the destination's files, or nil when a job for this
// destination asks no proof that depends on the issuer. It does not read earlier answers.
func Look(ctx context.Context, st *store.Store, tenantID string, platformDER []byte,
	target store.DeploymentTarget, agentID string, names []string) (*Sighting, error) {
	demand, paths, err := demanded(ctx, st, tenantID, target, agentID, names)
	if err != nil || demand == nil || !demand.IssuerSignatureRequired {
		return nil, err
	}
	agent, err := st.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return nil, err
	}
	seen := &Sighting{CertificateSHA256: demand.CertificateSHA256, Issuer: demand.Issuer, Host: agent.Name}
	if err := seen.describe(ctx, st, tenantID, platformDER, agent.Name, paths); err != nil {
		return nil, err
	}
	switch {
	case !relay.CanProveHeldKey(target.Type):
		seen.Unprovable = "a host cannot prove the key of a certificate for this service"
	case !AgentProves(agent):
		seen.Unprovable = "the agent " + agent.Name + " does not report that it can prove the key"
	}
	return seen, nil
}

// describe adds the file, the names and the issuer: from the certificate itself where the
// inventory has its bytes, and from the scan's report otherwise. A report carries no
// signature, so without the bytes a known authority of the issuer's name counts: the job
// still checks the signature itself.
func (s *Sighting) describe(ctx context.Context, st *store.Store, tenantID string, platformDER []byte, agentName string, paths []string) error {
	reports, err := st.AgentFileCertificates(ctx, tenantID, agentName, paths)
	if err != nil {
		return err
	}
	if len(paths) > 0 {
		s.Path = paths[0]
	}
	for _, report := range reports {
		if sameDigest(report.Fingerprint, s.CertificateSHA256) {
			s.Path = report.Path
			meta := readReport(report.Metadata)
			s.Names, s.Issuer = meta.names(), meta.Issuer
			s.SelfSigned = meta.Subject != "" && meta.Subject == meta.Issuer
			break
		}
	}
	der, err := inventoried(ctx, st, tenantID, s.CertificateSHA256)
	if err != nil {
		return err
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		info = certinfo.Info{Issuer: s.Issuer}
		der = nil
	} else {
		s.Issuer, s.Names = info.Issuer, info.DNSNames
		if len(s.Names) == 0 {
			s.Names = []string{commonName(info.Subject)}
		}
		s.SelfSigned = crypto.StandingUnder(der, [][]byte{der}) == crypto.IssuerSigned
	}
	authorities, err := Authorities(ctx, st, tenantID, info.Issuer, platformDER)
	if err != nil {
		return err
	}
	switch {
	case der != nil:
		if standing, reliedOn := signer(der, authorities); standing == crypto.IssuerSigned {
			s.VouchedBy = reliedOn
		}
	case !s.SelfSigned && len(authorities) > 0:
		s.VouchedBy = authorities[0].Source
	}
	return nil
}

// inventoried returns the bytes of a certificate that the inventory holds, or nil.
func inventoried(ctx context.Context, st *store.Store, tenantID, fingerprint string) ([]byte, error) {
	record, err := st.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if der, err := certinfo.LeafDER(record.CertificatePEM); err == nil {
		return der, nil
	}
	return record.CertificateDER, nil
}

// fileReport is what a scan says about one certificate file.
type fileReport struct {
	Subject string `json:"subject"`
	SPKI    string `json:"spki_sha256"`
	Issuer  string `json:"issuer"`
	SANs    string `json:"sans"`
	IsCA    string `json:"is_ca"`
}

// readReport reads a report. One that cannot be read still says that a certificate is there.
func readReport(metadata []byte) fileReport {
	var out fileReport
	_ = json.Unmarshal(metadata, &out)
	return out
}

func (r fileReport) names() []string {
	var out []string
	_ = json.Unmarshal([]byte(r.SANs), &out)
	return out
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
		meta := readReport(report.Metadata)
		reported := meta.names()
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
