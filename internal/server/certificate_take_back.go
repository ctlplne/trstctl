// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A restore from a backup loses every certificate signed after the backup. They stay valid,
// but no list can name them and the responder does not know them. The operator supplies the
// certificates, or a signed audit export from before the loss, and each one that a CA of
// this installation signed gets its inventory row and its place in that CA's ledger again.
// It can then be revoked like any other.

var takeBackNamespace = uuid.MustParse("b8f0a3d5-7a1e-4c37-9a1b-4a6f2e9c1d58")

// Why a certificate is the organization's own.
const (
	proofOwnCA            = "ca_of_organization"
	proofAuditExport      = "audit_export"
	proofCARecord         = "ca_record"
	proofDNSNames         = "dns_names"
	proofOnlyOrganization = "only_organization"
)

// takeBackCandidate is one certificate that a request brought.
type takeBackCandidate struct {
	der []byte
	// issuedByExport: a signed export of this organization records that the organization
	// was given this certificate, not only that it saw it.
	issuedByExport bool
}

// signingCA is a CA of this installation that can have signed a leaf.
type signingCA struct {
	id      string
	der     []byte
	builtIn bool
}

// TakeBackCertificates answers for every certificate of the request. Repeating it changes
// nothing: a certificate that is back is already in the inventory.
func (s *Server) TakeBackCertificates(ctx context.Context, tenantID string, req api.CertificateTakeBackRequest) (api.CertificateTakeBackResult, error) {
	if s.log == nil || s.store == nil {
		return api.CertificateTakeBackResult{}, errors.New("server: taking certificates back requires the event log and store")
	}
	candidates, err := s.takeBackCandidates(tenantID, req)
	if err != nil {
		return api.CertificateTakeBackResult{}, err
	}
	issuers, err := s.takeBackIssuers(ctx, tenantID)
	if err != nil {
		return api.CertificateTakeBackResult{}, err
	}
	organizations, err := s.store.TenantCountUpToTwo(ctx)
	if err != nil {
		return api.CertificateTakeBackResult{}, err
	}
	out := api.CertificateTakeBackResult{Items: make([]api.CertificateTakeBackItem, 0, len(candidates))}
	for _, candidate := range candidates {
		item, err := s.takeBackOne(ctx, tenantID, candidate, issuers, organizations > 1)
		if err != nil {
			return api.CertificateTakeBackResult{}, err
		}
		switch item.Outcome {
		case api.TakenBack:
			out.TakenBack++
		case api.TakeBackAlreadyKnown:
			out.AlreadyKnown++
		default:
			out.Refused++
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// takeBackCandidates reads the certificates of the request, each once.
func (s *Server) takeBackCandidates(tenantID string, req api.CertificateTakeBackRequest) ([]takeBackCandidate, error) {
	var out []takeBackCandidate
	seen := map[string]int{}
	add := func(der []byte, issued bool) {
		// A chain file and an export also hold CA certificates, which are no lost leaves.
		if info, err := certinfo.Inspect(der); err == nil && info.IsCA {
			return
		}
		digest := crypto.SHA256Hex(der)
		if at, ok := seen[digest]; ok {
			out[at].issuedByExport = out[at].issuedByExport || issued
			return
		}
		seen[digest] = len(out)
		out = append(out, takeBackCandidate{der: der, issuedByExport: issued})
	}
	for rest := []byte(req.CertificatesPEM); len(bytes.TrimSpace(rest)) != 0; {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: certificates_pem holds something that is not a PEM certificate; give certificates only, never a key", api.ErrTakeBackInput)
		}
		add(block.Bytes, false)
		rest = next
	}
	for n, export := range req.AuditExports {
		bundle, err := s.verifiedAuditExport(export)
		if err != nil {
			return nil, fmt.Errorf("%w: audit export %d: %v", api.ErrTakeBackInput, n+1, err)
		}
		if bundle.TenantID != tenantID {
			return nil, fmt.Errorf("%w: audit export %d belongs to another organization", api.ErrTakeBackInput, n+1)
		}
		for _, record := range bundle.Records {
			if record.TenantID != tenantID {
				return nil, fmt.Errorf("%w: audit export %d holds a record of another organization", api.ErrTakeBackInput, n+1)
			}
			issued := recordsAnIssuance(record)
			for _, der := range certificatesInRecord(record.Data) {
				add(der, issued)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: the request holds no certificate that a CA issued to someone; send PEM certificates, or a signed audit export that records them (CA certificates are left out)", api.ErrTakeBackInput)
	}
	if len(out) > api.MaxTakeBackCertificates {
		return nil, fmt.Errorf("%w: %d certificates in one request; send at most %d, for example one export part at a time",
			api.ErrTakeBackInput, len(out), api.MaxTakeBackCertificates)
	}
	return out, nil
}

// verifiedAuditExport reads a saved export, the whole file or the signed bundle alone, and
// checks it with this installation's audit keys.
func (s *Server) verifiedAuditExport(export string) (audit.Bundle, error) {
	if s.audit == nil || s.audit.VerificationKeys() == nil {
		return audit.Bundle{}, errors.New("this control plane has no audit keys to check it with")
	}
	signed := strings.TrimSpace(export)
	if strings.HasPrefix(signed, "{") {
		var saved struct {
			Bundle string `json:"bundle"`
		}
		if err := json.Unmarshal([]byte(signed), &saved); err != nil || saved.Bundle == "" {
			return audit.Bundle{}, errors.New("it is not a signed export; export the audit log in the signed format (jws)")
		}
		signed = saved.Bundle
	}
	bundle, err := audit.VerifyBundle(signed, s.audit.VerificationKeys())
	if err != nil {
		return audit.Bundle{}, fmt.Errorf("its signature or record chain does not verify with this installation's audit keys: %v", err)
	}
	return bundle, nil
}

// recordsAnIssuance holds for a record by which trstctl gave the organization a certificate.
// A record of a certificate that was only seen (a scan, an import, one found on a host)
// says nothing about whose it is.
func recordsAnIssuance(record audit.Record) bool {
	switch record.Type {
	case projections.EventCAIssuedCertificate, projections.EventCAEndEntityIssued,
		projections.EventCACertificateInventoryRecovered, projections.EventCACertificateTakenBack:
		return true
	case projections.EventCertificateRecorded:
		var recorded projections.CertificateRecorded
		if json.Unmarshal(record.Data, &recorded) != nil || recorded.ObservationOnly {
			return false
		}
		return recorded.Source == "issued" || strings.HasPrefix(recorded.Source, "protocol:") ||
			recorded.IssuanceIdempotencyKey != "" && !strings.HasPrefix(recorded.IssuanceIdempotencyKey, "host-adopted:")
	default:
		return false
	}
}

// certificatesInRecord returns the certificates that a record holds, as DER.
func certificatesInRecord(data json.RawMessage) [][]byte {
	var fields struct {
		PEM json.RawMessage `json:"certificate_pem"`
		DER []byte          `json:"certificate_der"`
	}
	if json.Unmarshal(data, &fields) != nil {
		return nil
	}
	if len(fields.DER) != 0 {
		return [][]byte{fields.DER}
	}
	// Some records keep the PEM as text, others as bytes (base64).
	var text string
	var raw []byte
	if json.Unmarshal(fields.PEM, &text) != nil || !strings.HasPrefix(text, "-----BEGIN") {
		if json.Unmarshal(fields.PEM, &raw) != nil {
			return nil
		}
	} else {
		raw = []byte(text)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	return [][]byte{block.Bytes}
}

// takeBackIssuers lists the issuing CA of the installation, with every certificate it has
// had, and the organization's managed CAs, current and earlier.
func (s *Server) takeBackIssuers(ctx context.Context, tenantID string) ([]signingCA, error) {
	var out []signingCA
	if len(s.caCertDER) != 0 {
		out = append(out, signingCA{id: IssuingCAID(), der: s.caCertDER, builtIn: true})
		earlier, err := s.store.OwnCACertificates(ctx, issuingCAHandle)
		if err != nil {
			return nil, err
		}
		for _, certificate := range earlier {
			out = append(out, signingCA{id: IssuingCAID(), der: certificate.DER, builtIn: true})
		}
	}
	authorities, err := s.store.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, authority := range authorities {
		der, err := certinfo.LeafDER([]byte(authority.CertificatePEM))
		if err != nil || len(der) == 0 {
			continue
		}
		out = append(out, signingCA{id: authority.ID, der: bytes.Clone(der)})
	}
	return out, nil
}

func (s *Server) takeBackOne(ctx context.Context, tenantID string, candidate takeBackCandidate, issuers []signingCA, shared bool) (api.CertificateTakeBackItem, error) {
	item := api.CertificateTakeBackItem{Outcome: api.TakeBackRefused, SANs: []string{}, Fingerprint: crypto.SHA256Hex(candidate.der)}
	info, err := certinfo.Inspect(candidate.der)
	if err != nil {
		item.Detail = "it cannot be read as a certificate"
		return item, nil
	}
	notAfter := info.NotAfter
	item.Subject, item.Serial, item.NotAfter = info.Subject, info.SerialNumber, &notAfter
	item.SANs = append(item.SANs, info.Names()...)
	if slices.Contains(info.ExtKeyUsages, "OCSPSigning") {
		item.Detail = "it is a CA's own OCSP responder certificate, which trstctl renews by itself"
		return item, nil
	}
	signer := slices.IndexFunc(issuers, func(ca signingCA) bool {
		return crypto.VerifyLeafSignedByCA(candidate.der, ca.der) == nil
	})
	if signer < 0 {
		item.Detail = "no CA of this installation that this organization uses signed it; revoke it at its own CA"
		return item, nil
	}
	ca := issuers[signer]
	item.CAID = ca.id

	known, err := s.store.GetCertificateByFingerprint(ctx, tenantID, item.Fingerprint)
	if err != nil && !store.IsNotFound(err) {
		return item, err
	}
	_, recorded, err := s.store.LookupIssuedCert(ctx, tenantID, ca.id, info.SerialNumber)
	if err != nil {
		return item, err
	}
	if recorded && known.ID != "" {
		item.Outcome, item.CertificateID = api.TakeBackAlreadyKnown, known.ID
		return item, nil
	}
	if item.Proof, item.Detail = s.takeBackProof(tenantID, candidate, info, ca, recorded, shared); item.Proof == "" {
		return item, nil
	}
	// An imported copy keeps its inventory row and becomes a certificate of this CA.
	item.CertificateID = known.ID
	if item.CertificateID == "" {
		item.CertificateID = uuid.NewSHA1(takeBackNamespace, []byte(tenantID+"\x00"+ca.id+"\x00"+item.Fingerprint)).String()
	}
	if err := s.appendTakenBack(ctx, tenantID, projections.CACertificateTakenBack{
		ID: item.CertificateID, CAID: ca.id, Serial: info.SerialNumber, Fingerprint: item.Fingerprint,
		CertificateDER: candidate.der, IssuerCertificateDER: ca.der, Proof: item.Proof,
	}); err != nil {
		return item, err
	}
	item.Outcome = api.TakenBack
	return item, nil
}

// takeBackProof says why the certificate is the organization's, or why nothing shows it.
// The organizations share the issuing CA, so its signature alone does not say whose a
// certificate is. The names are judged as issuance judges them.
func (s *Server) takeBackProof(tenantID string, candidate takeBackCandidate, info certinfo.Info, ca signingCA, recorded, shared bool) (proof, refusal string) {
	switch {
	case !ca.builtIn:
		return proofOwnCA, ""
	case recorded:
		return proofCARecord, ""
	case candidate.issuedByExport:
		return proofAuditExport, ""
	case !shared:
		return proofOnlyOrganization, ""
	}
	names := info.DNSNames
	if info.CommonName != "" {
		names = append([]string{info.CommonName}, names...)
	}
	others := len(info.IPAddresses) + len(info.EmailAddresses) + len(info.SmtpUTF8Mailboxes) + len(info.URIs)
	if others == 0 && s.builtInCANames(tenantID, names) == nil {
		return proofDNSNames, ""
	}
	return "", "the organizations of this installation share the issuing CA, and nothing shows that this certificate is yours: " +
		"not all of its names are DNS names assigned to your organization. Send a signed audit export of your organization from " +
		"before the loss, or ask the deployment operator to assign the names under ca.tenant_dns_namespaces and send it again"
}

func (s *Server) appendTakenBack(ctx context.Context, tenantID string, fact projections.CACertificateTakenBack) error {
	if _, err := projections.ValidateCACertificateTakenBack(fact); err != nil {
		return err
	}
	data, err := json.Marshal(fact)
	if err != nil {
		return err
	}
	stored, err := s.log.Append(ctx, events.Event{Type: projections.EventCACertificateTakenBack, TenantID: tenantID, Data: data})
	if err != nil {
		return err
	}
	return s.proj.Apply(ctx, stored)
}

// takenBackRevocationAuthority resolves a certificate that was taken back by the event
// that says which CA signed it.
func (s *Server) takenBackRevocationAuthority(ctx context.Context, certificate store.Certificate, event events.Event) (string, error) {
	var fact projections.CACertificateTakenBack
	if json.Unmarshal(event.Data, &fact) != nil || event.TenantID != certificate.TenantID || fact.ID != certificate.ID ||
		fact.Fingerprint != certificate.Fingerprint || fact.Serial != certificate.Serial ||
		!bytes.Equal(fact.CertificateDER, certificate.CertificateDER) {
		return "", orchestrator.ErrCertificateRevocationUnsupported
	}
	if fact.CAID != IssuingCAID() {
		return s.managedLeafRevocationAuthority(ctx, certificate.TenantID, fact.CAID, fact.CertificateDER, fact.Serial)
	}
	issuers, err := s.takeBackIssuers(ctx, certificate.TenantID)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(issuers, func(ca signingCA) bool {
		return ca.builtIn && crypto.VerifyLeafSignedByCA(fact.CertificateDER, ca.der) == nil
	}) {
		return "", orchestrator.ErrCertificateRevocationUnsupported
	}
	if _, found, err := s.store.LookupIssuedCert(ctx, certificate.TenantID, fact.CAID, fact.Serial); err != nil {
		return "", err
	} else if !found {
		return "", orchestrator.ErrCertificateRevocationUnsupported
	}
	return fact.CAID, nil
}

// RevokeManagedCASerial revokes a serial number of one of the organization's own CAs. The
// CA is the organization's alone, so no one else is touched by a number that it never gave
// out. A certificate that the inventory holds is revoked there, with its approval rules.
func (s *Server) RevokeManagedCASerial(ctx context.Context, tenantID, caID, serial, reason string) error {
	authority, err := s.store.GetCAAuthority(ctx, tenantID, caID)
	if store.IsNotFound(err) || (err == nil && authority.SignerHandle == "") {
		return fmt.Errorf("%w: it is not a CA of your organization that signs here; for the shared built-in CA, take the certificate back", api.ErrSerialNotHere)
	}
	if err != nil {
		return err
	}
	held, err := s.store.CertificateIDBySerial(ctx, tenantID, serial)
	if err != nil {
		return err
	}
	if held != "" {
		return fmt.Errorf("%w: the inventory holds the certificate with this serial number as %s; revoke it there", api.ErrSerialNotHere, held)
	}
	payload, err := json.Marshal(projections.CACertificateRevoked{
		CAID: caID, Serial: serial, ReasonCode: crypto.CRLReasonCode(crypto.RevocationReason(reason)),
		RevokedAt: time.Now().UTC(), Source: "serial-without-certificate",
	})
	if err != nil {
		return err
	}
	stored, err := s.log.Append(ctx, events.Event{Type: projections.EventCACertificateRevoked, TenantID: tenantID, Data: payload})
	if err != nil {
		return err
	}
	if err := s.proj.Apply(ctx, stored); err != nil {
		return err
	}
	return s.publishManagedAuthorityCRL(ctx, tenantID, caID)
}
