// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/assurance"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// Certificate records are separately signed snapshots. Keep their times
// and lifecycle decisions distinct from the listener verdict at export.
type applicationCertificateRecord struct {
	IdentityID        string             `json:"identity_id"`
	CertificateID     string             `json:"certificate_id"`
	Fingerprint       string             `json:"fingerprint"`
	Direction         string             `json:"direction"`
	GeneratedAt       time.Time          `json:"generated_at"`
	Digest            string             `json:"record_sha256"`
	KeyID             string             `json:"signing_key_id"`
	IssuedByTrstctl   bool               `json:"issued_by_trstctl"`
	CA                string             `json:"ca,omitempty"`
	ExternalCAID      string             `json:"external_ca_id,omitempty"`
	Profile           *assurance.Profile `json:"profile,omitempty"`
	ApprovalID        string             `json:"approval_id,omitempty"`
	IntentDigest      string             `json:"intent_digest,omitempty"`
	RequiredApprovals int                `json:"required_approvals,omitempty"`
	Deliveries        int                `json:"identity_deliveries"`
	Absent            []string           `json:"absent,omitempty"`
	Truncated         []string           `json:"truncated,omitempty"`
}

type applicationAssuranceFiles struct {
	byDigest map[string][]byte
	size     uint64
}

func assuranceMember(digest string) string {
	return "assurance/" + digest + ".json"
}

func (f *applicationAssuranceFiles) add(raw []byte, name string) error {
	if len(raw) == 0 || len(f.byDigest) >= maxTraceFiles || uint64(len(raw)) > cbomVerifyFileLimit-f.size {
		return errors.New("certificate evidence exceeds the application attachment budget")
	}
	digest := crypto.SHA256Hex(raw)
	if name != "" && name != assuranceMember(digest) {
		return errors.New("certificate evidence file name does not match its contents")
	}
	if f.byDigest == nil {
		f.byDigest = map[string][]byte{}
	}
	if _, ok := f.byDigest[digest]; ok {
		return errors.New("supply each signed certificate record once across both reviews")
	}
	f.byDigest[digest] = raw
	f.size += uint64(len(raw))
	return nil
}

// Always resolve by the reviewed identity AND its selected leaf. During
// rollback it is the predecessor, even if a successor is still active.
func targetCertificate(c cbom.CatalogCertificate, r cbom.ApplicationReading) *cbom.LeafEvidence {
	leaf := r.Current
	if c.Direction == "rollback" {
		leaf = r.Predecessor
	}
	if leaf == nil || leaf.ID == "" || leaf.Evidence != "verified_leaf" || len(c.Fingerprint) != 64 || !strings.EqualFold(c.Fingerprint, leaf.Fingerprint) {
		return nil
	}
	if _, err := hex.DecodeString(c.Fingerprint); err != nil {
		return nil
	}
	return leaf
}

func matchesCertificate(v assurance.Verified, leaf *cbom.LeafEvidence, identity string) bool {
	r := v.Record.Credential
	_, err := hex.DecodeString(leaf.Fingerprint)
	return len(leaf.Fingerprint) == 64 && err == nil && leaf.Evidence == "verified_leaf" &&
		leaf.ID != "" && leaf.ID == r.CertificateID && slices.Contains(r.IdentityIDs, identity) &&
		strings.EqualFold(leaf.Fingerprint, r.Fingerprint)
}

func linkedRecord(v assurance.Verified, identity, direction string) applicationCertificateRecord {
	r := v.Record
	issue := r.Issuance
	entry := applicationCertificateRecord{IdentityID: identity, Direction: direction, CertificateID: r.Credential.CertificateID, Fingerprint: r.Credential.Fingerprint, GeneratedAt: r.GeneratedAt, Digest: v.RecordSHA256, KeyID: v.KeyID, IssuedByTrstctl: issue.IssuedByTrstctl, CA: issue.CA, ExternalCAID: issue.ExternalCAID, Profile: issue.Profile, Absent: r.Absent, Truncated: r.Truncated}
	if approval := issue.Approval; approval != nil && issue.IssuedByTrstctl {
		entry.ApprovalID = approval.RequestID
		entry.RequiredApprovals = approval.RequiredApprovals
		entry.IntentDigest = approval.IntentDigest
	}
	for _, d := range r.Deployments {
		if d.IdentityID == identity {
			entry.Deliveries++
		}
	}
	return entry
}

func (p *applicationPair) verifyInputs(paths applicationFiles, after *checkedApplication, keys *jose.JWKSet, now time.Time) error {
	if err := p.files.check(paths, after); err != nil {
		return err
	}
	f := &p.records
	for _, path := range paths.assuranceFiles {
		data, err := readCBOMVerifyFile(path)
		if err != nil {
			return err
		}
		if len(p.files.byDigest)+len(f.byDigest) >= maxTraceFiles || uint64(len(data)) > cbomVerifyFileLimit-p.files.size-f.size {
			return errors.New("originals and certificate records must fit within 1024 files and 64 MiB")
		}
		if err = f.add(data, ""); err != nil {
			return err
		}
	}
	if err := p.checkClientReceipts(paths, after); err != nil {
		return err
	}
	if err := p.checkTicketReadings(paths, after); err != nil {
		return err
	}
	records := map[string]assurance.Verified{}
	for _, data := range f.byDigest {
		verified, err := assurance.Verify(data, keys)
		if err != nil {
			return fmt.Errorf("certificate assurance: %w", err)
		}
		r := verified.Record
		if r.TenantID != after.proof.Selected.Catalog.TenantID || r.GeneratedAt.IsZero() || r.GeneratedAt.After(now) || r.Credential.CertificateID == "" {
			return errors.New("certificate record has a different tenant, missing certificate or invalid observation time")
		}
		if _, ok := records[r.Credential.CertificateID]; ok {
			return errors.New("supply one signed assurance record for each distinct certificate")
		}
		records[r.Credential.CertificateID] = verified
	}
	used := map[string]bool{}
	finalRollback := false
	for _, snapshot := range []*checkedApplication{after, after.Before} {
		if snapshot == nil {
			continue
		}
		readings := map[string]cbom.ApplicationReading{}
		for _, r := range snapshot.proof.Readings {
			readings[r.IdentityID] = r
		}
		for _, svc := range snapshot.proof.Selected.Catalog.Services {
			if (paths.requireAssurance || paths.requireRecovery) && len(svc.Certificates) == 0 {
				return errors.New("a reviewed service has no declared certificates")
			}
			for _, c := range svc.Certificates {
				reading := readings[c.IdentityID]
				leaf := targetCertificate(c, reading)
				var v assurance.Verified
				var found bool
				if leaf != nil {
					v, found = records[leaf.ID]
				}
				if !found {
					snapshot.UnlinkedIdentities = append(snapshot.UnlinkedIdentities, c.IdentityID)
					if paths.requireAssurance || paths.requireRecovery {
						return fmt.Errorf("review %q needs a signed assurance record for the selected certificate of identity %q", snapshot.ReviewID, c.IdentityID)
					}
					continue
				}
				if !matchesCertificate(v, leaf, c.IdentityID) {
					return errors.New("certificate assurance disagrees with the signed identity or fingerprint")
				}
				used[leaf.ID] = true
				snapshot.CertificateRecords = append(snapshot.CertificateRecords, linkedRecord(v, c.IdentityID, c.Direction))
				if c.Direction != "rollback" {
					continue
				}
				// The current inventory leaf can differ from the predecessor
				// that the listeners actually serve. Report them separately.
				current := reading.Current
				if current == nil || current.ID == leaf.ID {
					if !paths.requireRecovery {
						continue
					}
					return errors.New("rollback needs distinct verified replacement and predecessor certificates")
				}
				displaced, ok := records[current.ID]
				if !ok && !paths.requireRecovery {
					continue
				}
				if !ok || strings.EqualFold(current.Fingerprint, leaf.Fingerprint) || !matchesCertificate(displaced, current, c.IdentityID) {
					return fmt.Errorf("review %q needs the signed history of the displaced certificate for %q", snapshot.ReviewID, c.IdentityID)
				}
				used[current.ID] = true
				snapshot.DisplacedRecords = append(snapshot.DisplacedRecords, linkedRecord(displaced, c.IdentityID, "replace"))
				if snapshot == after {
					finalRollback = true
				}
			}
		}
	}
	if paths.requireRecovery && !finalRollback {
		return errors.New("recovery history requires a final rollback review")
	}
	if len(used) != len(records) {
		return errors.New("a certificate assurance record is outside the selected application reviews")
	}
	return nil
}
