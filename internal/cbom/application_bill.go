// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

const ApplicationEvidenceProperty = "trstctl:application:evidence:v1"
const ApplicationIdentityProperty = "trstctl:application:identity_id"

// LeafEvidence separates cryptography derived from the retained leaf from
// labels on imported records. The signing code only receives public facts.
type LeafEvidence struct {
	ID          string          `json:"id"`
	Fingerprint string          `json:"fingerprint"`
	Status      string          `json:"status"`
	Evidence    string          `json:"evidence"`
	Subject     string          `json:"subject,omitempty"`
	Issuer      string          `json:"issuer,omitempty"`
	KeyID       string          `json:"key_id,omitempty"`
	Algorithm   string          `json:"algorithm,omitempty"`
	Bits        int             `json:"bits,omitempty"`
	NotAfter    *time.Time      `json:"not_after,omitempty"`
	Assessment  *Classification `json:"assessment,omitempty"`
}

// ApplicationBill holds the selected identities' current and previous
// components. Its callers cannot add unrelated tenant supplements.
type ApplicationBill struct {
	tenantID      string
	byFingerprint map[string]int
	assets        []CycloneDXAsset
	extra         CycloneDXSupplement
}

func NewApplicationBill(tenantID string) *ApplicationBill {
	return &ApplicationBill{tenantID: tenantID, byFingerprint: make(map[string]int)}
}

func (b *ApplicationBill) AddLeaf(c store.Certificate) (LeafEvidence, error) {
	if b.tenantID == "" || c.TenantID != b.tenantID || c.ID == "" || c.Fingerprint == "" {
		return LeafEvidence{}, errors.New("cbom: certificate scope required")
	}
	e := LeafEvidence{ID: c.ID, Fingerprint: c.Fingerprint, Status: c.Status, Evidence: "metadata_only"}
	leaf := c.CertificateDER
	if len(leaf) == 0 {
		leaf = c.CertificatePEM
	}
	if len(leaf) == 0 {
		return e, nil
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil || !strings.EqualFold(info.SHA256Fingerprint, c.Fingerprint) {
		e.Evidence = "unverified_leaf"
		return e, nil
	}
	e.Evidence = "verified_leaf"
	e.Fingerprint = info.SHA256Fingerprint
	e.Subject, e.Issuer, e.KeyID = info.Subject, info.Issuer, info.SPKISHA256
	e.Algorithm, e.Bits, e.NotAfter = info.KeyAlgorithm, info.PublicKeyBits, &info.NotAfter
	class := ClassifyKey(e.Algorithm, e.Bits, DefaultPolicy())
	e.Assessment = &class
	ref := store.StableCryptoAssetID(b.tenantID, "inventory-certificate:"+e.Fingerprint)
	location := "certificate-inventory/" + c.ID
	// Several identities can serve the same leaf. Keep one certificate
	// component and one key reference with all observed locations.
	if index, found := b.byFingerprint[e.Fingerprint]; found {
		component := &b.extra.Certificates[index]
		if !slices.Contains(component.Locations, location) {
			component.Locations = append(component.Locations, location)
		}
		return e, nil
	}
	b.byFingerprint[e.Fingerprint] = len(b.extra.Certificates)
	b.assets = append(b.assets, CycloneDXAsset{
		ID: ref, Kind: string(AssetCertKey), Location: location,
		Algorithm: e.Algorithm, KeyBits: e.Bits, CertificateFingerprint: e.Fingerprint,
		FromCertificateInventory: true, Strength: string(class.Strength), QuantumVulnerable: class.QuantumVulnerable, OutOfPolicy: class.OutOfPolicy, Reasons: class.Reasons,
	})
	b.extra.Certificates = append(b.extra.Certificates, CycloneDXCertificate{
		Fingerprint: e.Fingerprint, Subject: e.Subject, Issuer: e.Issuer, Serial: info.SerialNumber,
		NotBefore: info.NotBefore, NotAfter: info.NotAfter, KeyRefs: []string{ref}, Locations: []string{location},
	})
	return e, nil
}

func (b *ApplicationBill) Document(meta CycloneDXMeta, identityID string, evidence json.RawMessage) (CycloneDXBOM, error) {
	if identityID == "" || len(evidence) == 0 || evidence[0] != '{' || !json.Valid(evidence) {
		return CycloneDXBOM{}, errors.New("cbom: missing application scope or evidence")
	}
	doc := CycloneDXWith(b.assets, b.extra, meta)
	doc.Metadata.Properties = append(doc.Metadata.Properties,
		cdxProperty{Name: ApplicationIdentityProperty, Value: identityID},
		cdxProperty{Name: ApplicationEvidenceProperty, Value: string(evidence)})
	return doc, nil
}
