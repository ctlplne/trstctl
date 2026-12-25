// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/caevent"
	cryptoboundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// CAIntermediateSigned is ca.intermediate_csr.issued version 2: a CA certificate
// that a managed CA signed for a key that lives outside trstctl. It keeps the
// public certificate, so the ledger and the inventory can hold it, and the
// ceremony or standing approval that allowed it. Version 1 kept only the subject,
// the serial and the digest of the request.
type CAIntermediateSigned struct {
	// ID is the inventory identity of the certificate.
	ID                 string `json:"id"`
	CAID               string `json:"ca_id"`
	Serial             string `json:"serial"`
	Subject            string `json:"subject"`
	CeremonyID         string `json:"ceremony_id"`
	CSRSHA256          string `json:"csr_sha256"`
	Fingerprint        string `json:"fingerprint"`
	CertificateDER     []byte `json:"certificate_der"`
	StandingApprovalID string `json:"standing_approval_id,omitempty"`
}

// CAIntermediateSignedV1 is the version 1 shape of a signing: no certificate.
// The same event name also carries the preparation of an offline CSR, which has
// no serial; only a signing has one.
type CAIntermediateSignedV1 struct {
	CAID       string `json:"ca_id"`
	Serial     string `json:"serial"`
	Subject    string `json:"subject"`
	CeremonyID string `json:"ceremony_id"`
	CSRSHA256  string `json:"csr_sha256"`
}

// ValidateCAIntermediateSigned checks the event against its own certificate: the
// bytes must be a CA certificate, and every field the event states about it must
// be what the bytes say.
func ValidateCAIntermediateSigned(pl CAIntermediateSigned) (certinfo.Info, error) {
	info, err := certinfo.InspectDER(pl.CertificateDER)
	if err != nil {
		return certinfo.Info{}, fmt.Errorf("projections: signed CA certificate: %w", err)
	}
	if _, err := uuid.Parse(pl.ID); err != nil {
		return certinfo.Info{}, fmt.Errorf("projections: signed CA certificate inventory ID: %w", err)
	}
	// The subject is not compared: a privacy erasure may replace it in the event, and the
	// certificate's own bytes remain what the inventory records.
	if pl.CAID == "" || pl.CeremonyID == "" || pl.CSRSHA256 == "" || !info.IsCA ||
		pl.Serial != info.SerialNumber || pl.Fingerprint != info.SHA256Fingerprint {
		return certinfo.Info{}, errors.New("projections: signed CA certificate differs from the event that states it")
	}
	return info, nil
}

// applyCAIntermediateCSRIssuedTx projects a signing. Preparing an offline CSR
// and a version 1 signing change no table: version 1 never kept the certificate,
// and nothing is invented for it.
func (p *Projector) applyCAIntermediateCSRIssuedTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if schemaVersionOf(e) != caevent.CAIntermediateSignedSchemaVersion {
		return nil
	}
	var pl CAIntermediateSigned
	if err := decode(e, &pl); err != nil {
		return err
	}
	info, err := ValidateCAIntermediateSigned(pl)
	if err != nil {
		return err
	}
	caPEM, err := p.store.CAAuthorityCertificateTx(ctx, tx, e.TenantID, pl.CAID)
	if err != nil {
		return fmt.Errorf("projections: signed CA certificate issuer: %w", err)
	}
	caDER, err := certinfo.LeafDER(caPEM)
	if err != nil {
		return fmt.Errorf("projections: signed CA certificate issuer certificate: %w", err)
	}
	if err := cryptoboundary.VerifyLeafSignedByCA(pl.CertificateDER, caDER); err != nil {
		return fmt.Errorf("projections: signed CA certificate is not signed by its issuer: %w", err)
	}
	notBefore, notAfter := info.NotBefore, info.NotAfter
	if err := p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
		ID: pl.ID, TenantID: e.TenantID, CAID: pl.CAID,
		Subject: info.Subject, SANs: certificateInfoSANs(info), Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
		NotBefore: &notBefore, NotAfter: &notAfter, Source: store.CertificateSourceCASigned,
		CertificateDER: pl.CertificateDER,
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pl.CertificateDER}),
		KeyOrigin:      string(custody.OriginRequester), CreatedAt: e.Time,
	}); err != nil {
		return err
	}
	if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, e.Time); err != nil {
		return err
	}
	return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
}
