// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	cryptoboundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// CACertificateTakenBack puts a certificate that one of the installation's CAs signed back
// into the inventory and that CA's ledger, so that it can be checked and revoked again. A
// restore from a backup loses what was signed after the backup; the operator supplies the
// certificate or a signed audit export that holds it. The server decides whose it is before
// it appends; the projector checks the signature and the certificate's own facts.
type CACertificateTakenBack struct {
	// ID is the inventory row: a new one, or the row an imported copy already has.
	ID                   string `json:"id"`
	CAID                 string `json:"ca_id"`
	Serial               string `json:"serial"`
	Fingerprint          string `json:"fingerprint"`
	CertificateDER       []byte `json:"certificate_der"`
	IssuerCertificateDER []byte `json:"issuer_certificate_der"`
	// Proof says why the certificate is this tenant's. It is a record for people; no
	// reader decides by it, so a later release may name more proofs.
	Proof string `json:"proof"`
}

// ValidateCACertificateTakenBack checks what the event alone can prove.
func ValidateCACertificateTakenBack(pl CACertificateTakenBack) (certinfo.Info, error) {
	refused := errors.New("projections: a certificate taken back differs from its exact issuer evidence")
	info, err := certinfo.Inspect(pl.CertificateDER)
	if err != nil {
		return certinfo.Info{}, fmt.Errorf("projections: certificate taken back: %w", err)
	}
	if _, err := uuid.Parse(pl.ID); err != nil || pl.CAID == "" || info.IsCA ||
		pl.Serial != info.SerialNumber || pl.Fingerprint != info.SHA256Fingerprint ||
		cryptoboundary.VerifyLeafSignedByCA(pl.CertificateDER, pl.IssuerCertificateDER) != nil {
		return certinfo.Info{}, refused
	}
	return info, nil
}

func (p *Projector) applyCertificateTakenBackTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var pl CACertificateTakenBack
	if err := decode(e, &pl); err != nil {
		return err
	}
	info, err := ValidateCACertificateTakenBack(pl)
	if err != nil {
		return err
	}
	// A managed CA's certificate is kept with the CA. The issuing CA of the installation
	// is none of the tenant's authorities and has no such row.
	caPEM, err := p.store.CAAuthorityCertificateTx(ctx, tx, e.TenantID, pl.CAID)
	switch {
	case err == nil:
		caDER, err := certinfo.LeafDER(caPEM)
		if err != nil || !bytes.Equal(caDER, pl.IssuerCertificateDER) {
			return errors.New("projections: a certificate taken back names an issuer other than the CA's stored certificate")
		}
	case !store.IsNotFound(err):
		return fmt.Errorf("projections: issuer of a certificate taken back: %w", err)
	}
	notBefore, notAfter := info.NotBefore, info.NotAfter
	if err := p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
		ID: pl.ID, TenantID: e.TenantID, CAID: pl.CAID,
		Subject: info.Subject, SANs: certificateInfoSANs(info), Issuer: info.Issuer,
		Serial: pl.Serial, Fingerprint: pl.Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
		NotBefore: &notBefore, NotAfter: &notAfter, Source: "issued",
		CertificateDER: pl.CertificateDER,
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pl.CertificateDER}),
		CreatedAt:      e.Time,
	}); err != nil {
		return err
	}
	if err := p.store.MarkCertificateTakenBackTx(ctx, tx, e.TenantID, pl.Fingerprint, e.Time); err != nil {
		return err
	}
	if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, info.NotBefore); err != nil {
		return err
	}
	return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
}
