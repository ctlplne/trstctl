// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// CertificateRenewalSelection identifies the one predecessor, authority and
// destination an inventory operator has reviewed. It carries public identifiers.
type CertificateRenewalSelection struct {
	CertificateID string `json:"certificate_id"`
	Fingerprint   string `json:"fingerprint"`
	OwnerID       string `json:"owner_id"`
	// CertificateOwnerID binds a separate responder without changing the
	// identity owner used for authorization or old same-owner approvals.
	CertificateOwnerID string `json:"certificate_owner_id,omitempty"`
	TargetID           string `json:"target_id,omitempty"`
	TargetRevision     string `json:"target_revision,omitempty"`
	IssuerSource       string `json:"issuer_source"`
	IssuerID           string `json:"issuer_id"`
	IdentityDigest     string `json:"identity_digest"`
}

// ReviewCertificateRenewal follows retained issuance and delivery evidence.
// Two certificates with the same names can belong to different identities.
func (s *Store) ReviewCertificateRenewal(ctx context.Context, tenantID string, ident Identity, certificateID string) (CertificateRenewalSelection, error) {
	route, _, err := s.ReviewRenewalPredecessor(ctx, tenantID, ident, certificateID)
	return route, err
}

// ReviewRenewalPredecessor returns the exact certificate checked for this
// identity. Re-selecting by owner and hostname can miss an assigned leaf or
// match a different listener with the same name.
func (s *Store) ReviewRenewalPredecessor(ctx context.Context, tenantID string, ident Identity, certificateID string) (CertificateRenewalSelection, Certificate, error) {
	cert, err := s.GetCertificate(ctx, tenantID, certificateID)
	if err != nil {
		return CertificateRenewalSelection{}, Certificate{}, err
	}
	route, err := s.reviewRenewalRoute(ctx, tenantID, ident, cert)
	if err != nil {
		return CertificateRenewalSelection{}, Certificate{}, err
	}
	return route, cert, nil
}

func separateCertificateOwner(identityOwner string, owner *string) string {
	if owner != nil && *owner != identityOwner {
		return *owner
	}
	return ""
}

func (s *Store) reviewRenewalRoute(ctx context.Context, tenantID string, ident Identity, cert Certificate) (CertificateRenewalSelection, error) {
	var selected CertificateRenewalSelection
	certificateID := cert.ID
	bindings, err := s.CertificateIdentityBindings(ctx, tenantID, []string{certificateID})
	if err != nil {
		return selected, err
	}
	ids := bindings[certificateID]
	if len(ids) != 1 || ids[0] != ident.ID || cert.Status != "active" || cert.Fingerprint == "" ||
		strings.HasPrefix(cert.Source, "attested:") || CertificateExpectedEphemeralExpiry(cert) {
		return selected, fmt.Errorf("%w: select an active certificate with one recorded managing identity", ErrApprovalDrifted)
	}
	pending, err := s.PendingCertificateRevocationFingerprints(ctx, tenantID, []string{cert.Fingerprint})
	if err != nil {
		return selected, err
	}
	if pending[cert.Fingerprint] {
		return selected, fmt.Errorf("%w: certificate revocation is pending", ErrApprovalDrifted)
	}
	deployed, found, err := s.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, ident.ID)
	if err != nil {
		return selected, err
	}
	if found && deployed != cert.Fingerprint {
		return selected, fmt.Errorf("%w: the most recent delivery names another certificate", ErrApprovalDrifted)
	}
	var attrs struct {
		TargetID string `json:"deployment_target_id"`
		Source   string `json:"issuing_authority_source"`
		Issuer   string `json:"issuing_authority_id"`
	}
	if len(ident.Attributes) != 0 {
		if err := json.Unmarshal(ident.Attributes, &attrs); err != nil {
			return selected, err
		}
	}
	if attrs.Source == "" && attrs.Issuer == "" {
		attrs.Source, attrs.Issuer = PlatformIssuerSource, PlatformIssuerID
	}
	if attrs.Source == "" || attrs.Issuer == "" {
		return selected, fmt.Errorf("%w: the issuing authority is incomplete", ErrApprovalDrifted)
	}
	digest, err := IdentityIssuanceDigest(ident)
	if err != nil {
		return selected, err
	}
	selected = CertificateRenewalSelection{CertificateID: cert.ID, Fingerprint: cert.Fingerprint, OwnerID: ident.OwnerID, TargetID: attrs.TargetID, IssuerSource: attrs.Source, IssuerID: attrs.Issuer, IdentityDigest: digest}
	selected.CertificateOwnerID = separateCertificateOwner(ident.OwnerID, cert.OwnerID)
	if attrs.TargetID != "" {
		target, err := s.GetDeploymentTarget(ctx, tenantID, attrs.TargetID)
		if err != nil {
			return selected, err
		}
		if !target.Enabled || target.RevisionID == "" {
			return selected, fmt.Errorf("%w: the destination is disabled or has no recorded revision", ErrApprovalDrifted)
		}
		selected.TargetRevision = target.RevisionID
	}
	return selected, nil
}

// ReviewedCertificateRenewal is the public route plus the immutable signing
// profile the operator saw. The approval covers this whole object.
type ReviewedCertificateRenewal struct {
	CertificateRenewalSelection
	Profile          OperationApprovalIssuanceBinding `json:"profile"`
	ApprovalRequired bool                             `json:"approval_required"`
}

func (review ReviewedCertificateRenewal) EvidenceRef() (string, error) {
	if _, err := review.Profile.EvidenceRefs(); err != nil {
		return "", err
	}
	if review.CertificateID == "" || review.OwnerID == "" || review.Fingerprint == "" || review.IdentityDigest == "" ||
		review.IssuerSource == "" || review.IssuerID == "" || (review.TargetID == "") != (review.TargetRevision == "") {
		return "", fmt.Errorf("store: selected certificate renewal has an incomplete binding")
	}
	raw, err := json.Marshal(review)
	if err != nil {
		return "", err
	}
	return "selected-renewal-sha256:" + crypto.SHA256Hex(raw), nil
}

// ValidateSelectedRenewalTx fences the leaf, destination and active signing
// profile while the lifecycle event is being appended and projected.
func (s *Store) ValidateSelectedRenewalTx(ctx context.Context, tx pgx.Tx, tenantID string, identity Identity, review ReviewedCertificateRenewal) error {
	if identity.OwnerID != review.OwnerID {
		return ErrApprovalDrifted
	}
	var fingerprint, status string
	var owner *string
	err := tx.QueryRow(ctx, "SELECT fingerprint,status,owner_id::text FROM certificates WHERE tenant_id=$1 AND id=$2 FOR SHARE", tenantID, review.CertificateID).Scan(&fingerprint, &status, &owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrApprovalDrifted
	}
	if err != nil {
		return err
	}
	if fingerprint != review.Fingerprint || status != "active" || separateCertificateOwner(identity.OwnerID, owner) != review.CertificateOwnerID {
		return ErrApprovalDrifted
	}
	binding := review.Profile
	binding.DestinationTargetID, binding.DestinationRevision = review.TargetID, review.TargetRevision
	binding.IssuerSource, binding.IssuerID, binding.IdentityDigest = review.IssuerSource, review.IssuerID, review.IdentityDigest
	if err := s.ValidateIdentityDestinationApprovalBindingTx(ctx, tx, tenantID, identity.ID, binding); err != nil {
		return err
	}
	if binding.ProfileID != "" {
		return s.ValidateActiveProfileApprovalBindingTx(ctx, tx, tenantID, binding)
	}
	return nil
}
