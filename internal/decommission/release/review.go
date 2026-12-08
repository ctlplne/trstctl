// SPDX-License-Identifier: BUSL-1.1

// Package release reviews and executes an explicit, custodian-approved
// disposition of one historical managed-CA certificate dependency. It never
// equates expiry with proof that a certificate was not used outside trstctl.
package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/decommission/depstate"
	decstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	corestore "trstctl.com/trstctl/internal/store"
)

var (
	ErrInvalid  = errors.New("CA dependent release: invalid reviewed request")
	ErrConflict = errors.New("CA dependent release: source or outstanding state changed")
)

type Request struct {
	CertificateID             string `json:"certificate_id"`
	ExpectedCertificateSHA256 string `json:"expected_certificate_sha256"`
	Reason                    string `json:"reason"`
	RiskAccepted              bool   `json:"risk_accepted"`
}

// Review contains only public certificate facts and the operator's explicit
// risk decision. Custodians see these fields before approving the ceremony.
type Review struct {
	TenantID           string    `json:"tenant_id"`
	KeyID              string    `json:"key_id"`
	CertificateID      string    `json:"certificate_id"`
	SourceEventID      string    `json:"source_event_id"`
	SourceSequence     uint64    `json:"source_sequence"`
	RevocationEventID  string    `json:"revocation_event_id,omitempty"`
	RevocationSequence uint64    `json:"revocation_sequence,omitempty"`
	Serial             string    `json:"serial"`
	CertificateSHA256  string    `json:"certificate_sha256"`
	Subject            string    `json:"subject"`
	NotAfter           time.Time `json:"not_after"`
	KeyOrigin          string    `json:"key_origin"`
	Reason             string    `json:"reason"`
	RiskAccepted       bool      `json:"risk_accepted"`
}

func (r Review) releasePayload() depstate.DependencyReleasedV2 {
	return depstate.DependencyReleasedV2{
		TenantID: r.TenantID, KeyID: r.KeyID,
		Dependent:     depstate.Dependent{Class: depstate.DependentCredential, ID: r.CertificateID},
		SourceEventID: r.SourceEventID, SourceSequence: r.SourceSequence,
		Serial: r.Serial, CertificateSHA256: r.CertificateSHA256,
		Reason: r.Reason, RiskAccepted: r.RiskAccepted,
	}
}

func (r Review) releasePayloadV3() depstate.DependencyReleasedV3 {
	return depstate.DependencyReleasedV3{DependencyReleasedV2: r.releasePayload(),
		RevocationEventID: r.RevocationEventID, RevocationSequence: r.RevocationSequence}
}

// ReferenceReleaseEnabled selects the purpose and release event a NEW ceremony
// uses (C0543, M0067). Off, a new ceremony keeps the version 2 or 3 purpose,
// which carries source_sequence and revocation_sequence. On, it uses the
// version 4 purpose and dependency.released version 4, which name the mint and
// revocation by event ID only. A ceremony's purpose never changes after it is
// opened, so this switch decides only what a ceremony opened from now on uses.
//
// Migration 0586 lets the first-writer table of release commands
// (ca_ceremony_effect_commands) hold event schema version 4, so the switch is
// on. It stays a variable only so tests can open a ceremony the earlier way.
var ReferenceReleaseEnabled = true

// Release purpose versions a ceremony can carry.
const (
	PurposeV2 = 2 // expired requester custody, mint position in the purpose
	PurposeV3 = 3 // revoked host custody, mint and revocation positions in the purpose
	PurposeV4 = 4 // event IDs only
)

func (r Review) releasePayloadV4() depstate.DependencyReleasedV4 {
	return depstate.DependencyReleasedV4{
		TenantID: r.TenantID, KeyID: r.KeyID,
		Dependent:     depstate.Dependent{Class: depstate.DependentCredential, ID: r.CertificateID},
		SourceEventID: r.SourceEventID, Serial: r.Serial, CertificateSHA256: r.CertificateSHA256,
		RevocationEventID: r.RevocationEventID, Reason: r.Reason, RiskAccepted: r.RiskAccepted,
	}
}

// Purpose is the purpose a new ceremony for this review opens with.
func (r Review) Purpose() string {
	if ReferenceReleaseEnabled {
		return depstate.ReleasePurposeV4(r.releasePayloadV4())
	}
	if r.Reason == depstate.ReleaseReasonRevokedUnservedHostCustody {
		return depstate.ReleasePurposeV3(r.releasePayloadV3())
	}
	return depstate.ReleasePurposeV2(r.releasePayload())
}

// PurposeAt renders the purpose of the given version for this review. A
// ceremony opened before an upgrade keeps its purpose, so the executor asks for
// the version the stored ceremony carries. It is empty for a version that
// cannot express the review's reason (version 2 for a revoked leaf, version 3
// for an expired one).
func (r Review) PurposeAt(version int) string {
	revoked := r.Reason == depstate.ReleaseReasonRevokedUnservedHostCustody
	switch {
	case version == PurposeV2 && !revoked:
		return depstate.ReleasePurposeV2(r.releasePayload())
	case version == PurposeV3 && revoked:
		return depstate.ReleasePurposeV3(r.releasePayloadV3())
	case version == PurposeV4:
		return depstate.ReleasePurposeV4(r.releasePayloadV4())
	}
	return ""
}

// ReleaseEventAt is the dependency.released payload that completes a ceremony
// of the given purpose version, without ceremony and approval evidence.
func (r Review) releaseEventAt(version int) depstate.Payload {
	switch version {
	case PurposeV4:
		return r.releasePayloadV4()
	case PurposeV3:
		return r.releasePayloadV3()
	default:
		return r.releasePayload()
	}
}

// PurposeVersionOf reads the version of a release ceremony purpose. It is zero
// for a purpose that is not a managed-CA leaf release.
func PurposeVersionOf(purpose string) int {
	switch {
	case strings.HasPrefix(purpose, "release-managed-ca-leaf-v4:"):
		return PurposeV4
	case strings.HasPrefix(purpose, "release-managed-ca-leaf-v3:"):
		return PurposeV3
	case strings.HasPrefix(purpose, "release-managed-ca-leaf-v2:"):
		return PurposeV2
	}
	return 0
}

type Reviewer struct {
	store *corestore.Store
	log   *events.Log
	repo  *decstore.Repo
}

func NewReviewer(store *corestore.Store, log *events.Log) *Reviewer {
	return &Reviewer{store: store, log: log, repo: decstore.New(store)}
}

func (r *Reviewer) Preview(ctx context.Context, tenantID, keyID string, request Request, now time.Time) (Review, error) {
	var empty Review
	if r == nil || r.store == nil || r.log == nil || r.repo == nil {
		return empty, fmt.Errorf("%w: review service unavailable", ErrInvalid)
	}
	keyID, request.CertificateID = strings.TrimSpace(keyID), strings.TrimSpace(request.CertificateID)
	request.ExpectedCertificateSHA256 = strings.ToLower(strings.TrimSpace(request.ExpectedCertificateSHA256))
	request.Reason = strings.TrimSpace(request.Reason)
	if tenantID == "" || keyID == "" || request.CertificateID == "" ||
		len(request.ExpectedCertificateSHA256) != 64 ||
		(request.Reason != depstate.ReleaseReasonExpiredRequesterCustody &&
			request.Reason != depstate.ReleaseReasonRevokedUnservedHostCustody) ||
		!request.RiskAccepted {
		return empty, fmt.Errorf("%w: exact certificate, SHA-256, supported reason code and external-use risk acceptance are required", ErrInvalid)
	}
	cert, err := r.store.GetCertificate(ctx, tenantID, request.CertificateID)
	if err != nil {
		return empty, err
	}
	if cert.IssuanceEventID == "" || cert.NotAfter == nil ||
		cert.DeploymentLocation != "" || cert.LastSeenAt != nil {
		return empty, fmt.Errorf("%w: certificate has no bounded unobserved managed-leaf disposition", ErrConflict)
	}
	switch request.Reason {
	case depstate.ReleaseReasonExpiredRequesterCustody:
		if cert.Status != "active" || cert.KeyOrigin != string(custody.OriginRequester) || !now.After(*cert.NotAfter) {
			return empty, fmt.Errorf("%w: certificate is not an expired requester-custody leaf", ErrConflict)
		}
	case depstate.ReleaseReasonRevokedUnservedHostCustody:
		if cert.Status != "revoked" || cert.KeyOrigin != string(custody.OriginHostAgent) || cert.RevokedAt == nil {
			return empty, fmt.Errorf("%w: certificate is not a revoked host-custody leaf", ErrConflict)
		}
	}
	source, found, err := r.log.EventByID(ctx, cert.IssuanceEventID)
	if err != nil {
		return empty, err
	}
	if !found || source.TenantID != tenantID || source.ID != cert.IssuanceEventID || source.Sequence == 0 ||
		source.Type != caevent.EventCAEndEntityIssued ||
		(source.SchemaVersion != caevent.CAIssuedCertificateEvidenceSchemaVersion &&
			!caevent.ManagedLeafInventoryVersion(source.SchemaVersion)) {
		return empty, fmt.Errorf("%w: no exact historical managed-CA mint event", ErrConflict)
	}
	review, err := r.reviewMint(ctx, tenantID, keyID, request, cert, source)
	if err != nil || request.Reason != depstate.ReleaseReasonRevokedUnservedHostCustody {
		return review, err
	}
	revocation, err := r.store.CompletedCertificateRevocationForSerial(ctx, tenantID, keyID, cert.Serial)
	if err != nil || revocation.Fingerprint != review.CertificateSHA256 || revocation.Sequence <= review.SourceSequence {
		return empty, fmt.Errorf("%w: no completed exact local-issuer revocation authority receipt: %v", ErrConflict, err)
	}
	revokedEvent, found, err := r.log.EventByID(ctx, revocation.EventID)
	if err != nil || !found || revokedEvent.TenantID != tenantID || revokedEvent.Sequence != revocation.Sequence ||
		depstate.ExactRevokedLeaf(revokedEvent, keyID, cert.ID, cert.Serial, review.CertificateSHA256) != nil {
		return empty, fmt.Errorf("%w: completed revocation receipt has no exact immutable outcome: %v", ErrConflict, err)
	}
	review.RevocationEventID, review.RevocationSequence = revocation.EventID, revocation.Sequence
	return review, nil
}

func (r *Reviewer) reviewMint(ctx context.Context, tenantID, keyID string, request Request, cert corestore.Certificate, source eventspec.Event) (Review, error) {
	var empty Review
	registrations, err := depstate.CARegistrations(source)
	if err != nil {
		return empty, err
	}
	if len(registrations) != 1 || registrations[0].KeyID != keyID ||
		registrations[0].Dependent != (depstate.Dependent{Class: depstate.DependentCredential, ID: cert.ID}) {
		return empty, fmt.Errorf("%w: mint does not register this CA key and inventory leaf", ErrConflict)
	}
	var mint struct {
		CAID           string `json:"ca_id"`
		Serial         string `json:"serial"`
		Fingerprint    string `json:"fingerprint"`
		CertificateDER []byte `json:"certificate_der"`
	}
	if err := json.Unmarshal(source.Data, &mint); err != nil {
		return empty, err
	}
	info, err := certinfo.Inspect(mint.CertificateDER)
	if err != nil {
		return empty, fmt.Errorf("%w: source certificate is not parseable", ErrConflict)
	}
	if info.IsCA || mint.CAID != keyID || mint.Serial != cert.Serial ||
		mint.Serial != info.SerialNumber || !bytes.Equal(mint.CertificateDER, cert.CertificateDER) ||
		!strings.EqualFold(mint.Fingerprint, info.SHA256Fingerprint) ||
		!strings.EqualFold(cert.Fingerprint, info.SHA256Fingerprint) ||
		request.ExpectedCertificateSHA256 != info.SHA256Fingerprint ||
		cert.NotAfter == nil || !cert.NotAfter.Equal(info.NotAfter) || cert.Subject != info.Subject {
		return empty, fmt.Errorf("%w: inventory, immutable mint and reviewed SHA-256 differ", ErrConflict)
	}
	authority, err := r.store.GetCAAuthority(ctx, tenantID, keyID)
	if err != nil {
		return empty, err
	}
	issuerDER, err := certinfo.LeafDER([]byte(authority.CertificatePEM))
	if err != nil || crypto.VerifyLeafSignedByCA(mint.CertificateDER, issuerDER) != nil {
		return empty, fmt.Errorf("%w: reviewed leaf has no signature from the exact CA authority", ErrConflict)
	}
	state, found, err := r.repo.FetchKeyState(ctx, tenantID, keyID)
	if err != nil {
		return empty, err
	}
	if !found {
		return empty, fmt.Errorf("%w: CA dependency state absent", ErrConflict)
	}
	outstanding := false
	for _, dep := range state.Unaccounted() {
		if dep == registrations[0].Dependent {
			outstanding = true
			break
		}
	}
	if !outstanding {
		return empty, fmt.Errorf("%w: exact certificate is no longer outstanding", ErrConflict)
	}
	claimed, err := r.store.CACeremonyEffectClaimedForDependent(ctx, tenantID, keyID, cert.ID)
	if err != nil {
		return empty, err
	}
	if claimed {
		return empty, fmt.Errorf("%w: exact certificate already has a durable release claim", ErrConflict)
	}
	return Review{
		TenantID: tenantID, KeyID: keyID, CertificateID: cert.ID,
		SourceEventID: source.ID, SourceSequence: source.Sequence,
		Serial: cert.Serial, CertificateSHA256: info.SHA256Fingerprint,
		Subject: info.Subject, NotAfter: info.NotAfter, KeyOrigin: cert.KeyOrigin,
		Reason: request.Reason, RiskAccepted: request.RiskAccepted,
	}, nil
}
