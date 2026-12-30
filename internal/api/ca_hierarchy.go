// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/store"
)

var (
	ErrCAHierarchyUnavailable = errors.New("api: CA hierarchy surface is not enabled")
	ErrCAImportSignerUpgrade  = errors.New("api: CA key import requires an upgraded isolated signer")
	ErrCAImportSignerBusy     = errors.New("api: the isolated signer is temporarily unavailable for CA key import")
	ErrCAHierarchyInvalid     = errors.New("api: invalid CA hierarchy request")
	ErrCAHierarchyConflict    = errors.New("api: CA hierarchy request conflicts with current ceremony state")
)

// CAHierarchyService is the served private-CA hierarchy backend (F48). The
// implementation lives in internal/server so it can bind to the isolated signer;
// the API owns only the JSON contract and RBAC/idempotency wrapper.
type CAHierarchyService interface {
	PreviewCeremony(ctx context.Context, tenantID string, req CACeremonyStartRequest) (CACeremonyPlanPreview, error)
	StartCeremony(ctx context.Context, tenantID string, req CACeremonyStartRequest) (CAKeyCeremony, error)
	GetCeremony(ctx context.Context, tenantID, id string) (CAKeyCeremony, error)
	ListCeremonies(ctx context.Context, tenantID, status string) ([]CAKeyCeremony, error)
	ApproveCeremony(ctx context.Context, tenantID, id string, soleOperator bool) (CAKeyCeremony, error)
	CancelCeremony(ctx context.Context, tenantID, id, reason string) (CAKeyCeremony, error)
	ListAuthorities(ctx context.Context, tenantID string) ([]CAAuthority, error)
	CreateRoot(ctx context.Context, tenantID string, req CACreateRootRequest) (CAAuthority, error)
	ImportOfflineRoot(ctx context.Context, tenantID string, req CAImportOfflineRootRequest) (CAAuthority, error)
	ImportExisting(ctx context.Context, tenantID string, req CAImportExistingRequest) (CAAuthority, error)
	PrepareKeyImport(ctx context.Context, tenantID string, req CAKeyImportOfferRequest) (CAKeyImportOffer, error)
	ImportKey(ctx context.Context, tenantID string, req CAImportKeyRequest) (CAAuthority, error)
	PrepareExistingImportCSR(ctx context.Context, tenantID string, req CAPrepareExistingImportCSRRequest) (CAExistingImportCSR, error)
	GetExistingImportCSR(ctx context.Context, tenantID, ceremonyID string) (CAExistingImportCSR, error)
	CreateIntermediate(ctx context.Context, tenantID string, req CACreateIntermediateRequest) (CAAuthority, error)
	CreateOfflineIntermediateCSR(ctx context.Context, tenantID, caID string, req CACreateOfflineIntermediateCSRRequest) (CAIntermediateCSR, error)
	ImportOfflineIntermediate(ctx context.Context, tenantID, caID string, req CAImportOfflineIntermediateRequest) (CAAuthority, error)
	IssueIntermediateCSR(ctx context.Context, tenantID, caID string, req CAIssueIntermediateRequest) (CAIssuedIntermediate, error)
	IssueLeaf(ctx context.Context, tenantID, caID string, req CAIssueLeafRequest) (CAIssuedLeaf, error)
	// EvaluateLeaf decides a leaf request as IssueLeaf would, without signing
	// (A195).
	EvaluateLeaf(ctx context.Context, tenantID, caID string, req CAIssueLeafRequest) (CALeafEvaluation, error)
	PreviewRotation(ctx context.Context, tenantID, caID string, req CAAuthorityRotationRequest) (CAAuthorityRotationPlanPreview, error)
	RotateAuthority(ctx context.Context, tenantID, caID string, req CAAuthorityRotationRequest) (CAAuthorityRotation, error)
	RekeyAuthority(ctx context.Context, tenantID, caID string, req CAAuthorityRekeyRequest) (CAAuthorityRotation, error)
	RevokeAuthority(ctx context.Context, tenantID, caID string, req CAAuthorityRevokeRequest) (CAAuthorityRevocation, error)
	CrossSignAuthority(ctx context.Context, tenantID, caID string, req CACrossSignRequest) (CACrossSign, error)
	GetCrossSignReceipt(ctx context.Context, tenantID, ceremonyID string) (CACrossSign, error)
	ImportOfflineRootCrossSign(ctx context.Context, tenantID, caID string, req CAOfflineCrossSignImportRequest) (CACrossSign, error)
	RekeyOfflineRoot(ctx context.Context, tenantID, caID string, req CAOfflineRootRekeyRequest) (CAOfflineRootRekey, error)
	GetOfflineRootRekeyReceipt(ctx context.Context, tenantID, ceremonyID string) (CAOfflineRootRekey, error)
}

// WithCAHierarchy wires the served CA hierarchy surface. When unset, the routes
// fail closed with 503 instead of pretending CA creation is available.
func WithCAHierarchy(svc CAHierarchyService) Option {
	return func(c *config) { c.caHierarchy = svc }
}

type CASpec struct {
	CommonName          string   `json:"common_name"`
	Organization        string   `json:"organization,omitempty"`
	PermittedDNSDomains []string `json:"permitted_dns_domains"`
	MaxPathLen          int      `json:"max_path_len"`
	ExtendedKeyUsages   []string `json:"extended_key_usages"`
	TTLSeconds          int64    `json:"ttl_seconds"`
	SignatureAlgorithm  string   `json:"signature_algorithm"`
}

// MarshalJSON writes the two list fields as empty arrays when a spec never
// named any, so a response matches the document's non-nullable array types
// instead of answering null.
func (s CASpec) MarshalJSON() ([]byte, error) {
	type plain CASpec
	if s.PermittedDNSDomains == nil {
		s.PermittedDNSDomains = []string{}
	}
	if s.ExtendedKeyUsages == nil {
		s.ExtendedKeyUsages = []string{}
	}
	return json.Marshal(plain(s))
}

type CACeremonyStartRequest struct {
	// FindExistingRoot adds a read-only recovery lookup to the root preview.
	FindExistingRoot           bool   `json:"find_existing_root,omitempty"`
	Operation                  string `json:"operation"`
	ParentID                   string `json:"parent_id"`
	AuthorityID                string `json:"authority_id,omitempty"`
	DependentID                string `json:"dependent_id,omitempty"`
	ExpectedCertificateSHA256  string `json:"expected_certificate_sha256,omitempty"`
	RiskAccepted               bool   `json:"risk_accepted,omitempty"`
	CSRPem                     string `json:"csr_pem,omitempty"`
	CertificatePEM             string `json:"certificate_pem,omitempty"`
	TargetCertificatePEM       string `json:"target_certificate_pem,omitempty"`
	CrossCertificatePEM        string `json:"cross_certificate_pem,omitempty"`
	ReverseCrossCertificatePEM string `json:"reverse_cross_certificate_pem,omitempty"`
	Reason                     string `json:"reason,omitempty"`
	SignerHandle               string `json:"signer_handle,omitempty"`
	Threshold                  int    `json:"threshold"`
	Spec                       CASpec `json:"spec,omitempty"`
	// Principal, TrustDomain and ValidForSeconds name a
	// grant_upstream_standing_approval (OD-8): the SPIRE server's token
	// subject, the trust domain every signed CA must name, and how long the
	// approval lasts; Spec is the CA spec it signs under, its ttl_seconds the
	// longest lifetime.
	Principal       string `json:"principal,omitempty"`
	TrustDomain     string `json:"trust_domain,omitempty"`
	ValidForSeconds int64  `json:"valid_for_seconds,omitempty"`
}

// CACeremonyPlanAuthority is the non-secret identity of one existing authority
// referenced by an effect-free ceremony review. Certificate PEM and signer
// handles deliberately never cross this preview boundary.
type CACeremonyPlanAuthority struct {
	ID         string `json:"id"`
	CommonName string `json:"common_name"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
}

// CACeremonyPlanPreview is the server-owned answer to "what exactly will this
// CA ceremony prepare?" It is intentionally not durable state: successful
// preview writes no event, opens no ceremony, creates no signer handle, and
// contacts no external authority. The mutation still rechecks every condition.
type CACeremonyPlanPreview struct {
	RootReviewKey          string                   `json:"root_review_key,omitempty"`
	ExistingRootCeremony   *RootCeremonyReceipt     `json:"existing_root_ceremony,omitempty"`
	Capability             string                   `json:"capability"`
	Operation              string                   `json:"operation"`
	Ready                  bool                     `json:"ready"`
	RequestFingerprint     string                   `json:"request_fingerprint"`
	ApprovalThreshold      int                      `json:"approval_threshold"`
	RequiredPermission     string                   `json:"required_permission"`
	NormalizedSpec         CASpec                   `json:"normalized_spec"`
	Parent                 *CACeremonyPlanAuthority `json:"parent,omitempty"`
	Authority              *CACeremonyPlanAuthority `json:"authority,omitempty"`
	ReleaseReview          *CAReleaseCeremonyReview `json:"release_review,omitempty"`
	Changes                []string                 `json:"changes"`
	Risks                  []string                 `json:"risks"`
	VerificationSteps      []string                 `json:"verification_steps"`
	SensitiveInputs        []string                 `json:"sensitive_inputs"`
	PreviewWrites          []string                 `json:"preview_writes"`
	PreviewExternalEffects []string                 `json:"preview_external_effects"`
}

// RootCeremonyReceipt identifies the most recent matching ceremony opened by
// the authenticated operator. AuthorityID is read from the actual CA inventory.
type RootCeremonyReceipt struct {
	ID          string `json:"id"`
	Purpose     string `json:"purpose"`
	AuthorityID string `json:"authority_id,omitempty"`
}

// CAReleaseCeremonyReview is the public evidence a custodian sees before
// approving a historical managed-certificate disposition. A digest without
// these fields would not provide an informed two-person decision.
type CAReleaseCeremonyReview struct {
	KeyID              string     `json:"key_id"`
	CertificateID      string     `json:"certificate_id"`
	SourceEventID      string     `json:"source_event_id"`
	SourceSequence     uint64     `json:"source_sequence"`
	RevocationEventID  string     `json:"revocation_event_id,omitempty"`
	RevocationSequence uint64     `json:"revocation_sequence,omitempty"`
	Serial             string     `json:"serial"`
	CertificateSHA256  string     `json:"certificate_sha256"`
	Subject            string     `json:"subject,omitempty"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	Reason             string     `json:"reason"`
	RiskAccepted       bool       `json:"risk_accepted"`
}

type CACreateRootRequest struct {
	CeremonyID string `json:"ceremony_id"`
	Spec       CASpec `json:"spec"`
}

type CAImportOfflineRootRequest struct {
	CeremonyID     string `json:"ceremony_id"`
	CertificatePEM string `json:"certificate_pem"`
	Spec           CASpec `json:"spec"`
	// PossessionSignature is the offline root's signature, base64, over
	// crypto.OfflinePossessionMessage(CeremonyID), made where the root key
	// lives during the import ceremony. Without it the import records that
	// possession was not proven (eMudhra, Part 4).
	PossessionSignature string `json:"possession_signature,omitempty"`
}

type CAImportExistingRequest struct {
	CeremonyID     string `json:"ceremony_id"`
	CertificatePEM string `json:"certificate_pem"`
	SignerHandle   string `json:"signer_handle"`
	ParentID       string `json:"parent_id,omitempty"`
	Spec           CASpec `json:"spec"`
}

// CAPrepareExistingImportCSRRequest binds a new signer-held CA key to one
// reviewed external issuer chain before returning public signing material.
type CAPrepareExistingImportCSRRequest struct {
	CeremonyID     string `json:"ceremony_id"`
	CertificatePEM string `json:"certificate_pem"`
	ParentID       string `json:"parent_id,omitempty"`
	Spec           CASpec `json:"spec"`
}

type CAExistingImportCSR struct {
	CeremonyID   string `json:"ceremony_id"`
	ParentID     string `json:"parent_id,omitempty"`
	IssuerSHA256 string `json:"issuer_sha256"`
	CSRPem       string `json:"csr_pem"`
	SignerHandle string `json:"signer_handle"`
}

type CACreateIntermediateRequest struct {
	CeremonyID string `json:"ceremony_id"`
	ParentID   string `json:"parent_id"`
	Spec       CASpec `json:"spec"`
}

type CACreateOfflineIntermediateCSRRequest struct {
	CeremonyID string `json:"ceremony_id"`
	Spec       CASpec `json:"spec"`
}

type CAImportOfflineIntermediateRequest struct {
	CeremonyID     string `json:"ceremony_id"`
	CertificatePEM string `json:"certificate_pem"`
	Spec           CASpec `json:"spec"`
}

type CAIssueLeafRequest struct {
	CSRDER            []byte
	TTLSeconds        int64
	Usages            []string // requested key usages (Kubernetes spec.usages); narrows the issued EKUs
	Approval          *store.OperationApprovalUse
	ApprovedCAID      string
	ProfileName       string
	ProfileID         string
	ProfileVersion    int
	ProfileSpecDigest string
}

type CAAuthorityRotationRequest struct {
	SuccessorID string `json:"successor_id"`
	Reason      string `json:"reason,omitempty"`
}

// CAAuthorityRotationPlanPreview is the effect-free answer to "what will this
// rotation change?" It deliberately contains only public authority identity,
// never certificate PEM or signer handles. The mutation rechecks the same
// eligibility rules while holding both authority rows for update.
type CAAuthorityRotationPlanPreview struct {
	Capability             string                  `json:"capability"`
	Operation              string                  `json:"operation"`
	Ready                  bool                    `json:"ready"`
	RequestFingerprint     string                  `json:"request_fingerprint"`
	RequiredPermission     string                  `json:"required_permission"`
	Reason                 string                  `json:"reason"`
	Predecessor            CACeremonyPlanAuthority `json:"predecessor"`
	Successor              CACeremonyPlanAuthority `json:"successor"`
	Changes                []string                `json:"changes"`
	Risks                  []string                `json:"risks"`
	VerificationSteps      []string                `json:"verification_steps"`
	PreviewWrites          []string                `json:"preview_writes"`
	PreviewExternalEffects []string                `json:"preview_external_effects"`
}

type CAAuthorityRekeyRequest struct {
	CeremonyID string `json:"ceremony_id"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// CAKeyImportOfferRequest asks for the signer's one-time import key for an
// import_ca_key ceremony that reached quorum (A128): the same chain, profile and
// parent the ceremony approved.
type CAKeyImportOfferRequest struct {
	CeremonyID     string `json:"ceremony_id"`
	CertificatePEM string `json:"certificate_pem"`
	ParentID       string `json:"parent_id,omitempty"`
	Spec           CASpec `json:"spec"`
}

// CAKeyImportOffer transports the signer's signed recipient and policy to the
// operator. The operator verifies them with a separately pinned identity.
type CAKeyImportOffer struct {
	CeremonyID string `json:"ceremony_id"`
	crypto.AuthenticatedKeyImportOffer
}

// CAImportKeyRequest carries the sealed private key for an import_ca_key
// ceremony, with the chain, profile and parent it approved.
type CAImportKeyRequest struct {
	CeremonyID     string          `json:"ceremony_id"`
	CertificatePEM string          `json:"certificate_pem"`
	ParentID       string          `json:"parent_id,omitempty"`
	Spec           CASpec          `json:"spec"`
	SealedKey      json.RawMessage `json:"sealed_key,omitempty"`
	SealedKeyV2    []byte          `json:"sealed_key_v2"`
}

// CAAuthorityRevokeRequest executes a revoke_ca ceremony that reached quorum
// (A128). The reason must be the one the ceremony approved.
type CAAuthorityRevokeRequest struct {
	CeremonyID string `json:"ceremony_id"`
	Reason     string `json:"reason"`
}

// CAAuthorityRevocation is the result of revoking an authority's key: the
// authority as now recorded, the revocation, whether the signer itself reports
// the key revoked, and whether the authority's certificate was revoked on a
// managed parent's CRL. FollowUp names what remains outside trstctl's reach.
type CAAuthorityRevocation struct {
	Authority          CAAuthority `json:"authority"`
	Reason             string      `json:"reason"`
	RevokedAt          time.Time   `json:"revoked_at"`
	SignerRevoked      bool        `json:"signer_revoked"`
	ParentID           *string     `json:"parent_id,omitempty"`
	RevokedOnParentCRL bool        `json:"revoked_on_parent_crl"`
	CeremonyID         string      `json:"ceremony_id"`
	FollowUp           []string    `json:"follow_up"`
}

type CACrossSignRequest struct {
	CeremonyID     string `json:"ceremony_id"`
	CertificatePEM string `json:"certificate_pem"`
}

type CAOfflineCrossSignImportRequest struct {
	CeremonyID           string `json:"ceremony_id"`
	TargetCertificatePEM string `json:"target_certificate_pem"`
	CrossCertificatePEM  string `json:"cross_certificate_pem"`
}

type CAOfflineRootRekeyRequest struct {
	CeremonyID              string `json:"ceremony_id"`
	SuccessorCertificatePEM string `json:"successor_certificate_pem"`
	NewSignedByPreviousPEM  string `json:"new_signed_by_previous_pem"`
	PreviousSignedByNewPEM  string `json:"previous_signed_by_new_pem"`
	Reason                  string `json:"reason"`
	Spec                    CASpec `json:"spec"`
}

type CAIssueIntermediateRequest struct {
	CeremonyID string
	CSRDER     []byte
	Spec       CASpec
}

type caIssueLeafJSON struct {
	CSRPem      string   `json:"csr_pem"`
	TTLSeconds  int64    `json:"ttl_seconds"`
	Usages      []string `json:"usages,omitempty"`
	ProfileName string   `json:"profile_name,omitempty"`
}

type caIssueIntermediateJSON struct {
	CeremonyID string `json:"ceremony_id"`
	CSRPem     string `json:"csr_pem"`
	Spec       CASpec `json:"spec"`
}

type CAIntermediateCSR struct {
	CeremonyID   string `json:"ceremony_id"`
	ParentID     string `json:"parent_id"`
	CSRPem       string `json:"csr_pem"`
	SignerHandle string `json:"signer_handle"`
}

type CAKeyCeremony struct {
	ID        string `json:"id"`
	TenantID  string `json:"tenant_id"`
	Purpose   string `json:"purpose"`
	Threshold int    `json:"threshold"`
	Status    string `json:"status"`
	// Approvals tracks credit toward the threshold. One recorded approval
	// can satisfy the whole threshold under the single-operator exception.
	Approvals         int  `json:"approvals"`
	RecordedApprovals int  `json:"recorded_approvals"`
	SoleOperator      bool `json:"sole_operator,omitempty"`
	// QuorumMet says the ceremony has every approval it needs. While it is
	// pending it waits only for someone to create the authority it authorizes;
	// once completed, it records that the quorum was met. A cancelled ceremony
	// is never met.
	QuorumMet     bool                     `json:"quorum_met"`
	Opener        string                   `json:"opener,omitempty"`
	CreatedAt     time.Time                `json:"created_at"`
	ClosedAt      *time.Time               `json:"closed_at,omitempty"`
	ClosedBy      string                   `json:"closed_by,omitempty"`
	CloseReason   string                   `json:"close_reason,omitempty"`
	ReleaseReview *CAReleaseCeremonyReview `json:"release_review,omitempty"`
	// Review is what a custodian decides on, in plain fields.
	Review *CACeremonyReview `json:"review,omitempty"`
	// Notice says, while the ceremony waits, that it needs more people than the workspace knows
	// who can approve it.
	Notice string `json:"notice,omitempty"`
}

// CACeremonyReview is what a key ceremony's approval covers, read from the settings and the
// certificates that it binds. Only Reason is in the words of the person who opened it. An empty
// list is no limit, and so is a MaxPathLen of -1.
type CACeremonyReview struct {
	Operation           string   `json:"operation"`
	CommonName          string   `json:"common_name,omitempty"`
	Organization        string   `json:"organization,omitempty"`
	Authority           string   `json:"authority,omitempty"`
	Parent              string   `json:"parent,omitempty"`
	KeyAlgorithm        string   `json:"key_algorithm,omitempty"`
	TTLSeconds          int64    `json:"ttl_seconds,omitempty"`
	PermittedDNSDomains []string `json:"permitted_dns_domains"`
	MaxPathLen          *int     `json:"max_path_len,omitempty"`
	ExtendedKeyUsages   []string `json:"extended_key_usages"`
	OtherPermittedNames []string `json:"other_permitted_names"`
	ExcludedNames       []string `json:"excluded_names"`
	CertificateSHA256   string   `json:"certificate_sha256,omitempty"`
	PublicKeySHA256     string   `json:"public_key_sha256,omitempty"`
	NotAfter            string   `json:"not_after,omitempty"`
	// OutsideKey says that the certificate to be signed holds a key none of the
	// organization's authorities signs with.
	OutsideKey bool `json:"outside_key,omitempty"`
	// ApprovedRequest is what the ceremony was started with, so that whoever carries it out
	// types nothing again. It is absent for older ceremonies and for very long requests.
	ApprovedRequest *CACeremonyStartRequest `json:"approved_request,omitempty"`
	Principal       string                  `json:"principal,omitempty"`
	TrustDomain     string                  `json:"trust_domain,omitempty"`
	ValidForSeconds int64                   `json:"valid_for_seconds,omitempty"`
	Reason          string                  `json:"reason,omitempty"`
}

type caCeremonyCancelJSON struct {
	Reason string `json:"reason"`
}

type CAAuthority struct {
	ID                string     `json:"id"`
	TenantID          string     `json:"tenant_id"`
	ParentID          *string    `json:"parent_id,omitempty"`
	CommonName        string     `json:"common_name"`
	Kind              string     `json:"kind"`
	Status            string     `json:"status"`
	CertificatePEM    string     `json:"certificate_pem"`
	SignerHandle      string     `json:"signer_handle"`
	Serial            string     `json:"serial"`
	NotAfter          *time.Time `json:"not_after,omitempty"`
	MaxPathLen        int        `json:"max_path_len"`
	PermittedDNSNames []string   `json:"permitted_dns_names"`
	ExtendedKeyUsages []string   `json:"extended_key_usages"`
	ReplacesID        *string    `json:"replaces_id,omitempty"`
	// KeyAlgorithm is the authority certificate's public-key family as the
	// platform labels it (ecdsa-p256, ml-dsa-65, ...), read from the
	// certificate itself.
	KeyAlgorithm string    `json:"key_algorithm,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	// PossessionProof is how possession of the authority's key was
	// established by the call that created or imported it: one of the
	// CAPossession* values. That call's response and the creation event
	// carry it; listings omit it.
	PossessionProof string `json:"possession_proof,omitempty"`
	// RevokedAt and RevocationReason are set once the authority's key was
	// administratively revoked (status "revoked").
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	// LeafRevocationLinks, in listings, says whether certificates this
	// authority issues carry CRL and OCSP links; false means
	// ca.hierarchy_revocation_base_url is not set.
	LeafRevocationLinks *bool `json:"leaf_revocation_links,omitempty"`
}

// How possession of a CA key was established when an authority was created
// or imported (eMudhra, Part 4).
const (
	// CAPossessionSelfSignature: a root trstctl created; its self-signature,
	// made by the signer-held key, verifies under the certified key.
	CAPossessionSelfSignature = "self_signature"
	// CAPossessionSignerChallenge: the signer-held key signed a fresh
	// challenge that verified against the certified public key.
	CAPossessionSignerChallenge = "signer_challenge"
	// CAPossessionOfflineSignature: the offline root signed the import
	// ceremony's challenge where its key lives.
	CAPossessionOfflineSignature = "offline_signature"
	// CAPossessionNotProven: no proof was made, and the record says so
	// rather than claim possession.
	CAPossessionNotProven = "not_proven"
)

type CAAuthorityRotationIssuer struct {
	AuthorityID string `json:"authority_id"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	IssuePath   string `json:"issue_path"`
}

type CAAuthorityRotation struct {
	Predecessor     CAAuthority                 `json:"predecessor"`
	Successor       CAAuthority                 `json:"successor"`
	IssuePath       string                      `json:"issue_path"`
	ActiveIssuePath string                      `json:"active_issue_path"`
	OverlapIssuers  []CAAuthorityRotationIssuer `json:"overlap_issuers"`
}

type CACrossSign struct {
	IssuerAuthorityID string `json:"issuer_authority_id"`
	TargetSHA256      string `json:"target_sha256"`
	CertificatePEM    string `json:"certificate_pem"`
	CeremonyID        string `json:"ceremony_id"`
	Imported          bool   `json:"imported"`
}

type CAOfflineRootRekey struct {
	Rotation               CAAuthorityRotation `json:"rotation"`
	NewSignedByPreviousPEM string              `json:"new_signed_by_previous_pem"`
	PreviousSignedByNewPEM string              `json:"previous_signed_by_new_pem"`
	CeremonyID             string              `json:"ceremony_id"`
}

type CAIssuedLeaf struct {
	CertificatePEM string    `json:"certificate_pem"`
	Serial         string    `json:"serial"`
	NotAfter       time.Time `json:"not_after"`
}

// CALeafEvaluation is a CA authority's decision on a leaf request, made by the
// checks issuance makes without signing anything (A195). Reason says why a
// request would be refused. CAID is the authority that would sign: a
// superseded authority's active successor.
type CALeafEvaluation struct {
	Allowed             bool   `json:"allowed"`
	Reason              string `json:"reason,omitempty"`
	CAID                string `json:"ca_id"`
	EffectiveTTLSeconds int64  `json:"effective_ttl_seconds,omitempty"`
	// StateConflict marks a refusal that comes from the authority's state (a
	// revoked or retired CA) rather than from the request: issuance answers
	// 409 for it, not 400.
	StateConflict bool `json:"-"`
}

type CAIssuedIntermediate struct {
	CertificatePEM string    `json:"certificate_pem"`
	Serial         string    `json:"serial"`
	NotAfter       time.Time `json:"not_after"`
	// CertificateID is the certificate's record in the inventory, where it can be found and revoked.
	CertificateID string `json:"certificate_id"`
}

func (a *API) previewCACeremony(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	var req CACeremonyStartRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	ctx := r.Context()
	if req.FindExistingRoot {
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil || principal.Subject == "" || principal.TenantID != tenantID {
			a.writeProblem(w, problemUnauthorized())
			return
		}
		if req.Operation != "create_root" {
			a.writeError(w, errStatus(http.StatusBadRequest, "existing root lookup requires a root creation preview"))
			return
		}
		ctx = events.ContextWithActor(ctx, events.Actor{Subject: principal.Subject})
	}
	preview, err := a.caHierarchy.PreviewCeremony(ctx, tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

func (a *API) previewCAAuthorityRotation(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	var req CAAuthorityRotationRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.SuccessorID = strings.TrimSpace(req.SuccessorID)
	if req.SuccessorID == "" {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "successor_id is required"))
		return
	}
	if err := authorizeCARotationSuccessor(r.Context(), tenantID, req.SuccessorID); err != nil {
		a.writeError(w, err)
		return
	}
	preview, err := a.caHierarchy.PreviewRotation(r.Context(), tenantID, r.PathValue("id"), req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

//trstctl:mutation
func (a *API) createCACeremony(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CACeremonyStartRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.FindExistingRoot {
			return 0, nil, errStatus(http.StatusBadRequest, "existing root lookup is only available during preview")
		}
		c, err := a.caHierarchy.StartCeremony(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, c, nil
	})
}

func (a *API) listCACeremonies(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "pending" && status != "completed" && status != "cancelled" {
		a.writeError(w, errStatus(http.StatusBadRequest, "status must be pending, completed or cancelled"))
		return
	}
	items, err := a.caHierarchy.ListCeremonies(r.Context(), tenantID, status)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func (a *API) getCACeremony(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	c, err := a.caHierarchy.GetCeremony(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, c)
}

// caCeremonyApproveJSON is the optional body of a ceremony approval. The mark
// is how an opener asks to approve their own ceremony under single-operator
// standing.
type caCeremonyApproveJSON struct {
	SingleOperator bool `json:"single_operator,omitempty"`
}

//trstctl:mutation
func (a *API) approveCACeremony(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var body caCeremonyApproveJSON
		if err := decodeOptionalJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if body.SingleOperator && a.regulatedGovernance {
			return 0, nil, errStatus(http.StatusForbidden, "single-operator approval is not available under regulated governance")
		}
		c, err := a.caHierarchy.ApproveCeremony(ctx, tenantID, id, body.SingleOperator)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrCeremonySoleOperatorUnavailable):
				return 0, nil, a.soleOperatorUnavailable(ctx, tenantID, authz.ApprovalCACeremonies)
			case errors.Is(err, store.ErrCeremonySoleOperatorNotOpener):
				return 0, nil, errStatus(http.StatusForbidden, "single_operator is for the ceremony opener approving their own ceremony; approve without it")
			case errors.Is(err, store.ErrSelfApproval):
				return 0, nil, selfApprovalStatus(http.StatusConflict, "You opened this ceremony, so another custodian must approve it. They find it in the console under Certificate authorities, Lifecycle, or with trstctl-cli ca ceremonies list --status pending, and sign in with their own identity."+a.ceremonySoleOperatorHint(ctx, tenantID))
			}
			return 0, nil, err
		}
		return http.StatusOK, c, nil
	})
}

//trstctl:mutation
func (a *API) cancelCACeremony(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req caCeremonyCancelJSON
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" || len(reason) > 512 {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "reason must be 1-512 characters")
		}
		c, err := a.caHierarchy.CancelCeremony(ctx, tenantID, id, reason)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, c, nil
	})
}

func (a *API) listCAAuthorities(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	items, err := a.caHierarchy.ListAuthorities(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// Every authority carries its year-scale horizon (H5), so the console never
	// has to decide for itself whether a not_after two years out is fine.
	now := time.Now().UTC()
	out := make([]caAuthorityResponse, 0, len(items))
	for _, item := range items {
		resp := a.toCAAuthorityResponse(item, now)
		a.attachTruncatedLeaves(r.Context(), tenantID, &resp)
		out = append(out, resp)
	}
	if err := a.attachRolloverDrafts(r.Context(), tenantID, out); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: out})
}

//trstctl:mutation
func (a *API) createRootCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CACreateRootRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ca, err := a.caHierarchy.CreateRoot(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, ca, nil
	})
}

//trstctl:mutation
func (a *API) importOfflineRootCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAImportOfflineRootRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ca, err := a.caHierarchy.ImportOfflineRoot(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, ca, nil
	})
}

//trstctl:mutation
func (a *API) importExistingCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAImportExistingRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ca, err := a.caHierarchy.ImportExisting(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, ca, nil
	})
}

//trstctl:mutation
func (a *API) prepareExistingImportCSR(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAPrepareExistingImportCSRRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		csr, err := a.caHierarchy.PrepareExistingImportCSR(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, csr, nil
	})
}

func (a *API) getExistingImportCSR(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	csr, err := a.caHierarchy.GetExistingImportCSR(r.Context(), tenantID, r.PathValue("ceremony_id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, csr)
}

//trstctl:mutation
func (a *API) createIntermediateCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CACreateIntermediateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ca, err := a.caHierarchy.CreateIntermediate(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, ca, nil
	})
}

//trstctl:mutation
func (a *API) createOfflineIntermediateCSR(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CACreateOfflineIntermediateCSRRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		csr, err := a.caHierarchy.CreateOfflineIntermediateCSR(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, csr, nil
	})
}

//trstctl:mutation
func (a *API) importOfflineIntermediateCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAImportOfflineIntermediateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ca, err := a.caHierarchy.ImportOfflineIntermediate(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, ca, nil
	})
}

//trstctl:mutation
func (a *API) issueHierarchyIntermediateCSR(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req caIssueIntermediateJSON
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		block, _ := pem.Decode([]byte(req.CSRPem))
		if block == nil || block.Type != "CERTIFICATE REQUEST" {
			return 0, nil, errStatus(http.StatusBadRequest, "csr_pem must contain one CERTIFICATE REQUEST PEM block")
		}
		issued, err := a.caHierarchy.IssueIntermediateCSR(ctx, tenantID, id, CAIssueIntermediateRequest{
			CeremonyID: req.CeremonyID,
			CSRDER:     block.Bytes,
			Spec:       req.Spec,
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, issued, nil
	})
}

// evaluateHierarchyLeaf answers whether the authority would issue a leaf for
// the request, by the checks issuance makes, without signing or recording
// anything (A195). The Kubernetes agent's opt-in CSR approver asks it before
// it approves or denies.
func (a *API) evaluateHierarchyLeaf(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	var req caIssueLeafJSON
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	block, _ := pem.Decode([]byte(req.CSRPem))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		a.writeError(w, errStatus(http.StatusBadRequest, "csr_pem must contain one CERTIFICATE REQUEST PEM block"))
		return
	}
	if err := a.refuseOutsideTokenLimit(r.Context(), tenantID, r.PathValue("id"), req.ProfileName); err != nil {
		a.writeError(w, err)
		return
	}
	// The rule is the one the request names, else the token's, else the default rule of the
	// installation: the same rule that issuing applies.
	profileName := a.effectiveLeafProfile(r.Context(), req.ProfileName)
	ttlSeconds, err := a.leafLifetimeSeconds(r.Context(), tenantID, profileName, req.TTLSeconds)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if ttlSeconds, err = a.leafFallbackLifetimeSeconds(r, tenantID, profileName, ttlSeconds); err != nil {
		a.writeError(w, err)
		return
	}
	evaluation, err := a.caHierarchy.EvaluateLeaf(r.Context(), tenantID, r.PathValue("id"), CAIssueLeafRequest{
		CSRDER: block.Bytes, TTLSeconds: ttlSeconds, Usages: req.Usages, ProfileName: profileName,
	})
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, evaluation)
}

//trstctl:mutation
func (a *API) issueHierarchyLeaf(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req caIssueLeafJSON
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		issued, err := a.issueManagedLeaf(ctx, tenantID, id, req, r.URL.Query())
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, issued, nil
	})
}

// issueManagedLeaf issues one leaf from a managed CA under the issuance gate: the tenant policy,
// the profile's approval rules and the leaf evaluation all apply, whoever asks. query says whether
// the caller named the lifetime or only sent its own fallback (see fallbackLifetimeSeconds).
func (a *API) issueManagedLeaf(ctx context.Context, tenantID, id string, req caIssueLeafJSON, query url.Values) (CAIssuedLeaf, error) {
	block, _ := pem.Decode([]byte(req.CSRPem))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return CAIssuedLeaf{}, errStatus(http.StatusBadRequest, "csr_pem must contain one CERTIFICATE REQUEST PEM block")
	}
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || principal.Subject == "" {
		return CAIssuedLeaf{}, errStatus(http.StatusUnauthorized, "an authenticated issuer is required")
	}
	csr, err := crypto.InspectOpaqueCSR(block.Bytes)
	if err != nil {
		return CAIssuedLeaf{}, errStatus(http.StatusBadRequest, "csr_pem must contain a valid certificate request")
	}
	csr.Info = csrFacts(block.Bytes, csr.Info)
	if err := a.refuseOutsideTokenLimit(ctx, tenantID, id, req.ProfileName); err != nil {
		return CAIssuedLeaf{}, err
	}
	// The rule is the one the request names, else the token's, else the default rule of the
	// installation. Every check below, the signing included, applies that rule.
	profileName, err := a.ruleForUnnamedRequest(ctx, tenantID, a.effectiveLeafProfile(ctx, req.ProfileName))
	if err != nil {
		return CAIssuedLeaf{}, err
	}
	gate := a.gate
	if name := profileName; name != "" && name != gate.Profile {
		// Another profile sets the certificate's rules. It does not take away an approval that the
		// deployment's default profile asks for on this route.
		if a.orch != nil && gate.Profile != "" {
			standing, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, gate.Profile)
			var inactive *orchestrator.ProfileNotActiveError
			if err != nil && !errors.As(err, &inactive) {
				return CAIssuedLeaf{}, err
			}
			gate.RequireApproval = gate.RequireApproval || standing.RequiresApproval
		}
		gate.Profile = name
	}
	profileRequirement := orchestrator.ProfileApprovalRequirement{ProfileName: gate.Profile}
	if a.orch != nil && gate.Profile != "" {
		profileRequirement, err = a.orch.ProfileApprovalRequirementByName(ctx, tenantID, gate.Profile)
		if err != nil {
			return CAIssuedLeaf{}, err
		}
	}
	if err := a.protectNames(ctx, tenantID, &profileRequirement, askedInfoNames(csr.Info), false); err != nil {
		return CAIssuedLeaf{}, err
	}
	gate = gateWithProfileApproval(gate, profileRequirement)
	if gate.Policy != nil && strings.TrimSpace(gate.Profile) == "" {
		return CAIssuedLeaf{}, errStatus(http.StatusBadRequest, "managed CA issuance requires an active certificate profile")
	}
	if req.TTLSeconds == 0 && profileRequirement.ProfileID != "" {
		req.TTLSeconds = profileRequirement.EffectiveTTLSeconds
	}
	if req.TTLSeconds, err = fallbackLifetimeSeconds(query, profileRequirement, req.TTLSeconds); err != nil {
		return CAIssuedLeaf{}, err
	}
	csrDigest := crypto.SHA256Hex(block.Bytes)
	evaluation, err := a.caHierarchy.EvaluateLeaf(ctx, tenantID, id, CAIssueLeafRequest{
		CSRDER: block.Bytes, TTLSeconds: req.TTLSeconds, Usages: req.Usages, ProfileName: profileName,
	})
	if err != nil {
		return CAIssuedLeaf{}, err
	}
	if !evaluation.Allowed {
		if evaluation.StateConflict {
			return CAIssuedLeaf{}, errStatus(http.StatusConflict, evaluation.Reason)
		}
		return CAIssuedLeaf{}, errStatus(http.StatusBadRequest, evaluation.Reason)
	}
	intent := &ApprovalIntent{
		ResourceKind: "ca_authority", ResourceID: evaluation.CAID,
		// The evidence of this request is fixed by what an older replica checks, so the names
		// that the request stands for are said here, whole.
		ResourceName: managedLeafReview(evaluation.CAID, csr.Info, req.TTLSeconds, gate.Profile), FromState: "active", ToState: "issued", TargetVersion: 1,
		Reason: "managed CA leaf issuance",
		EvidenceRefs: caevent.ManagedLeafApprovalEvidence(csrDigest, req.TTLSeconds,
			gate.Profile, profileRequirement.ProfileID, profileRequirement.ProfileVersion,
			profileRequirement.ProfileSpecDigest, id, evaluation.CAID),
	}
	intent.Facts = append(intent.Facts, a.leafAsked(ctx, tenantID, evaluation.CAID, req.TTLSeconds, gate.Profile, csr.Info)...)
	asked := policy.RequestFrom(ctx)
	asked.SetCSR(csr.Info)
	asked.LifetimeHours = int((req.TTLSeconds + 3599) / 3600)
	asked.Issuer = &policy.IssuerFacts{Source: "private", ID: evaluation.CAID}
	authority, err := gate.checkWithApprovalScopeAttrs(policy.WithRequest(ctx, asked), principal, tenantID, evaluation.CAID, orchestrator.StateIssued,
		map[string]string{"issuer": evaluation.CAID, "profile": gate.Profile, "csr_sha256": csrDigest}, intent,
		a.leafGateScope(ctx, tenantID, id, evaluation.CAID, gate.Profile),
		map[string]any{"issuer_id": evaluation.CAID, "csr_sha256": csrDigest, "ttl_seconds": req.TTLSeconds,
			"dns_names": csr.Info.DNSNames, "ip_addresses": csr.Info.IPAddresses,
			"email_addresses": csr.Info.EmailAddresses, "uris": csr.Info.URIs,
			"requested_ekus": csr.Info.RequestedEKUs})
	if err != nil {
		var denial *gateError
		if errors.As(err, &denial) {
			if denial.approval != nil && profileRequirement.ProtectedBy != "" {
				denial.detail += ". " + profileRequirement.ProtectedBy
			}
			problem := errStatus(denial.status, denial.detail)
			problem.ext = approvalRefusalExtension("ca_leaf_approval_required", denial.approval, nil)
			return CAIssuedLeaf{}, problem
		}
		return CAIssuedLeaf{}, err
	}
	issueRequest := CAIssueLeafRequest{
		CSRDER:      block.Bytes,
		TTLSeconds:  req.TTLSeconds,
		Usages:      req.Usages,
		ProfileName: profileName,
	}
	if authority != nil {
		issueRequest.ApprovedCAID = evaluation.CAID
		issueRequest.ProfileName = gate.Profile
		issueRequest.ProfileID = profileRequirement.ProfileID
		issueRequest.ProfileVersion = profileRequirement.ProfileVersion
		issueRequest.ProfileSpecDigest = profileRequirement.ProfileSpecDigest
		issueRequest.Approval = &store.OperationApprovalUse{
			RequestID: authority.RequestID, IntentDigest: authority.IntentDigest,
			Requester: authority.Requester, ResourceKind: authority.ResourceKind,
			ResourceID: authority.ResourceID, Action: authority.Action,
			FromState: authority.FromState, ToState: authority.ToState,
			TargetVersion: authority.TargetVersion, RequiredApprovals: authority.RequiredApprovals,
			Reason: authority.Reason, EvidenceRefs: append([]string(nil), authority.EvidenceRefs...),
			Issuance: authority.Issuance,
		}
	}
	issued, err := a.caHierarchy.IssueLeaf(ctx, tenantID, id, issueRequest)
	if err != nil {
		return CAIssuedLeaf{}, err
	}
	return issued, nil
}

//trstctl:mutation
func (a *API) rotateCAAuthority(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAAuthorityRotationRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.SuccessorID = strings.TrimSpace(req.SuccessorID)
		if req.SuccessorID == "" {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "successor_id is required")
		}
		if err := authorizeCARotationSuccessor(ctx, tenantID, req.SuccessorID); err != nil {
			return 0, nil, err
		}
		rotation, err := a.caHierarchy.RotateAuthority(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, rotation, nil
	})
}

//trstctl:mutation
func (a *API) rekeyCAAuthority(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAAuthorityRekeyRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		rotation, err := a.caHierarchy.RekeyAuthority(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, rotation, nil
	})
}

// prepareCAKeyImport offers the signer's one-time import key for an approved
// import_ca_key ceremony (A128).
//
//trstctl:mutation
func (a *API) prepareCAKeyImport(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAKeyImportOfferRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		offer, err := a.caHierarchy.PrepareKeyImport(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, offer, nil
	})
}

// importCAKey takes a sealed CA private key into signer custody and binds the
// approved chain to it (A128).
//
//trstctl:mutation
func (a *API) importCAKey(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAImportKeyRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		authority, err := a.caHierarchy.ImportKey(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, authority, nil
	})
}

// revokeCAAuthority revokes a signer-backed authority's key after a revoke_ca
// ceremony reached quorum (A128).
//
//trstctl:mutation
func (a *API) revokeCAAuthority(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAAuthorityRevokeRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		result, err := a.caHierarchy.RevokeAuthority(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, result, nil
	})
}

//trstctl:mutation
func (a *API) crossSignCAAuthority(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CACrossSignRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		result, err := a.caHierarchy.CrossSignAuthority(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, result, nil
	})
}

func (a *API) getCACrossSignReceipt(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	receipt, err := a.caHierarchy.GetCrossSignReceipt(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok || !principal.Can(authz.IssuersRead, authz.Scope{TenantID: tenantID, Issuer: receipt.IssuerAuthorityID}) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "forbidden: requires issuers:read on cross-sign issuer"))
		return
	}
	a.writeJSON(w, http.StatusOK, receipt)
}

//trstctl:mutation
func (a *API) importOfflineRootCrossSign(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAOfflineCrossSignImportRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		result, err := a.caHierarchy.ImportOfflineRootCrossSign(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, result, nil
	})
}

//trstctl:mutation
func (a *API) rekeyOfflineRoot(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.caHierarchy == nil {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CAOfflineRootRekeyRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		result, err := a.caHierarchy.RekeyOfflineRoot(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, result, nil
	})
}

func (a *API) getOfflineRootRekeyReceipt(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	receipt, err := a.caHierarchy.GetOfflineRootRekeyReceipt(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok || !principal.Can(authz.IssuersRead, authz.Scope{TenantID: tenantID, Issuer: receipt.Rotation.Predecessor.ID}) ||
		!principal.Can(authz.IssuersRead, authz.Scope{TenantID: tenantID, Issuer: receipt.Rotation.Successor.ID}) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "forbidden: requires issuers:read on both re-key authorities"))
		return
	}
	a.writeJSON(w, http.StatusOK, receipt)
}

func authorizeCARotationSuccessor(ctx context.Context, tenantID, successorID string) error {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok {
		return errStatus(http.StatusUnauthorized, "missing authenticated principal")
	}
	target := authz.Scope{TenantID: tenantID, Issuer: successorID}
	if !principal.Can(authz.IssuersWrite, target) {
		return errStatus(http.StatusForbidden, "forbidden: requires issuers:write on successor authority")
	}
	return nil
}

func (a *API) writeCAHierarchyError(w http.ResponseWriter, err error) bool {
	var short *store.KeyCeremonyQuorumError
	switch {
	case errors.As(err, &short):
		// The count and the place are the whole answer; the wrapping chain only hides them.
		a.writeError(w, errStatusFrom(http.StatusConflict, short))
	case errors.Is(err, events.ErrEventIDIndexBehind):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"CA history is catching up; retry with the same Idempotency-Key"))
	case errors.Is(err, ErrCAImportSignerUpgrade):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"upgrade the isolated signer for authenticated CA key import"))
	case errors.Is(err, ErrCAImportSignerBusy):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"CA key import is temporarily unavailable; retry with the same Idempotency-Key"))
	case errors.Is(err, ErrCAHierarchyUnavailable):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "CA hierarchy surface is not enabled"))
	case errors.Is(err, ErrCAHierarchyInvalid):
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), ErrCAHierarchyInvalid.Error()+": ")))
	case errors.Is(err, ErrCAHierarchyConflict),
		errors.Is(err, store.ErrSelfApproval),
		errors.Is(err, store.ErrKeyCeremonyNotPending),
		errors.Is(err, store.ErrKeyCeremonyPurposeMismatch),
		errors.Is(err, store.ErrKeyCeremonyQuorumNotMet):
		a.writeError(w, errStatusFrom(http.StatusConflict, err))
	default:
		return false
	}
	return true
}

// A caller that names no lifetime still sends one, its own fallback, with ttl_is_default set.
// The profile's default_validity then replaces the fallback, never above ttl_max_seconds when
// that is set. A server of an older release ignores both and signs for the fallback, so the
// caller works against either.
func fallbackLifetimeSeconds(query url.Values, requirement orchestrator.ProfileApprovalRequirement, seconds int64) (int64, error) {
	if query.Get("ttl_is_default") != "true" || !requirement.DefaultValiditySet {
		return seconds, nil
	}
	chosen := requirement.EffectiveTTLSeconds
	if raw := query.Get("ttl_max_seconds"); raw != "" {
		ceiling, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || ceiling < 1 {
			return 0, errStatus(http.StatusBadRequest, "ttl_max_seconds must be a positive whole number of seconds")
		}
		chosen = min(chosen, ceiling)
	}
	return chosen, nil
}

// leafFallbackLifetimeSeconds applies fallbackLifetimeSeconds to the profile the request
// selects, or the served default profile as issuance does.
func (a *API) leafFallbackLifetimeSeconds(r *http.Request, tenantID, profileName string, seconds int64) (int64, error) {
	name := firstNonEmpty(profileName, a.gate.Profile)
	if r.URL.Query().Get("ttl_is_default") != "true" || name == "" || a.orch == nil {
		return seconds, nil
	}
	requirement, err := a.orch.ProfileApprovalRequirementByName(r.Context(), tenantID, name)
	if err != nil {
		return 0, err
	}
	return fallbackLifetimeSeconds(r.URL.Query(), requirement, seconds)
}

// leafLifetimeSeconds is the lifetime a managed-CA leaf request asks for: the one it
// names, or, when it names none and selects a certificate profile, the lifetime that
// profile gives (its default_validity, cut to its max_validity).
func (a *API) leafLifetimeSeconds(ctx context.Context, tenantID, profileName string, seconds int64) (int64, error) {
	profileName = strings.TrimSpace(profileName)
	if seconds != 0 || profileName == "" || a.orch == nil {
		return seconds, nil
	}
	requirement, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, profileName)
	if err != nil {
		return 0, err
	}
	return requirement.EffectiveTTLSeconds, nil
}

// managedLeafReview says what a certificate from a managed CA would certify, so that the
// second person does not approve the digest of a request.
func managedLeafReview(caID string, info crypto.CSRInfo, ttlSeconds int64, profileName string) string {
	var facts []string
	for _, fact := range []struct {
		name   string
		values []string
	}{
		{"common name", []string{info.CommonName}},
		{"DNS names", info.DNSNames},
		{"IP addresses", info.IPAddresses},
		{"email addresses", info.EmailAddresses},
		{"URIs", info.URIs},
		{"extended key usages", info.RequestedEKUs},
	} {
		if value := oneline.Text(strings.Join(fact.values, " "), math.MaxInt32); value != "" {
			facts = append(facts, fact.name+" "+value)
		}
	}
	return fmt.Sprintf("Certificate from %s for %d seconds, profile %s: %s", caID, ttlSeconds, profileName, strings.Join(facts, "; "))
}
