// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

const (
	// Independent tenant administrator review for a consequential MCP operation.
	MCPApprovalKind = "mcp_tool"
	// PKIEngineApprovalKind is a certificate request of the secret store's PKI engine.
	PKIEngineApprovalKind = "pki_engine"
	MCPApprovalAction     = "execute"

	// PAMPersonalMethod is the interactive proof reserved for a human request.
	PAMPersonalMethod = "browser_session"

	ApprovalStatusPending    = "pending"
	ApprovalStatusApproved   = "approved"
	ApprovalStatusDenied     = "denied"
	ApprovalStatusExpired    = "expired"
	ApprovalStatusSuperseded = "superseded"
	ApprovalStatusConsumed   = "consumed"

	ApprovalDecisionApprove = "approve"
	ApprovalDecisionDeny    = "deny"
)

var (
	ErrApprovalRequestNotFound        = errors.New("store: approval request not found")
	ErrApprovalDigestMismatch         = errors.New("store: approval intent digest mismatch")
	ErrApprovalSelfDecision           = errors.New("store: approval requester cannot decide their own request")
	ErrApprovalReviewerNotIndependent = errors.New("store: approval reviewer is not independent")
	// ErrApprovalNeedsSignedInPerson refuses the only operator's own approval when it does
	// not come from the browser where they signed in; see RequiresSignedInPerson.
	ErrApprovalNeedsSignedInPerson = errors.New("store: this approval needs the operator's signed-in browser session")
	// ErrApprovalSoleOperatorUnavailable refuses a requester's approval of
	// their own request when the tenant's single-operator mode is off or
	// another person can decide this kind of request.
	ErrApprovalSoleOperatorUnavailable = errors.New("store: single-operator approval is not available for this tenant")
	// ErrApprovalSoleOperatorNotRequester refuses a single-operator approval
	// from anyone but the request's own requester.
	ErrApprovalSoleOperatorNotRequester = errors.New("store: a single-operator approval is the requester's own")
	ErrApprovalExpired                  = errors.New("store: approval request expired")
	ErrApprovalSuperseded               = errors.New("store: approval request superseded")
	ErrApprovalConsumed                 = errors.New("store: approval authority already consumed")
	// ErrApprovalWithdrawn is the superseded refusal for a request its requester took back.
	// ErrApprovalNotWithdrawable refuses to withdraw a request that a reviewer denied.
	ErrApprovalNotWithdrawable = errors.New("store: a request that was denied cannot be withdrawn")
	ErrApprovalWithdrawn       = fmt.Errorf("%w: the requester withdrew it", ErrApprovalSuperseded)
	ErrApprovalDrifted         = errors.New("store: approval target version or state drifted")
	ErrApprovalNotReady        = errors.New("store: approval request has not reached quorum")
	// ErrApprovalDenied is the not-ready refusal for a request that a reviewer denied.
	ErrApprovalDenied = fmt.Errorf("%w: a reviewer denied it", ErrApprovalNotReady)
)

const pamAutoRuleReviewerEvidencePrefix = "pam-auto-reviewer:"

// PAMAutoRuleReviewerEvidence binds a rule's synthetic decision to the human
// reviewer who authored it in the immutable approval request.
func PAMAutoRuleReviewerEvidence(ruleID, author string) string {
	return pamAutoRuleReviewerEvidencePrefix + ruleID + ":" + author
}

func pamAutoRuleReviewer(refs []string) (synthetic, author string, ok bool) {
	for _, ref := range refs {
		value, matches := strings.CutPrefix(ref, pamAutoRuleReviewerEvidencePrefix)
		if !matches {
			continue
		}
		if ok {
			return "", "", false
		}
		ruleID, savedBy, separated := strings.Cut(value, ":")
		if !separated || ruleID == "" || savedBy == "" {
			return "", "", false
		}
		synthetic, author, ok = "auto-approval:"+ruleID, savedBy, true
	}
	return synthetic, author, ok
}

func hasPAMAutoRuleReviewerEvidence(refs []string) bool {
	for _, ref := range refs {
		if strings.HasPrefix(ref, pamAutoRuleReviewerEvidencePrefix) {
			return true
		}
	}
	return false
}

func (s *Store) sameApprovalReviewerTx(ctx context.Context, tx pgx.Tx, tenantID, left, right string) (bool, error) {
	if authz.SameApprovalPrincipal(left, right) {
		return true, nil
	}
	linked, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, left, []string{right})
	if err != nil || linked {
		return linked, err
	}
	return s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, right, []string{left})
}

// PAMAutoRuleReviewerConflictTx checks the exact author frozen with a rule's
// decision, including retained delegated-token relationships.
func (s *Store) PAMAutoRuleReviewerConflictTx(ctx context.Context, tx pgx.Tx, tenantID string, refs []string, approver string) (bool, error) {
	synthetic, author, ok := pamAutoRuleReviewer(refs)
	if !ok || approver == synthetic {
		return false, nil
	}
	return s.sameApprovalReviewerTx(ctx, tx, tenantID, author, approver)
}

// OperationApprovalRequest is the tenant-scoped projection of one immutable
// operation intent. ID and IntentDigest, together, are the capability reviewers
// decide and the eventual operation consumes. Resource/action alone is never
// authority because a later operation can have the same words.
type OperationApprovalRequest struct {
	ID            string
	TenantID      string
	IntentDigest  string
	ResourceKind  string
	ResourceID    string
	ResourceName  string
	Action        string
	Requester     string
	FromState     string
	ToState       string
	TargetVersion uint64
	Reason        string
	EvidenceRefs  []string
	// Facts is what a reviewer reads beside the request; no part of its digest.
	Facts             []string
	RequiredApprovals int
	ApprovalCount     int
	Status            string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	UpdatedAt         time.Time
	ConsumedAt        *time.Time
	ConsumedEventID   string
	// EndedReason is EndedReasonWithdrawn when the requester took the request back.
	EndedReason string
	// IntakeStanding is what the request's event recorded about the standing of an only
	// operator whose intake decision covers it: IntakeStandingConfirmed or IntakeStandingLapsed.
	// Empty on a request that no such decision covers, and on one recorded before this existed.
	IntakeStanding string
}

// Values of OperationApprovalRequest.IntakeStanding.
const (
	IntakeStandingConfirmed = "confirmed"
	IntakeStandingLapsed    = "lapsed"
)

// EndedReasonWithdrawn marks a request that its requester took back.
const EndedReasonWithdrawn = "withdrawn_by_requester"

// PersonalPAMApproval identifies the exact evidence set by the PAM service.
// Compare the whole reference so user-supplied notes and names never match.
func PersonalPAMApproval(kind, action string, evidence []string) bool {
	return kind == "pam" && action == "activate" && slices.Contains(evidence, "pam-attestor:"+PAMPersonalMethod)
}

// RequiresSignedInPerson holds for a request whose requester may be a program or a session
// left open: what an assistant asks for with a person's token, and a privileged session that
// rests on a personal sign-in. The only operator may decide these too, but in the browser
// where they signed in and never with a token.
func (r OperationApprovalRequest) RequiresSignedInPerson() bool {
	return r.ResourceKind == MCPApprovalKind || PersonalPAMApproval(r.ResourceKind, r.Action, r.EvidenceRefs)
}

// OperationApprovalDomainVisibility keeps the shared queue from flattening
// independent review authorities. A caller sees only the closed-set operation
// families for which the served API already proved its real domain permission.
// Unknown kind/action pairs match no family and therefore stay hidden until an
// explicit authorization mapping is added.
type OperationApprovalDomainVisibility struct {
	CertificateOperations   bool
	SecretOperations        bool
	ManagedKeyOperations    bool
	PAMOperations           bool
	SSHKRLOperations        bool
	CAOperations            bool
	AdministratorOperations bool
}

// OperationApprovalVisibilityFor says which families a caller may see, given a test for whether
// the caller holds a right. Each family is the requests whose kind the right decides
// (authz.ApprovalKindOf), so the queue lists a request to the people who can decide it.
func OperationApprovalVisibilityFor(holds func(authz.Permission) bool) OperationApprovalDomainVisibility {
	return OperationApprovalDomainVisibility{
		CertificateOperations:   holds(authz.CertsIssue),
		SecretOperations:        holds(authz.SecretsWrite),
		ManagedKeyOperations:    holds(authz.KeysApprove),
		PAMOperations:           holds(authz.AccessApprove),
		SSHKRLOperations:        holds(authz.SSHKRLAdopt),
		CAOperations:            holds(authz.IssuersWrite),
		AdministratorOperations: holds(authz.Wildcard),
	}
}

// AllOperationApprovalDomains is for trusted internal callers and tests that need
// the complete tenant projection. Served reviewer traffic constructs the narrower
// visibility from the authenticated principal instead.
func AllOperationApprovalDomains() OperationApprovalDomainVisibility {
	return OperationApprovalDomainVisibility{
		CertificateOperations:   true,
		SecretOperations:        true,
		ManagedKeyOperations:    true,
		PAMOperations:           true,
		SSHKRLOperations:        true,
		CAOperations:            true,
		AdministratorOperations: true,
	}
}

// OperationApprovalListOptions is a stable newest-first keyset page. CreatedAt
// alone is not unique, so the cursor binds both created_at and id.
type OperationApprovalListOptions struct {
	// RequestIDs restricts the review to the given notification page.
	// Nil uses the ordinary queue. An empty selection never widens access.
	RequestIDs     []string
	Status         string
	AfterCreatedAt *time.Time
	AfterID        string
	Limit          int
	Visibility     OperationApprovalDomainVisibility
}

// OperationApprovalDecision is one immutable principal decision over an exact
// request digest. EventID makes projection replay distinguish a retry from a
// conflicting second fact.
type OperationApprovalDecision struct {
	TenantID     string
	RequestID    string
	IntentDigest string
	Approver     string
	Decision     string
	Reason       string
	EventID      string
	DecidedAt    time.Time
	// Expected* bind compatibility routes to the object/action shown to the
	// reviewer. Empty means the canonical request-ID route was used.
	ExpectedResourceKind string
	ExpectedResourceID   string
	ExpectedAction       string
	// SoleOperator is the requester approving their own request under the
	// tenant's single-operator mode. It stands for the whole quorum.
	SoleOperator bool
	// SignedIn says that the approver decided in the browser session they signed in to.
	// Only a new decision needs it; a recorded one was checked when it was made.
	SignedIn bool
}

const (
	operationApprovalEvidenceProfileNamePrefix       = "profile:"
	operationApprovalEvidenceProfileIDPrefix         = "profile-id:"
	operationApprovalEvidenceProfileVersionPrefix    = "profile-version:"
	operationApprovalEvidenceProfileSpecDigestPrefix = "profile-spec-digest:"
	operationApprovalEvidenceRequestedTTLPrefix      = "issuance-requested-ttl-seconds:"
	operationApprovalEvidenceEffectiveTTLPrefix      = "issuance-effective-ttl-seconds:"
	// A244: what the approval saw the certificate going to and coming from.
	operationApprovalEvidenceDestinationTargetPrefix   = "issuance-destination-target:"
	operationApprovalEvidenceDestinationRevisionPrefix = "issuance-destination-revision:"
	operationApprovalEvidenceIssuerSourcePrefix        = "issuance-issuer-source:"
	operationApprovalEvidenceIssuerIDPrefix            = "issuance-issuer-id:"
	// A245-L5: what the identity itself put into the certificate.
	operationApprovalEvidenceIdentityDigestPrefix = "issuance-identity-sha256:"
)

// OperationApprovalIssuanceBinding is the exact certificate-policy revision and
// validity reviewed for one identity issuance. ProfileName by itself is only a
// display/routing label; ProfileID+Version+SpecDigest are the immutable semantics.
// RequestedTTLSeconds and EffectiveTTLSeconds are both carried so a future TTL
// clamp cannot silently turn the reviewed request into a different certificate.
type OperationApprovalIssuanceBinding struct {
	ProfileName         string `json:"profile_name,omitempty"`
	ProfileID           string `json:"profile_id,omitempty"`
	ProfileVersion      int    `json:"profile_version,omitempty"`
	ProfileSpecDigest   string `json:"profile_spec_digest,omitempty"`
	RequestedTTLSeconds int64  `json:"requested_ttl_seconds"`
	EffectiveTTLSeconds int64  `json:"effective_ttl_seconds"`
	// The destination (the deployment target and its configuration revision)
	// and the issuing authority the identity had when the approval was asked
	// for (A244). They travel only in the approval's evidence refs, which its
	// intent digest covers, so a changed destination or issuer supersedes the
	// approval; lifecycle event payloads keep their shape.
	DestinationTargetID string `json:"-"`
	DestinationRevision string `json:"-"`
	IssuerSource        string `json:"-"`
	IssuerID            string `json:"-"`
	// IdentityDigest is IdentityIssuanceDigest of the identity when the
	// approval was asked for (A245-L5): what the identity itself puts into
	// the certificate. Like the destination and issuer it travels only in the
	// evidence refs, so an identity that changes what it contributes
	// supersedes the approval, and any other identity event leaves it be.
	IdentityDigest string `json:"-"`
}

// EvidenceRefs returns the non-secret canonical approval evidence for this
// issuance binding. The operation-approval intent digest covers these refs.
func (b OperationApprovalIssuanceBinding) EvidenceRefs() ([]string, error) {
	if err := validateOperationApprovalIssuanceBinding(b); err != nil {
		return nil, err
	}
	refs := []string{
		operationApprovalEvidenceRequestedTTLPrefix + strconv.FormatInt(b.RequestedTTLSeconds, 10),
		operationApprovalEvidenceEffectiveTTLPrefix + strconv.FormatInt(b.EffectiveTTLSeconds, 10),
	}
	if b.ProfileName != "" {
		refs = append(refs, operationApprovalEvidenceProfileNamePrefix+b.ProfileName)
	}
	if b.ProfileID != "" {
		refs = append(refs,
			operationApprovalEvidenceProfileIDPrefix+b.ProfileID,
			operationApprovalEvidenceProfileVersionPrefix+strconv.Itoa(b.ProfileVersion),
			operationApprovalEvidenceProfileSpecDigestPrefix+b.ProfileSpecDigest,
		)
	}
	if b.DestinationTargetID != "" {
		refs = append(refs,
			operationApprovalEvidenceDestinationTargetPrefix+b.DestinationTargetID,
			operationApprovalEvidenceDestinationRevisionPrefix+b.DestinationRevision)
	}
	if b.IssuerSource != "" {
		refs = append(refs, operationApprovalEvidenceIssuerSourcePrefix+b.IssuerSource)
		if b.IssuerID != "" {
			refs = append(refs, operationApprovalEvidenceIssuerIDPrefix+b.IssuerID)
		}
	}
	if b.IdentityDigest != "" {
		refs = append(refs, operationApprovalEvidenceIdentityDigestPrefix+b.IdentityDigest)
	}
	return refs, nil
}

// BindsDestinationOrIssuer reports whether the binding names the identity's
// destination or issuing authority (A244) or what the identity contributes to
// the certificate (A245-L5): the parts ValidateIdentityDestinationApprovalBindingTx
// checks against the identity.
func (b OperationApprovalIssuanceBinding) BindsDestinationOrIssuer() bool {
	return b.DestinationTargetID != "" || b.IssuerSource != "" || b.IdentityDigest != ""
}

// OperationApprovalUse is embedded in the immutable event that performs the
// authorized mutation. Projecting that event marks the same request consumed in
// the caller's transaction, beside the domain read model and outbox intent.
type OperationApprovalUse struct {
	RequestID         string                            `json:"request_id"`
	IntentDigest      string                            `json:"intent_digest"`
	Requester         string                            `json:"requester"`
	ResourceKind      string                            `json:"resource_kind"`
	ResourceID        string                            `json:"resource_id"`
	Action            string                            `json:"action"`
	FromState         string                            `json:"from_state,omitempty"`
	ToState           string                            `json:"to_state,omitempty"`
	TargetVersion     uint64                            `json:"target_version"`
	RequiredApprovals int                               `json:"required_approvals"`
	Reason            string                            `json:"reason,omitempty"`
	EvidenceRefs      []string                          `json:"evidence_refs,omitempty"`
	Issuance          *OperationApprovalIssuanceBinding `json:"issuance,omitempty"`

	// approvedTargetPrivacyRecovery is an in-memory capability set only after
	// LockApprovedTargetFenceTx locks the exact consumed-event fence and proves
	// the SQL row is the privacy preparation's closed marker. It is never encoded
	// into an event, so replayed input cannot manufacture this bypass.
	approvedTargetPrivacyRecovery bool
}

// OperationApprovalAttempt contains the parts of a requester command that stay
// reconstructible after its target has already moved to the approved state. It is
// used only to recover a consumed result across the narrow receiver-commit / HTTP-
// result crash gap; it never makes pending or standing authority executable.
type OperationApprovalAttempt struct {
	ResourceKind         string
	ResourceID           string
	Action               string
	Requester            string
	ToState              string
	Reason               string
	IdempotencyKeyDigest string
	SubjectCSRDigest     string
}

const operationApprovalColumns = `
	r.id::text, r.tenant_id::text, r.intent_digest, r.resource_kind,
	r.resource_id, r.resource_name, r.action, r.requester, r.from_state,
	r.to_state, r.target_version, r.reason, r.evidence_refs,
	r.required_approvals,
	(SELECT count(*) FROM operation_approval_decisions d
	  WHERE d.tenant_id = r.tenant_id AND d.request_id = r.id AND d.decision = 'approve'),
	r.status, r.created_at, r.expires_at, r.updated_at, r.consumed_at,
	coalesce(r.consumed_event_id::text, ''), r.ended_reason, r.intake_standing, r.facts`

func scanOperationApproval(row pgx.Row) (OperationApprovalRequest, error) {
	var (
		out      OperationApprovalRequest
		version  int64
		evidence []byte
		facts    []byte
	)
	err := row.Scan(&out.ID, &out.TenantID, &out.IntentDigest, &out.ResourceKind,
		&out.ResourceID, &out.ResourceName, &out.Action, &out.Requester,
		&out.FromState, &out.ToState, &version, &out.Reason, &evidence,
		&out.RequiredApprovals, &out.ApprovalCount, &out.Status, &out.CreatedAt,
		&out.ExpiresAt, &out.UpdatedAt, &out.ConsumedAt, &out.ConsumedEventID, &out.EndedReason, &out.IntakeStanding, &facts)
	if err != nil {
		return OperationApprovalRequest{}, err
	}
	if version < 0 {
		return OperationApprovalRequest{}, fmt.Errorf("store: approval target version is negative")
	}
	out.TargetVersion = uint64(version)
	if len(evidence) > 0 {
		if err := json.Unmarshal(evidence, &out.EvidenceRefs); err != nil {
			return OperationApprovalRequest{}, fmt.Errorf("store: decode approval evidence refs: %w", err)
		}
	}
	if out.EvidenceRefs == nil {
		out.EvidenceRefs = []string{}
	}
	if len(facts) > 0 {
		if err := json.Unmarshal(facts, &out.Facts); err != nil {
			return OperationApprovalRequest{}, fmt.Errorf("store: decode approval facts: %w", err)
		}
	}
	return out, nil
}

// ApplyOperationApprovalRequestedTx is the only writer for the request read
// model. Replaying the identical event is a no-op; reusing its ID for different
// immutable content fails closed.
func (s *Store) ApplyOperationApprovalRequestedTx(ctx context.Context, tx pgx.Tx, r OperationApprovalRequest) error {
	if r.TargetVersion > math.MaxInt64 {
		return fmt.Errorf("store: approval target version exceeds PostgreSQL bigint")
	}
	targetVersion := int64(r.TargetVersion) // #nosec G115 -- the explicit MaxInt64 bound above prevents narrowing (CWE-190).
	evidence, err := json.Marshal(r.EvidenceRefs)
	if err != nil {
		return err
	}
	facts, err := json.Marshal(append([]string{}, r.Facts...))
	if err != nil {
		return err
	}
	if err := lockUpsertArbiterTx(ctx, tx, "operation_approval_requests", r.TenantID, r.ID); err != nil {
		return err
	}
	command, err := tx.Exec(ctx, `
		INSERT INTO operation_approval_requests
		       (tenant_id, id, intent_digest, resource_kind, resource_id,
		        resource_name, action, requester, from_state, to_state,
		        target_version, reason, evidence_refs, required_approvals,
		        status, created_at, expires_at, updated_at, intake_standing, facts)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
		        $11, $12, $13::jsonb, $14, 'pending', $15, $16, $15, $17, $18::jsonb)
		ON CONFLICT (tenant_id, id) DO NOTHING`,
		r.TenantID, r.ID, r.IntentDigest, r.ResourceKind, r.ResourceID,
		r.ResourceName, r.Action, r.Requester, r.FromState, r.ToState,
		targetVersion, r.Reason, evidence, r.RequiredApprovals,
		r.CreatedAt, r.ExpiresAt, r.IntakeStanding, string(facts))
	if err != nil {
		return err
	}
	if command.RowsAffected() == 0 {
		// An exact request-event replay is a real no-op. In particular, it must not
		// rewrite updated_at after later decision/consume events made the request
		// terminal. Validate every immutable field with PostgreSQL's own timestamptz
		// coercion, then leave the current row untouched.
		var exact bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
			  SELECT 1 FROM operation_approval_requests
			   WHERE tenant_id = $1 AND id = $2 AND intent_digest = $3
			     AND resource_kind = $4 AND resource_id = $5 AND resource_name = $6
			     AND action = $7 AND requester = $8 AND from_state = $9 AND to_state = $10
			     AND target_version = $11 AND reason = $12 AND evidence_refs = $13::jsonb
			     AND required_approvals = $14 AND created_at = $15 AND expires_at = $16
			)`, r.TenantID, r.ID, r.IntentDigest, r.ResourceKind, r.ResourceID,
			r.ResourceName, r.Action, r.Requester, r.FromState, r.ToState,
			targetVersion, r.Reason, evidence, r.RequiredApprovals,
			r.CreatedAt, r.ExpiresAt).Scan(&exact); err != nil {
			return err
		}
		if !exact {
			return fmt.Errorf("%w: approval request %s", ErrIdempotencyConflict, r.ID)
		}
		return nil
	}
	// A signing request that an approved issuance request's intake decision
	// already covers starts approved (signingIntakeApprovalTx).
	if intake, err := s.signingIntakeApprovalTx(ctx, tx, r); err != nil || !intake {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE operation_approval_requests SET status = 'approved'
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`, r.TenantID, r.ID)
	return err
}

// ApplyOperationApprovalDecisionTx applies a review using the current
// separation-of-duties rule.
func (s *Store) ApplyOperationApprovalDecisionTx(ctx context.Context, tx pgx.Tx, d OperationApprovalDecision) error {
	return s.applyOperationApprovalDecisionTx(ctx, tx, d, false)
}

// ApplyRecordedOperationApprovalDecisionTx projects a fact from the event log.
// The command checks the current principal rule before append. Older events
// retain the exact-subject rule so a rebuild can reproduce their recorded state.
func (s *Store) ApplyRecordedOperationApprovalDecisionTx(ctx context.Context, tx pgx.Tx, d OperationApprovalDecision) error {
	return s.applyOperationApprovalDecisionTx(ctx, tx, d, true)
}

func (s *Store) applyOperationApprovalDecisionTx(ctx context.Context, tx pgx.Tx, d OperationApprovalDecision, recorded bool) error {
	r, err := scanOperationApproval(tx.QueryRow(ctx,
		`SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
		  WHERE r.tenant_id = $1 AND r.id = $2 FOR UPDATE`, d.TenantID, d.RequestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrApprovalRequestNotFound
	}
	if err != nil {
		return err
	}
	if r.IntentDigest != d.IntentDigest {
		return ErrApprovalDigestMismatch
	}
	if d.Approver == "" {
		return ErrAnonymousIssuanceApproval
	}
	if d.SoleOperator && !recorded && !d.SignedIn && r.RequiresSignedInPerson() {
		return ErrApprovalNeedsSignedInPerson
	}
	if d.SoleOperator {
		// The one case a requester decides their own request: the tenant has
		// turned single-operator mode on and nobody else can operate it. The
		// recorded form is trusted as a fact; the live form is checked here,
		// under the request row's lock.
		if d.Decision != ApprovalDecisionApprove {
			return fmt.Errorf("store: a single-operator decision is an approval; withdraw the request instead of denying it")
		}
		if !recorded {
			own, err := s.OwnRequestTx(ctx, tx, d.TenantID, r.Requester, d.Approver)
			if err != nil {
				return err
			}
			if !own {
				return ErrApprovalSoleOperatorNotRequester
			}
			standing, err := s.RequestSingleOperatorStandingTx(ctx, tx, d.Approver, r)
			if err != nil {
				return err
			}
			if !standing {
				return ErrApprovalSoleOperatorUnavailable
			}
		}
	} else if r.Requester == d.Approver || (!recorded && authz.SameApprovalPrincipal(r.Requester, d.Approver)) {
		return ErrApprovalSelfDecision
	}
	if !recorded && !d.SoleOperator {
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, d.TenantID, r.Requester, []string{d.Approver})
		if err != nil {
			return err
		}
		if minter {
			return ErrApprovalSelfDecision
		}
		if err := s.CheckSigningReviewerTx(ctx, tx, r, d.Approver); err != nil {
			return err
		}
		conflict, err := s.PAMAutoRuleReviewerConflictTx(ctx, tx, d.TenantID, r.EvidenceRefs, d.Approver)
		if err != nil {
			return err
		}
		if conflict {
			return ErrApprovalReviewerNotIndependent
		}
	}
	if d.ExpectedResourceKind != "" && d.ExpectedResourceKind != r.ResourceKind ||
		d.ExpectedResourceID != "" && d.ExpectedResourceID != r.ResourceID ||
		d.ExpectedAction != "" && d.ExpectedAction != r.Action {
		return ErrApprovalDigestMismatch
	}
	if d.Decision != ApprovalDecisionApprove && d.Decision != ApprovalDecisionDeny {
		return fmt.Errorf("store: invalid approval decision %q", d.Decision)
	}
	// Projection catch-up can encounter this exact decision after the target
	// operation has already consumed the request inline. Recognize the immutable
	// event before consulting the request's current terminal status; replaying an
	// old fact must not try to grant authority again or poison the tail.
	if found, err := validateExistingOperationApprovalDecision(ctx, tx, d); err != nil {
		return err
	} else if found {
		return nil
	}
	if !d.DecidedAt.Before(r.ExpiresAt) {
		return ErrApprovalExpired
	}
	switch r.Status {
	case ApprovalStatusPending, ApprovalStatusApproved:
	case ApprovalStatusExpired:
		return ErrApprovalExpired
	case ApprovalStatusSuperseded:
		return ErrApprovalSuperseded
	case ApprovalStatusConsumed:
		return ErrApprovalConsumed
	default:
		return ErrApprovalNotReady
	}
	if err := lockUpsertArbiterTx(ctx, tx, "operation_approval_decisions", d.TenantID, d.RequestID, d.Approver); err != nil {
		return err
	}
	command, err := tx.Exec(ctx, `
		INSERT INTO operation_approval_decisions
		       (tenant_id, request_id, intent_digest, approver, decision,
		        reason, event_id, decided_at, sole_operator)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (tenant_id, request_id, approver) DO NOTHING`,
		d.TenantID, d.RequestID, d.IntentDigest, d.Approver, d.Decision,
		d.Reason, d.EventID, d.DecidedAt, d.SoleOperator)
	if err != nil {
		return err
	}
	if command.RowsAffected() == 0 {
		_, err := validateExistingOperationApprovalDecision(ctx, tx, d)
		return err
	}
	status := ApprovalStatusPending
	if d.Decision == ApprovalDecisionDeny {
		status = ApprovalStatusDenied
	} else if d.SoleOperator {
		status = ApprovalStatusApproved
	} else {
		var count int
		if recorded && !hasPAMAutoRuleReviewerEvidence(r.EvidenceRefs) {
			if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM operation_approval_decisions
			 WHERE tenant_id = $1 AND request_id = $2 AND decision = 'approve'`,
				d.TenantID, d.RequestID).Scan(&count); err != nil {
				return err
			}
		} else {
			var err error
			count, err = s.countIndependentOperationApprovalsTx(ctx, tx, d.TenantID, d.RequestID, r)
			if err != nil {
				return err
			}
		}
		if count >= r.RequiredApprovals {
			status = ApprovalStatusApproved
		}
	}
	_, err = tx.Exec(ctx, `
		UPDATE operation_approval_requests
		   SET status = $3, updated_at = $4
		 WHERE tenant_id = $1 AND id = $2`, d.TenantID, d.RequestID, status, d.DecidedAt)
	return err
}

// Retained decisions remain in the audit log but cannot supply live quorum
// when their reviewer minted a token for the requester's subject.
func (s *Store) countIndependentOperationApprovalsTx(ctx context.Context, tx pgx.Tx, tenantID, requestID string, request OperationApprovalRequest) (int, error) {
	rows, err := tx.Query(ctx, `SELECT approver, sole_operator FROM operation_approval_decisions
		WHERE tenant_id=$1 AND request_id=$2 AND decision='approve' ORDER BY approver LIMIT 1025`, tenantID, requestID)
	if err != nil {
		return 0, err
	}
	approvers := make([]string, 0)
	soleOperator := false
	for rows.Next() {
		var approver string
		var sole bool
		if err := rows.Scan(&approver, &sole); err != nil {
			rows.Close()
			return 0, err
		}
		soleOperator = soleOperator || sole
		approvers = append(approvers, approver)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(approvers) > 1024 {
		return 0, fmt.Errorf("store: operation approvals exceed review bound")
	}
	if soleOperator {
		// A recorded single-operator approval stands for the whole quorum.
		return max(request.RequiredApprovals, 1), nil
	}
	base := 0
	if intake, err := s.signingIntakeApprovalTx(ctx, tx, request); err != nil {
		return 0, err
	} else if intake {
		base = 1
	}
	if len(approvers) == 0 {
		return base, nil
	}
	applicants, err := signingApplicantsTx(ctx, tx, request)
	if err != nil {
		return 0, err
	}
	synthetic, author, hasRuleReviewer := pamAutoRuleReviewer(request.EvidenceRefs)
	autoPresent := false
	for _, approver := range approvers {
		if hasRuleReviewer && approver == synthetic {
			autoPresent = true
			break
		}
	}
	count := 0
	for _, approver := range approvers {
		principal := approver
		if strings.HasPrefix(approver, "auto-approval:") {
			if !hasRuleReviewer || approver != synthetic {
				continue
			}
			principal = author
		} else if autoPresent {
			conflict, err := s.sameApprovalReviewerTx(ctx, tx, tenantID, author, approver)
			if err != nil {
				return 0, err
			}
			if conflict {
				continue
			}
		}
		if authz.SameApprovalPrincipal(request.Requester, principal) {
			continue
		}
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, request.Requester, []string{principal})
		if err != nil {
			return 0, err
		}
		if minter {
			continue
		}
		conflict, err := s.signingReviewerConflictTx(ctx, tx, tenantID, applicants, principal)
		if err != nil {
			return 0, err
		}
		if !conflict {
			count++
		}
	}
	return base + count, nil
}

func validateExistingOperationApprovalDecision(ctx context.Context, tx pgx.Tx, d OperationApprovalDecision) (bool, error) {
	var eventID, digest, priorDecision, priorReason string
	var sameDecidedAt bool
	// timestamptz stores microseconds while the retained JSON event can carry
	// nanoseconds. Compare inside PostgreSQL so its parameter coercion applies to
	// both sides; a Go time.Time comparison would falsely reject that exact event
	// during restart catch-up.
	err := tx.QueryRow(ctx, `
		SELECT event_id::text, intent_digest, decision, reason, decided_at = $4
		  FROM operation_approval_decisions
		 WHERE tenant_id = $1 AND request_id = $2 AND approver = $3`,
		d.TenantID, d.RequestID, d.Approver, d.DecidedAt).Scan(
		&eventID, &digest, &priorDecision, &priorReason, &sameDecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if eventID != d.EventID || digest != d.IntentDigest ||
		priorDecision != d.Decision || priorReason != d.Reason || !sameDecidedAt {
		return true, fmt.Errorf("%w: approval decision for %s", ErrIdempotencyConflict, d.RequestID)
	}
	return true, nil
}

// MatchOperationApprovalDecisionCommandTx distinguishes an exact command replay
// from a second command by the same principal. DecidedAt is deliberately omitted:
// it is assigned by the first command and an identical retry cannot reproduce that
// clock reading. The event ID, digest, decision, and caller-supplied reason are the
// immutable command identity; the request row separately binds the expected target.
func (s *Store) MatchOperationApprovalDecisionCommandTx(ctx context.Context, tx pgx.Tx, d OperationApprovalDecision) (bool, error) {
	var eventID, digest, priorDecision, priorReason string
	err := tx.QueryRow(ctx, `
		SELECT event_id::text, intent_digest, decision, reason
		  FROM operation_approval_decisions
		 WHERE tenant_id = $1 AND request_id = $2 AND approver = $3`,
		d.TenantID, d.RequestID, d.Approver).Scan(
		&eventID, &digest, &priorDecision, &priorReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if eventID != d.EventID || digest != d.IntentDigest ||
		priorDecision != d.Decision || priorReason != d.Reason {
		return true, fmt.Errorf("%w: approval decision for %s", ErrIdempotencyConflict, d.RequestID)
	}
	return true, nil
}

// ApplyOperationApprovalStatusTx projects expiry/supersession. A terminal or
// consumed request never moves backward to a reusable state.
func (s *Store) ApplyOperationApprovalStatusTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, digest, status, endedReason string, at time.Time) error {
	if status != ApprovalStatusExpired && status != ApprovalStatusSuperseded {
		return fmt.Errorf("store: invalid approval terminal status %q", status)
	}
	command, err := tx.Exec(ctx, `
		UPDATE operation_approval_requests
		   SET status = $4, updated_at = $5, ended_reason = $6
		 WHERE tenant_id = $1 AND id = $2 AND intent_digest = $3
		   AND status IN ('pending', 'approved')`, tenantID, requestID, digest, status, at, endedReason)
	if err != nil {
		return err
	}
	if command.RowsAffected() == 0 {
		r, getErr := s.getOperationApprovalTx(ctx, tx, tenantID, requestID, false)
		if getErr != nil {
			return getErr
		}
		if r.IntentDigest != digest {
			return ErrApprovalDigestMismatch
		}
		if r.Status == status || r.Status == ApprovalStatusConsumed || r.Status == ApprovalStatusDenied {
			return nil
		}
		return ErrApprovalNotReady
	}
	return nil
}

func (s *Store) getOperationApprovalTx(ctx context.Context, tx pgx.Tx, tenantID, requestID string, lock bool) (OperationApprovalRequest, error) {
	locking := ""
	if lock {
		locking = " FOR UPDATE"
	}
	r, err := scanOperationApproval(tx.QueryRow(ctx,
		`SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
		  WHERE r.tenant_id = $1 AND r.id = $2`+locking, tenantID, requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperationApprovalRequest{}, ErrApprovalRequestNotFound
	}
	return r, err
}

// LatestOperationApprovalForResource reads the newest request that names one
// resource, or ErrApprovalRequestNotFound.
func (s *Store) LatestOperationApprovalForResource(ctx context.Context, tenantID, resourceKind, resourceID, action string) (OperationApprovalRequest, error) {
	var out OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanOperationApproval(tx.QueryRow(ctx,
			`SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
			  WHERE r.tenant_id = $1 AND r.resource_kind = $2 AND r.resource_id = $3 AND r.action = $4
			  ORDER BY r.created_at DESC, r.id LIMIT 1`, tenantID, resourceKind, resourceID, action))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrApprovalRequestNotFound
		}
		return err
	})
	return out, err
}

func (s *Store) GetOperationApproval(ctx context.Context, tenantID, requestID string) (OperationApprovalRequest, error) {
	var out OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = s.GetOperationApprovalTx(ctx, tx, tenantID, requestID)
		return err
	})
	return out, err
}

// GetOperationApprovalTx reads one exact approval through the caller's existing
// tenant transaction. Command paths use this after taking their scope advisory
// lock, so the not-found check and any replacement events share one serial order.
func (s *Store) GetOperationApprovalTx(ctx context.Context, tx pgx.Tx, tenantID, requestID string) (OperationApprovalRequest, error) {
	r, err := s.getOperationApprovalTx(ctx, tx, tenantID, requestID, false)
	if err != nil {
		return r, err
	}
	r.ApprovalCount, err = s.countIndependentOperationApprovalsTx(ctx, tx, tenantID, requestID, r)
	if r.Status == ApprovalStatusApproved && r.ApprovalCount < r.RequiredApprovals {
		r.Status = ApprovalStatusPending
	}
	return r, err
}

// GetOperationApprovalForUpdateTx holds the exact request row through final
// decision validation, event append, and projection. This closes the race where a
// supersession or consumption could commit after a command-side read but before
// its decision event was projected.
func (s *Store) GetOperationApprovalForUpdateTx(ctx context.Context, tx pgx.Tx, tenantID, requestID string) (OperationApprovalRequest, error) {
	r, err := s.getOperationApprovalTx(ctx, tx, tenantID, requestID, true)
	if err != nil {
		return r, err
	}
	r.ApprovalCount, err = s.countIndependentOperationApprovalsTx(ctx, tx, tenantID, requestID, r)
	if r.Status == ApprovalStatusApproved && r.ApprovalCount < r.RequiredApprovals {
		r.Status = ApprovalStatusPending
	}
	return r, err
}

// LockOperationApprovalScopeTx serializes every requester-side command that can
// replace live authority for one tenant/kind/resource/action/requester tuple. A
// database row cannot be locked when the first request does not exist, so this
// transaction-scoped advisory lock is the missing-row fence. Length-prefixing
// each untrusted field keeps different tuples from aliasing through delimiters.
func (s *Store) LockOperationApprovalScopeTx(ctx context.Context, tx pgx.Tx, tenantID, resourceKind, resourceID, action, requester string) error {
	if tenantID == "" || resourceKind == "" || resourceID == "" || action == "" || requester == "" {
		return errors.New("store: operation approval scope is incomplete")
	}
	lockKey := fmt.Sprintf("operation-approval-scope:v1|%d:%s|%d:%s|%d:%s|%d:%s|%d:%s",
		len(tenantID), tenantID, len(resourceKind), resourceKind, len(resourceID), resourceID,
		len(action), action, len(requester), requester)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return fmt.Errorf("store: lock operation approval scope: %w", err)
	}
	return nil
}

// ListOperationApprovals is the genuine reviewer queue. pending never includes
// already-expired rows, even if an expiry command has not yet projected their
// terminal status; time cannot turn an invalid grant back into authority.
func (s *Store) ListOperationApprovals(ctx context.Context, tenantID, status string, limit int) ([]OperationApprovalRequest, error) {
	return s.ListOperationApprovalsPage(ctx, tenantID, OperationApprovalListOptions{
		Status: status, Limit: limit, Visibility: AllOperationApprovalDomains(),
	})
}

// CountApprovalsForAdministrators counts the waiting requests that only an administrator may
// see: what an assistant asked for, and the release of an uncertain delivery.
func (s *Store) CountApprovalsForAdministrators(ctx context.Context, tenantID string) (int, error) {
	var waiting int
	err := s.tenantQueryRow(ctx, tenantID, `
		SELECT count(*) FROM operation_approval_requests
		 WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now() AND resource_kind IN ('mcp_tool', 'uncertain_delivery')`,
		[]any{tenantID}, func(row pgx.Row) error { return row.Scan(&waiting) })
	return waiting, err
}

// ListOperationApprovalsPage returns one tenant-scoped reviewer page. Status is
// evaluated using effective time, not only the last projected status: an approved
// row whose deadline passed appears under expired and can never leak through an
// approved filter. The visibility predicate is repeated in SQL and in the API so
// neither an adapter bug nor an unknown producer vocabulary broadens authority.
func (s *Store) ListOperationApprovalsPage(ctx context.Context, tenantID string, options OperationApprovalListOptions) ([]OperationApprovalRequest, error) {
	if options.Limit <= 0 || options.Limit > 500 {
		options.Limit = 200
	}
	if options.Visibility == (OperationApprovalDomainVisibility{}) {
		return []OperationApprovalRequest{}, nil
	}
	afterID := options.AfterID
	if options.AfterCreatedAt == nil {
		afterID = ZeroUUID
	}
	var out []OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// PostgreSQL's now() is fixed at transaction start. Use that same instant
		// when shaping effective status after the SQL filter so a request that
		// crosses its deadline while rows are being read cannot appear as
		// "expired" inside a pending/approved page.
		var (
			effectiveAt    time.Time
			scopedTenantID string
		)
		// WithTenant has already established this request's tenant-scoped RLS
		// transaction. Reading the transaction clock must not additionally require
		// a materialized tenants row: the authenticated blank-install journey can
		// legitimately reach an empty approval projection before any domain event
		// creates that row. Coupling the clock read to tenants turned an empty queue
		// into pgx.ErrNoRows and the served API translated that into a false 404.
		// Return the RLS GUC beside the clock and verify it before reading rows, so
		// this control query proves the transaction did not drift out of its tenant.
		if err := tx.QueryRow(ctx,
			`SELECT now(), COALESCE(current_setting('trstctl.tenant_id', true), '')`).Scan(
			&effectiveAt, &scopedTenantID); err != nil {
			return err
		}
		if scopedTenantID != tenantID {
			return fmt.Errorf("store: approval queue tenant scope mismatch")
		}
		// A signing request approved under an older version can still need
		// an independent vote. Page through candidates in the same key order
		// as the public cursor. Filter after counting, so neither queue loses
		// a request at a page boundary.
		for {
			rows, err := tx.Query(ctx, `
			SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
			 WHERE r.tenant_id = $1
			   AND ($10::uuid[] IS NULL OR r.id=ANY($10::uuid[]))
               AND CASE
			         WHEN $2 = '' THEN TRUE
			         WHEN $2 = 'pending' THEN r.expires_at > now() AND (
			           r.status = 'pending' OR
			           (r.status = 'approved' AND r.resource_kind = 'identity'
			            AND r.action = 'issue' AND r.from_state = 'requested'))
			         WHEN $2 = 'approved' THEN r.status = 'approved' AND r.expires_at > now()
			         WHEN $2 = 'expired' THEN r.status = 'expired'
			              OR (r.status IN ('pending', 'approved') AND r.expires_at <= now())
			         ELSE r.status = $2
			       END
			   AND ($3::timestamptz IS NULL OR r.created_at < $3
			        OR (r.created_at = $3 AND r.id < $4::uuid))
			   AND (
			        ($6 AND (
			          (r.resource_kind = 'identity' AND r.action IN ('issue', 'rotate', 'revoke', 'sign'))
			          OR (r.resource_kind = 'identity_profile' AND r.action = 'change')
			          OR (r.resource_kind = 'ca_authority' AND r.action = 'issue')
			          OR (r.resource_kind = 'revocation_set' AND r.action IN ('revoke_certificates', 'revoke_identities', 'hand_over_identities'))
			          OR (r.resource_kind = 'ephemeral' AND r.action = 'issue')
			          OR (r.resource_kind = 'pki_engine' AND r.action = 'issue')
			          OR (r.resource_kind = 'code_signing' AND r.action = 'sign')
			          OR (r.resource_kind IN ('migration_run', 'pqc_migration_run') AND r.action = 'start')
			          OR (r.resource_kind = 'ssh_trust_rollout' AND r.action = 'apply')
			          OR (r.resource_kind = 'adcs_request' AND r.action IN ('approve', 'deny'))
			          OR (r.resource_kind = 'mdm_device' AND r.action = 'check_in')
			          OR (r.resource_kind = 'mdm_check_in_wave' AND r.action = 'check_in')
			          OR (r.resource_kind = 'broker_agent' AND r.action = 'withdraw')
			        ))
			        OR ($7 AND r.resource_kind = 'secret' AND r.action IN ('create', 'rotate', 'recover', 'delete', 'undelete'))
			        OR ($7 AND r.resource_kind = 'secret_promotion' AND r.action = 'promote')
			        OR ($7 AND r.resource_kind = 'secret_scoped_sync' AND r.action = 'apply')
		        OR ($8 AND r.resource_kind = 'managed_key'
		             AND r.action IN ('managedkey:rotate', 'managedkey:revoke', 'managedkey:zeroize'))
		        OR ($8 AND r.resource_kind = 'code_signing'
		             AND r.action IN ('csr', 'issue_certificate', 'attach_certificate', 'detach_certificate', 'disable_key', 'enable_key', 'create_key', 'exchange_key'))
			        OR ($9 AND (
			          (r.resource_kind = 'pam' AND r.action = 'activate')
			          OR (r.resource_kind = 'pam_command' AND r.action = 'execute')
			          OR (r.resource_kind = 'pam_service_reconcile' AND r.action = 'reconcile')
			          OR (r.resource_kind = 'cloud_machine' AND r.action IN ('revoke_key','tighten_policy','replace_key'))
			          OR (r.resource_kind = 'pam_checkout' AND r.action = 'reveal')
			          OR (r.resource_kind = 'pam_import' AND r.action = 'import')
			          OR (r.resource_kind = 'pam_account' AND r.action IN ('reassign','rotate_disable'))
			          OR (r.resource_kind = 'broker_agent' AND r.action IN ('register','change','release'))
			        ))
			        OR ($11 AND r.resource_kind = 'ssh_krl_adoption' AND r.action = 'adopt')
			        OR ($13 AND r.resource_kind = 'revocation_set' AND r.action = 'revoke_ca_certificates')
			        OR ($12 AND (
			          (r.resource_kind = 'uncertain_delivery' AND r.action = 'release')
			          OR (r.resource_kind = 'mcp_tool' AND r.action = 'execute')
			        ))
		       )
			 ORDER BY r.created_at DESC, r.id DESC LIMIT $5`,
				tenantID, options.Status, options.AfterCreatedAt, afterID, options.Limit,
				options.Visibility.CertificateOperations, options.Visibility.SecretOperations,
				options.Visibility.ManagedKeyOperations, options.Visibility.PAMOperations, options.RequestIDs,
				options.Visibility.SSHKRLOperations, options.Visibility.AdministratorOperations, options.Visibility.CAOperations)
			if err != nil {
				return err
			}
			page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (OperationApprovalRequest, error) {
				return scanOperationApproval(row)
			})
			if err != nil {
				return err
			}
			for _, r := range page {
				active := r.Status == ApprovalStatusPending || r.Status == ApprovalStatusApproved
				if active && !effectiveAt.Before(r.ExpiresAt) {
					r.Status = ApprovalStatusExpired
				} else if active && r.ApprovalCount > 0 {
					r.ApprovalCount, err = s.countIndependentOperationApprovalsTx(ctx, tx, tenantID, r.ID, r)
					if err != nil {
						return err
					}
					if r.Status == ApprovalStatusApproved && r.ApprovalCount < r.RequiredApprovals {
						r.Status = ApprovalStatusPending
					}
				}
				if options.Status == "" || r.Status == options.Status {
					out = append(out, r)
					if len(out) == options.Limit {
						return nil
					}
				}
			}
			if len(page) < options.Limit {
				return nil
			}
			last := page[len(page)-1]
			options.AfterCreatedAt, afterID = &last.CreatedAt, last.ID
		}
	})
	if out == nil {
		out = []OperationApprovalRequest{}
	}
	return out, err
}

// ListOpenOperationApprovalsRequestedBy returns the requests a person opened
// that still wait or still carry an unused approval, oldest first. Offboarding
// withdraws them.
func (s *Store) ListOpenOperationApprovalsRequestedBy(ctx context.Context, tenantID, requester string, limit int) ([]OperationApprovalRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	var out []OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
			 WHERE r.tenant_id = $1 AND r.requester = $2
			   AND r.status IN ('pending', 'approved') AND r.expires_at > now()
			 ORDER BY r.created_at, r.id LIMIT $3`, tenantID, requester, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OperationApprovalRequest, error) {
			return scanOperationApproval(row)
		})
		return err
	})
	return out, err
}

// ApprovedKeyCompromiseEventIDs are the events that spent an approval to revoke identityID for a
// compromised key under one request key, the oldest first. A request key is bound to one request, so
// there is one at most; the caller checks what the event holds.
func (s *Store) ApprovedKeyCompromiseEventIDs(ctx context.Context, tenantID, identityID, requestKeyDigest string) ([]string, error) {
	var ids []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT consumed_event_id::text FROM operation_approval_requests
			 WHERE tenant_id = $1 AND resource_kind = 'identity' AND resource_id = $2
			   AND action = 'revoke' AND to_state = 'revoked' AND reason = 'keyCompromise'
			   AND status = 'consumed' AND consumed_event_id IS NOT NULL
			   AND evidence_refs @> jsonb_build_array($3::text)
			 ORDER BY consumed_at, id LIMIT 4`, tenantID, identityID, "idempotency-key-sha256:"+requestKeyDigest)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return ids, err
}

// ConsumedOperationApprovalForAttempt finds the one already-spent authority for
// an exact requester attempt. It intentionally excludes every pending/approved
// request: callers may use the result only to reconstruct an operation that has
// already committed, never to grant fresh execution. A raw Idempotency-Key is not
// stored here: the caller supplies its non-secret digest and, when present, the
// caller's CSR digest. Mutable policy-derived evidence (for example profile labels)
// remains authoritative on the original request and is deliberately not re-derived.
func (s *Store) ConsumedOperationApprovalForAttempt(ctx context.Context, tenantID string, attempt OperationApprovalAttempt) (OperationApprovalRequest, bool, error) {
	attempt.ResourceKind = strings.TrimSpace(attempt.ResourceKind)
	attempt.ResourceID = strings.TrimSpace(attempt.ResourceID)
	attempt.Action = strings.TrimSpace(attempt.Action)
	// Secret approval subjects are exact sealed fence actors. A retry must
	// look up that exact subject, including any edge whitespace.
	if attempt.ResourceKind != "secret" {
		attempt.Requester = strings.TrimSpace(attempt.Requester)
	}
	attempt.ToState = strings.TrimSpace(attempt.ToState)
	attempt.Reason = strings.TrimSpace(attempt.Reason)
	attempt.IdempotencyKeyDigest = strings.TrimSpace(attempt.IdempotencyKeyDigest)
	attempt.SubjectCSRDigest = strings.TrimSpace(attempt.SubjectCSRDigest)
	if tenantID == "" || attempt.ResourceKind == "" || attempt.ResourceID == "" ||
		attempt.Action == "" || strings.TrimSpace(attempt.Requester) == "" || attempt.ToState == "" ||
		attempt.IdempotencyKeyDigest == "" {
		return OperationApprovalRequest{}, false, errors.New("store: consumed approval attempt is incomplete")
	}
	idempotencyEvidence := "idempotency-key-sha256:" + attempt.IdempotencyKeyDigest
	csrEvidence := ""
	if attempt.SubjectCSRDigest != "" {
		csrEvidence = "csr-sha256:" + attempt.SubjectCSRDigest
	}

	var matches []OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
			 WHERE r.tenant_id = $1 AND r.resource_kind = $2 AND r.resource_id = $3
			   AND r.action = $4 AND r.requester = $5
			   AND r.to_state = $6 AND r.reason = $7
			   AND r.evidence_refs @> jsonb_build_array($8::text)
			   AND (
			       ($9 <> '' AND r.evidence_refs @> jsonb_build_array($9::text))
			       OR ($9 = '' AND NOT EXISTS (
			           SELECT 1 FROM jsonb_array_elements_text(r.evidence_refs) AS evidence(value)
			            WHERE evidence.value LIKE 'csr-sha256:%'
			       ))
			   )
			   AND r.status = 'consumed' AND r.consumed_event_id IS NOT NULL
			 ORDER BY r.consumed_at DESC, r.id
			 LIMIT 2`, tenantID, attempt.ResourceKind, attempt.ResourceID,
			attempt.Action, attempt.Requester, attempt.ToState, attempt.Reason,
			idempotencyEvidence, csrEvidence)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			match, err := scanOperationApproval(rows)
			if err != nil {
				return err
			}
			matches = append(matches, match)
		}
		return rows.Err()
	})
	if err != nil {
		return OperationApprovalRequest{}, false, err
	}
	if len(matches) == 0 {
		return OperationApprovalRequest{}, false, nil
	}
	if len(matches) != 1 {
		return OperationApprovalRequest{}, false,
			fmt.Errorf("%w: multiple consumed approvals match one requester attempt", ErrIdempotencyConflict)
	}
	return matches[0], true, nil
}

// ActiveOperationApprovalsForScope returns only live authority for the exact
// requester/resource/action tuple. It is used to supersede an older digest when
// a new target version is requested.
func (s *Store) ActiveOperationApprovalsForScope(ctx context.Context, tenantID, resourceKind, resourceID, action, requester string) ([]OperationApprovalRequest, error) {
	var out []OperationApprovalRequest
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = s.ActiveOperationApprovalsForScopeTx(ctx, tx, tenantID,
			resourceKind, resourceID, action, requester)
		return err
	})
	return out, err
}

// ActiveOperationApprovalsForScopeTx returns and row-locks every live request in
// the caller's already scope-locked transaction. Row locks keep a concurrent
// reviewer/consumer from changing an old request between this read and its
// supersession event projection.
func (s *Store) ActiveOperationApprovalsForScopeTx(ctx context.Context, tx pgx.Tx, tenantID, resourceKind, resourceID, action, requester string) ([]OperationApprovalRequest, error) {
	rows, err := tx.Query(ctx, `
		SELECT `+operationApprovalColumns+` FROM operation_approval_requests r
		 WHERE r.tenant_id = $1 AND r.resource_kind = $2 AND r.resource_id = $3
		   AND r.action = $4 AND r.requester = $5
		   AND r.status IN ('pending', 'approved')
		 ORDER BY r.created_at, r.id
		 FOR UPDATE OF r`, tenantID, resourceKind, resourceID, action, requester)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OperationApprovalRequest
	for rows.Next() {
		r, err := scanOperationApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ApprovalKeyNamesAnotherCall reports whether requester already asked for approval of
// another call under the idempotency key that keyRef names. callRef is the evidence that
// identifies the exact call. Only the requests to run a call count: the operation's own
// approval of the same call records the same key.
func (s *Store) ApprovalKeyNamesAnotherCall(ctx context.Context, tenantID, requester, keyRef, callRef string) (bool, error) {
	var found bool
	err := s.tenantQueryRow(ctx, tenantID, `SELECT EXISTS (
		SELECT 1 FROM operation_approval_requests
		 WHERE tenant_id = $1 AND requester = $2 AND resource_kind = $5
		   AND evidence_refs ? $3::text AND NOT evidence_refs ? $4::text)`,
		[]any{tenantID, requester, keyRef, callRef, MCPApprovalKind}, func(row pgx.Row) error { return row.Scan(&found) })
	return found, err
}

// IdentityApprovalTargetRead is the question that IdentityApprovalTarget asks (WithUpcomingReads).
func IdentityApprovalTargetRead(tenantID, identityID string) TenantRead {
	return TenantRead{sql: identityApprovalTargetSQL, args: []any{tenantID, identityID}}
}

// IdentityApprovalTarget returns the lifecycle state and immutable projection
// sequence an identity approval must bind. Sequence 0 is the created-but-never-
// transitioned state. The transaction form locks the identity row so a target
// event can validate, append, project, enqueue, and consume without a second
// lifecycle command slipping between those steps.
func (s *Store) IdentityApprovalTarget(ctx context.Context, tenantID, identityID string) (Identity, uint64, error) {
	var (
		identity Identity
		version  uint64
	)
	err := s.tenantQueryRow(ctx, tenantID, identityApprovalTargetSQL, []any{tenantID, identityID}, func(row pgx.Row) error {
		var err error
		identity, version, err = scanIdentityApprovalTarget(row)
		return err
	})
	return identity, version, err
}

func (s *Store) IdentityApprovalTargetTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, lock bool) (Identity, uint64, error) {
	locking := ""
	if lock {
		locking = " FOR UPDATE OF i"
	}
	return scanIdentityApprovalTarget(tx.QueryRow(ctx, identityApprovalTargetSQL+locking, tenantID, identityID))
}

// identityApprovalTargetSQL reads an identity ($2) of a tenant ($1) with its
// lifecycle version: the highest sequence of its projected transitions.
const identityApprovalTargetSQL = `
		SELECT i.id::text, i.tenant_id::text, i.kind, i.name, i.owner_id::text,
		       i.issuer_id::text, i.status, i.not_before, i.not_after,
		       i.attributes, i.created_at,
		       coalesce((SELECT max(t.seq) FROM identity_transitions t
		                  WHERE t.tenant_id = i.tenant_id AND t.identity_id = i.id), 0)
		  FROM identities i
		 WHERE i.tenant_id = $1 AND i.id = $2`

func scanIdentityApprovalTarget(row pgx.Row) (Identity, uint64, error) {
	var (
		identity Identity
		kind     string
		attrs    []byte
		version  int64
	)
	err := row.Scan(&identity.ID, &identity.TenantID, &kind,
		&identity.Name, &identity.OwnerID, &identity.IssuerID, &identity.Status,
		&identity.NotBefore, &identity.NotAfter, &attrs, &identity.CreatedAt, &version)
	if err != nil {
		return Identity{}, 0, err
	}
	if version < 0 {
		return Identity{}, 0, fmt.Errorf("store: identity lifecycle version is negative")
	}
	identity.Kind = IdentityKind(kind)
	identity.Attributes = attrs
	return identity, uint64(version), nil
}

// ValidateOperationApprovalUseTx locks and validates the exact one-shot grant.
// Call it before appending the target event; ConsumeOperationApprovalTx then runs
// while the same row lock is held, after projecting that event.
func (s *Store) ValidateOperationApprovalUseTx(ctx context.Context, tx pgx.Tx, tenantID string, use OperationApprovalUse, now time.Time) (OperationApprovalRequest, error) {
	r, err := s.getOperationApprovalTx(ctx, tx, tenantID, use.RequestID, true)
	if err != nil {
		return OperationApprovalRequest{}, err
	}
	r.ApprovalCount, err = s.countIndependentOperationApprovalsTx(ctx, tx, tenantID, use.RequestID, r)
	if err != nil {
		return OperationApprovalRequest{}, err
	}
	if err := validateOperationApprovalUseBinding(r, use); err != nil {
		return OperationApprovalRequest{}, err
	}
	if !now.Before(r.ExpiresAt) || r.Status == ApprovalStatusExpired {
		return OperationApprovalRequest{}, ErrApprovalExpired
	}
	switch r.Status {
	case ApprovalStatusApproved:
		if r.ApprovalCount < r.RequiredApprovals {
			return OperationApprovalRequest{}, ErrApprovalNotReady
		}
		return r, nil
	case ApprovalStatusSuperseded:
		if r.EndedReason == EndedReasonWithdrawn {
			return OperationApprovalRequest{}, ErrApprovalWithdrawn
		}
		return OperationApprovalRequest{}, ErrApprovalSuperseded
	case ApprovalStatusConsumed:
		return OperationApprovalRequest{}, ErrApprovalConsumed
	case ApprovalStatusDenied:
		return OperationApprovalRequest{}, ErrApprovalDenied
	default:
		return OperationApprovalRequest{}, ErrApprovalNotReady
	}
}

// ConsumeOperationApprovalTx makes the exact authority single-use. Replaying the
// same target event is idempotent; a different event can never reuse the grant.
func (s *Store) ConsumeOperationApprovalTx(ctx context.Context, tx pgx.Tx, tenantID string, use OperationApprovalUse, eventID string, at time.Time) error {
	r, err := s.getOperationApprovalTx(ctx, tx, tenantID, use.RequestID, true)
	if err != nil {
		return err
	}
	if bindingErr := validateOperationApprovalUseBinding(r, use); bindingErr != nil {
		if !use.approvedTargetPrivacyRecovery || r.Status != ApprovalStatusConsumed ||
			r.ConsumedEventID != eventID {
			return bindingErr
		}
		if err := validatePreparedApprovedTargetPrivacyUse(r, use); err != nil {
			return err
		}
		return nil
	}
	if r.Status == ApprovalStatusConsumed {
		if r.ConsumedEventID == eventID {
			return nil
		}
		return ErrApprovalConsumed
	}
	if _, err := s.ValidateOperationApprovalUseTx(ctx, tx, tenantID, use, at); err != nil {
		return err
	}
	command, err := tx.Exec(ctx, `
		UPDATE operation_approval_requests
		   SET status = 'consumed', consumed_at = $5, consumed_event_id = $4,
		       updated_at = $5
		 WHERE tenant_id = $1 AND id = $2 AND intent_digest = $3
		   AND status = 'approved'`, tenantID, use.RequestID, use.IntentDigest, eventID, at)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrApprovalConsumed
	}
	return nil
}

// ReleaseOperationApprovalTx gives back an approval that one activation consumed
// when no session was ever started under it: its person got no credential, so
// the approval may open one session still. It changes nothing when the
// approval was consumed by another event or a session was started, so it errs
// toward leaving authority spent.
func (s *Store) ReleaseOperationApprovalTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, consumedEventID string, at time.Time) error {
	_, err := tx.Exec(ctx, `
		UPDATE operation_approval_requests
		   SET status = 'approved', consumed_at = NULL, consumed_event_id = NULL, updated_at = $4
		 WHERE tenant_id = $1 AND id = $2 AND status = 'consumed' AND consumed_event_id = $3
		   AND NOT EXISTS (
		       SELECT 1 FROM pam_session_approval_links l
		         JOIN pam_sessions p ON p.tenant_id = l.tenant_id AND p.id = l.session_id
		        WHERE l.tenant_id = $1 AND l.approval_request_id = $2)`,
		tenantID, requestID, consumedEventID, at)
	return err
}

func validateOperationApprovalUseBinding(r OperationApprovalRequest, use OperationApprovalUse) error {
	if r.IntentDigest != use.IntentDigest {
		return ErrApprovalDigestMismatch
	}
	if r.Requester != use.Requester || r.ResourceKind != use.ResourceKind ||
		r.ResourceID != use.ResourceID || r.Action != use.Action ||
		r.FromState != use.FromState || r.ToState != use.ToState ||
		r.TargetVersion != use.TargetVersion || r.RequiredApprovals != use.RequiredApprovals {
		return ErrApprovalDrifted
	}
	// New exact-command producers carry the complete reviewer-visible reason and
	// evidence set. Nil remains readable for historical/non-lifecycle events; v4
	// lifecycle projection requires a non-nil set before it can consume authority.
	// Nil remains the legacy event shape. Every producer that carries reviewer
	// evidence, including an explicitly empty v4 slice, must match the projected
	// request exactly. The durable approved-target fence has a separate,
	// consumed-event-only privacy recovery path; weakening this generic validator
	// would let a fresh command disguise evidence drift as erasure.
	if use.EvidenceRefs != nil &&
		(r.Reason != use.Reason || !sameOperationApprovalEvidence(r.EvidenceRefs, use.EvidenceRefs)) {
		return ErrApprovalDrifted
	}
	expectedIssuance, err := operationApprovalIssuanceBindingFromEvidence(r.EvidenceRefs)
	if err != nil || !sameOperationApprovalIssuanceBinding(expectedIssuance, use.Issuance) {
		return ErrApprovalDrifted
	}
	return nil
}

// ValidateOperationApprovalUseBinding verifies that an event capability still
// names the exact immutable request reviewers approved. It deliberately does
// not inspect mutable execution state (quorum, expiry, supersession, or
// consumption), so recovery callers can prove identity before deciding whether
// a consumed event is an exact replay.
func ValidateOperationApprovalUseBinding(r OperationApprovalRequest, use OperationApprovalUse) error {
	return validateOperationApprovalUseBinding(r, use)
}

// OperationApprovalUseFromRequest reconstructs the complete event capability
// from the immutable projected request. It is used for receiver-commit/HTTP-result
// recovery, where today's active profile must not replace the revision carried by
// the already-consumed event.
func OperationApprovalUseFromRequest(r OperationApprovalRequest) (OperationApprovalUse, error) {
	issuance, err := operationApprovalIssuanceBindingFromEvidence(r.EvidenceRefs)
	if err != nil {
		return OperationApprovalUse{}, err
	}
	return OperationApprovalUse{
		RequestID: r.ID, IntentDigest: r.IntentDigest, Requester: r.Requester,
		ResourceKind: r.ResourceKind, ResourceID: r.ResourceID, Action: r.Action,
		FromState: r.FromState, ToState: r.ToState, TargetVersion: r.TargetVersion,
		RequiredApprovals: r.RequiredApprovals, Reason: r.Reason,
		EvidenceRefs: append([]string(nil), r.EvidenceRefs...), Issuance: issuance,
	}, nil
}

func sameOperationApprovalEvidence(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func operationApprovalIssuanceBindingFromEvidence(refs []string) (*OperationApprovalIssuanceBinding, error) {
	var (
		binding                               OperationApprovalIssuanceBinding
		profileNameSeen, profileIDSeen        bool
		profileVersionSeen, profileDigestSeen bool
		requestedTTLSeen, effectiveTTLSeen    bool
		targetSeen, revisionSeen              bool
		issuerSourceSeen, issuerIDSeen        bool
		identityDigestSeen                    bool
	)
	setString := func(ref, prefix string, seen *bool, dest *string) error {
		if !strings.HasPrefix(ref, prefix) {
			return nil
		}
		if *seen {
			return fmt.Errorf("store: approval evidence repeats %s", strings.TrimSuffix(prefix, ":"))
		}
		*seen = true
		*dest = strings.TrimSpace(strings.TrimPrefix(ref, prefix))
		return nil
	}
	for _, ref := range refs {
		switch {
		case strings.HasPrefix(ref, operationApprovalEvidenceProfileIDPrefix):
			if err := setString(ref, operationApprovalEvidenceProfileIDPrefix, &profileIDSeen, &binding.ProfileID); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceProfileVersionPrefix):
			if profileVersionSeen {
				return nil, errors.New("store: approval evidence repeats profile-version")
			}
			profileVersionSeen = true
			version, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ref, operationApprovalEvidenceProfileVersionPrefix)))
			if err != nil {
				return nil, fmt.Errorf("store: approval evidence has invalid profile-version: %w", err)
			}
			binding.ProfileVersion = version
		case strings.HasPrefix(ref, operationApprovalEvidenceProfileSpecDigestPrefix):
			if err := setString(ref, operationApprovalEvidenceProfileSpecDigestPrefix, &profileDigestSeen, &binding.ProfileSpecDigest); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceRequestedTTLPrefix):
			if requestedTTLSeen {
				return nil, errors.New("store: approval evidence repeats issuance-requested-ttl-seconds")
			}
			requestedTTLSeen = true
			seconds, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(ref, operationApprovalEvidenceRequestedTTLPrefix)), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("store: approval evidence has invalid requested TTL: %w", err)
			}
			binding.RequestedTTLSeconds = seconds
		case strings.HasPrefix(ref, operationApprovalEvidenceEffectiveTTLPrefix):
			if effectiveTTLSeen {
				return nil, errors.New("store: approval evidence repeats issuance-effective-ttl-seconds")
			}
			effectiveTTLSeen = true
			seconds, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(ref, operationApprovalEvidenceEffectiveTTLPrefix)), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("store: approval evidence has invalid effective TTL: %w", err)
			}
			binding.EffectiveTTLSeconds = seconds
		case strings.HasPrefix(ref, operationApprovalEvidenceProfileNamePrefix):
			if err := setString(ref, operationApprovalEvidenceProfileNamePrefix, &profileNameSeen, &binding.ProfileName); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceDestinationTargetPrefix):
			if err := setString(ref, operationApprovalEvidenceDestinationTargetPrefix, &targetSeen, &binding.DestinationTargetID); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceDestinationRevisionPrefix):
			if err := setString(ref, operationApprovalEvidenceDestinationRevisionPrefix, &revisionSeen, &binding.DestinationRevision); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceIssuerSourcePrefix):
			if err := setString(ref, operationApprovalEvidenceIssuerSourcePrefix, &issuerSourceSeen, &binding.IssuerSource); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceIssuerIDPrefix):
			if err := setString(ref, operationApprovalEvidenceIssuerIDPrefix, &issuerIDSeen, &binding.IssuerID); err != nil {
				return nil, err
			}
		case strings.HasPrefix(ref, operationApprovalEvidenceIdentityDigestPrefix):
			if err := setString(ref, operationApprovalEvidenceIdentityDigestPrefix, &identityDigestSeen, &binding.IdentityDigest); err != nil {
				return nil, err
			}
		}
	}
	if targetSeen != revisionSeen || (issuerIDSeen && !issuerSourceSeen) {
		return nil, errors.New("store: approval evidence has an incomplete destination or issuer binding")
	}
	hasRevision := profileIDSeen || profileVersionSeen || profileDigestSeen
	hasTTL := requestedTTLSeen || effectiveTTLSeen
	if !hasRevision && !hasTTL {
		// A lone profile:<name> ref is the historical label-only shape. It stays
		// readable, but creates no revision-bound issuance capability.
		return nil, nil
	}
	if profileNameSeen && !hasRevision {
		return nil, errors.New("store: approval evidence names a profile without an exact revision binding")
	}
	if hasRevision && (!profileNameSeen || !profileIDSeen || !profileVersionSeen || !profileDigestSeen) {
		return nil, errors.New("store: approval evidence has an incomplete profile revision binding")
	}
	if !requestedTTLSeen || !effectiveTTLSeen {
		return nil, errors.New("store: approval evidence must bind requested and effective issuance TTL")
	}
	if err := validateOperationApprovalIssuanceBinding(binding); err != nil {
		return nil, err
	}
	return &binding, nil
}

func validateOperationApprovalIssuanceBinding(b OperationApprovalIssuanceBinding) error {
	b.ProfileName = strings.TrimSpace(b.ProfileName)
	b.ProfileID = strings.TrimSpace(b.ProfileID)
	b.ProfileSpecDigest = strings.TrimSpace(b.ProfileSpecDigest)
	if b.RequestedTTLSeconds <= 0 || b.EffectiveTTLSeconds <= 0 ||
		b.EffectiveTTLSeconds > b.RequestedTTLSeconds {
		return errors.New("store: approval issuance TTL binding is invalid")
	}
	hasRevision := b.ProfileName != "" || b.ProfileID != "" || b.ProfileVersion != 0 || b.ProfileSpecDigest != ""
	if hasRevision && (b.ProfileName == "" || b.ProfileID == "" || b.ProfileVersion <= 0 ||
		len(b.ProfileSpecDigest) != len("sha256:")+64 || !strings.HasPrefix(b.ProfileSpecDigest, "sha256:")) {
		return errors.New("store: approval profile revision binding is incomplete")
	}
	if (b.DestinationTargetID == "") != (b.DestinationRevision == "") ||
		strings.ContainsAny(b.DestinationTargetID+b.DestinationRevision+b.IssuerID, " \t\r\n") {
		return errors.New("store: approval destination binding is incomplete")
	}
	switch b.IssuerSource {
	case "", "platform", "private", "external":
	default:
		return errors.New("store: approval issuer binding names an unknown source")
	}
	if b.IssuerID != "" && b.IssuerSource == "" {
		return errors.New("store: approval issuer binding has an ID without a source")
	}
	if b.IdentityDigest != "" && !isLowerHexSHA256(b.IdentityDigest) {
		return errors.New("store: approval identity binding is not a SHA-256 digest")
	}
	return nil
}

func isLowerHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PlatformIssuerSource and PlatformIssuerID name the platform issuing CA, the
// issuer of an identity whose attributes name none. An issuance approval binds
// it explicitly, so moving such an identity to another CA supersedes the
// approval (A245).
const (
	PlatformIssuerSource = "platform"
	PlatformIssuerID     = "trstctl-issuing-ca"
)

// ValidateIdentityDestinationApprovalBindingTx checks, under the identity's
// lock, that the identity still goes to the destination and comes from the
// issuer the approval was granted for (A244): the same deployment target at
// the same configuration revision, and the same issuing authority. It also
// checks that what the identity contributes to the certificate is what it was
// when the approval was asked for (A245-L5): the identity digest in the
// evidence must equal IdentityIssuanceDigest of the identity now. A first
// issuance is the identity's first lifecycle transition, so every such
// approval binds lifecycle version 0 and an attribute edit never moves it;
// the digest is what notices the edit. A change is ErrApprovalDrifted, which
// supersedes the approval. A binding that names none of them (approvals asked
// for before A244) passes.
func (s *Store) ValidateIdentityDestinationApprovalBindingTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, b OperationApprovalIssuanceBinding) error {
	if !b.BindsDestinationOrIssuer() {
		return nil
	}
	var (
		target, source, issuer string
		current                Identity
		kind                   string
		attrs                  []byte
	)
	if err := tx.QueryRow(ctx, `
		SELECT coalesce(attributes->>'deployment_target_id', ''), coalesce(attributes->>'issuing_authority_source', ''),
		       coalesce(attributes->>'issuing_authority_id', ''),
		       kind, name, issuer_id::text, not_before, not_after, attributes
		  FROM identities WHERE tenant_id = $1 AND id = $2 FOR SHARE`, tenantID, identityID).Scan(&target, &source, &issuer,
		&kind, &current.Name, &current.IssuerID, &current.NotBefore, &current.NotAfter, &attrs); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrApprovalDrifted
		}
		return err
	}
	if b.IdentityDigest != "" {
		current.Kind, current.Attributes = IdentityKind(kind), attrs
		digest, err := IdentityIssuanceDigest(current)
		if err != nil {
			return err
		}
		if digest != b.IdentityDigest {
			return ErrApprovalDrifted
		}
	}
	if b.DestinationTargetID != "" {
		if target != b.DestinationTargetID {
			return ErrApprovalDrifted
		}
		var revision string
		if err := tx.QueryRow(ctx, `SELECT revision_id FROM deployment_targets WHERE tenant_id = $1 AND id = $2 FOR SHARE`,
			tenantID, target).Scan(&revision); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrApprovalDrifted
			}
			return err
		}
		if revision != b.DestinationRevision {
			return ErrApprovalDrifted
		}
	}
	if source == "" {
		source, issuer = PlatformIssuerSource, PlatformIssuerID
	}
	if b.IssuerSource != "" && (source != b.IssuerSource || issuer != b.IssuerID) {
		return ErrApprovalDrifted
	}
	return nil
}

func sameOperationApprovalIssuanceBinding(a, b *OperationApprovalIssuanceBinding) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	// The destination, issuer and identity digest bind through the evidence
	// refs alone (the intent digest covers them) and are checked against the
	// identity when the approval is decided or used; an event's decoded
	// binding never carries them.
	x, y := *a, *b
	x.DestinationTargetID, x.DestinationRevision, x.IssuerSource, x.IssuerID, x.IdentityDigest = "", "", "", "", ""
	y.DestinationTargetID, y.DestinationRevision, y.IssuerSource, y.IssuerID, y.IdentityDigest = "", "", "", "", ""
	return x == y
}
