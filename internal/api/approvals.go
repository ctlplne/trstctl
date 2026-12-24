// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ApprovalRequestRecord is the served, non-secret view of an immutable operation
// approval request. Inventory state never becomes a row implicitly: every item
// came from approval.requested and is keyed by ID + IntentDigest.
type ApprovalRequestRecord struct {
	CertificateReview *certificateSigningReview `json:"certificate_review,omitempty"`
	ID                string                    `json:"id"`
	IntentDigest      string                    `json:"intent_digest"`
	ResourceID        string                    `json:"resource_id"`
	ResourceName      string                    `json:"resource_name"`
	ResourceKind      string                    `json:"resource_kind"`
	Action            string                    `json:"action"`
	Requester         string                    `json:"requester"`
	FromState         string                    `json:"from_state,omitempty"`
	ToState           string                    `json:"to_state,omitempty"`
	TargetVersion     string                    `json:"target_version"`
	Reason            string                    `json:"reason,omitempty"`
	EvidenceRefs      []string                  `json:"evidence_refs"`
	Asked             []approvalAsked           `json:"asked,omitempty"`
	OwnRequest        bool                      `json:"own_request"`
	ApprovalCount     int                       `json:"approval_count"`
	RequiredApprovals int                       `json:"required_approvals"`
	Status            string                    `json:"status"`
	// EndedReason is "withdrawn_by_requester" when the requester took the request back.
	EndedReason string `json:"ended_reason,omitempty"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
}

type ApprovalDecisionCommand struct {
	RequestID            string
	IntentDigest         string
	Approver             string
	Decision             string
	Reason               string
	ExpectedResourceKind string
	ExpectedResourceID   string
	ExpectedAction       string
	// SoleOperator records the requester's own approval under the tenant's
	// single-operator mode. The recorder refuses it unless the mode is on
	// and no other member can operate the tenant.
	SoleOperator bool
	// SignedIn says that the decision comes from the browser session of the approver.
	SignedIn bool `json:"SignedIn,omitempty"`
}

const maxApprovalReason = 1000

// ApprovalRecorder is the shared event-sourced approval service. Recording a
// decision always names the exact request ID and digest; implementations must
// refuse an unknown, expired, superseded, drifted, consumed, or self-owned
// request and must never create a parent request from this method.
type ApprovalRecorder interface {
	// ValidateApprovalRequest is a read-only tenant-scoped preflight. HTTP routes
	// call it before reserving an idempotency key; RecordApproval repeats every
	// check under projection locks and remains the authorization boundary.
	ValidateApprovalRequest(ctx context.Context, tenantID string, decision ApprovalDecisionCommand) (ApprovalRequestRecord, error)
	RecordApproval(ctx context.Context, tenantID string, decision ApprovalDecisionCommand) (ApprovalRequestRecord, error)
}

// ApprovalRequestListOptions is the served queue's stable newest-first keyset
// cursor plus the exact domains the authenticated principal may review. The store
// applies these booleans in SQL; the API independently rechecks every returned row.
type ApprovalRequestListOptions struct {
	Status                  string
	AfterCreatedAt          *time.Time
	AfterID                 string
	Limit                   int
	CertificateOperations   bool
	SecretOperations        bool
	ManagedKeyOperations    bool
	PAMOperations           bool
	SSHKRLOperations        bool
	AdministratorOperations bool
}

type ApprovalRequestLister interface {
	ListApprovalRequests(ctx context.Context, tenantID string, options ApprovalRequestListOptions) ([]ApprovalRequestRecord, error)
}

func WithApprovals(r ApprovalRecorder) Option { return func(c *config) { c.approvals = r } }

type approvalRequest struct {
	Action       string `json:"action,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
	IntentDigest string `json:"intent_digest"`
	// SingleOperator is the requester approving their own request under the
	// tenant's single-operator mode, as on the canonical route.
	SingleOperator bool `json:"single_operator,omitempty"`
}

type approvalDecisionInput struct {
	IntentDigest string `json:"intent_digest"`
	// SingleOperator is the requester approving their own request. It is
	// accepted only under the tenant's single-operator mode.
	SingleOperator bool `json:"single_operator,omitempty"`
	// Reason is what the reviewer wants to keep with the approval.
	Reason string `json:"reason,omitempty"`
}

type approvalDenialInput struct {
	IntentDigest string `json:"intent_digest"`
	Reason       string `json:"reason"`
}

type approvalResponse struct {
	ID                string `json:"id"`
	IntentDigest      string `json:"intent_digest"`
	Resource          string `json:"resource"`
	Action            string `json:"action"`
	Approver          string `json:"approver"`
	Approvals         int    `json:"approvals"`
	ApprovalCount     int    `json:"approval_count"`
	RequiredApprovals int    `json:"required_approvals"`
	Status            string `json:"status"`
}

type approvalRequestList struct {
	Items      []ApprovalRequestRecord `json:"items"`
	NextCursor string                  `json:"next_cursor,omitempty"`
	// AwaitingAdministrator tells a reviewer who is no administrator that requests wait
	// which only an administrator may see and decide.
	AwaitingAdministrator int `json:"awaiting_administrator,omitempty"`
}

// describeForReviewer adds to each request what the caller needs beside it: the arguments in
// plain words, and whether it is the caller's own.
func (a *API) describeForReviewer(ctx context.Context, tenantID, principal string, items []ApprovalRequestRecord) error {
	own := map[string]bool{}
	for i := range items {
		items[i].Asked = askedFromEvidence(items[i].EvidenceRefs)
		requester := items[i].Requester
		if _, known := own[requester]; !known {
			var err error
			if own[requester], err = a.ownRequest(ctx, tenantID, requester, principal); err != nil {
				return err
			}
		}
		items[i].OwnRequest = own[requester]
	}
	return nil
}

func (a *API) listApprovalRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.approvals == nil {
		a.writeError(w, errStatus(http.StatusNotImplemented, "dual-control approval is not enabled on this deployment"))
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !validApprovalStatus(status) {
		a.writeError(w, errStatus(http.StatusBadRequest, "unknown approval request status"))
		return
	}
	lister, ok := a.approvals.(ApprovalRequestLister)
	if !ok {
		a.writeError(w, errStatus(http.StatusNotImplemented, "the genuine approval request queue is not available on this deployment"))
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	var afterCreatedAt *time.Time
	afterID := ""
	if cursor := strings.TrimSpace(r.URL.Query().Get("cursor")); cursor != "" {
		decodedTime, decodedID, decodeErr := decodeApprovalRequestCursor(cursor)
		if decodeErr != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
			return
		}
		afterCreatedAt, afterID = &decodedTime, decodedID
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	visibility := a.approvalListVisibility(r, principal, tenantID)
	if visibility == (approvalDomainVisibility{}) {
		a.writeError(w, errStatus(http.StatusForbidden, "forbidden: no approval-review domain is authorized"))
		return
	}
	items, next, err := a.visibleApprovalPage(r, principal, tenantID, lister, ApprovalRequestListOptions{
		Status: status, AfterCreatedAt: afterCreatedAt, AfterID: afterID, Limit: limit,
		CertificateOperations:   visibility.CertificateOperations,
		SecretOperations:        visibility.SecretOperations,
		ManagedKeyOperations:    visibility.ManagedKeyOperations,
		PAMOperations:           visibility.PAMOperations,
		SSHKRLOperations:        visibility.SSHKRLOperations,
		AdministratorOperations: visibility.AdministratorOperations,
	})
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.describeSigningReviews(r, principal, tenantID, items); err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.describeForReviewer(r.Context(), tenantID, principal.Subject, items); err != nil {
		a.writeError(w, err)
		return
	}
	list := approvalRequestList{Items: items, NextCursor: next}
	if !visibility.AdministratorOperations && a.store != nil && (status == "" || status == store.ApprovalStatusPending) {
		if list.AwaitingAdministrator, err = a.store.CountApprovalsForAdministrators(r.Context(), tenantID); err != nil {
			a.writeError(w, err)
			return
		}
	}
	a.writeJSON(w, http.StatusOK, list)
}

// approveApprovalRequest is the canonical reviewer command. The request digest
// is in the body and in the idempotency binding, so reusing the same header for
// a different digest returns a conflict before any decision is appended.
//
//trstctl:mutation
func (a *API) approveApprovalRequest(w http.ResponseWriter, r *http.Request) {
	if a.approvals == nil {
		a.writeError(w, errStatus(http.StatusNotImplemented, "dual-control approval is not enabled on this deployment"))
		return
	}
	var body approvalDecisionInput
	if err := decodeJSON(r, &body); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeError(w, errStatus(http.StatusUnauthorized, "an authenticated approver is required"))
		return
	}
	if strings.TrimSpace(body.IntentDigest) == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "intent_digest is required: send the digest shown on the approval request"))
		return
	}
	command := ApprovalDecisionCommand{
		RequestID: strings.TrimSpace(r.PathValue("id")), IntentDigest: strings.TrimSpace(body.IntentDigest),
		Approver: principal.Subject, Decision: store.ApprovalDecisionApprove,
		Reason: strings.TrimSpace(body.Reason), SoleOperator: body.SingleOperator, SignedIn: a.decidesInOwnBrowser(r),
	}
	if utf8.RuneCountInString(command.Reason) > maxApprovalReason {
		a.writeError(w, errStatus(http.StatusBadRequest, fmt.Sprintf("reason is longer than %d characters", maxApprovalReason)))
		return
	}
	record, err := a.preflightApprovalDecision(r, command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.authorizeGenericApprovalDecision(r, record, &command); err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := approvalDecisionBinding(command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, r.Header.Get("Idempotency-Key"), binding,
		func(ctx context.Context, tenantID string) (int, any, error) {
			record, err := a.approvals.RecordApproval(ctx, tenantID, command)
			if err != nil {
				return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, err)
			}
			return http.StatusOK, approvalResponseFor(record, principal.Subject), nil
		})
}

// denyApprovalRequest records one immutable deny decision. It never transitions,
// retires, or otherwise mutates the target resource; the approval projection alone
// becomes denied and can no longer grant execution.
//
//trstctl:mutation
func (a *API) denyApprovalRequest(w http.ResponseWriter, r *http.Request) {
	if a.approvals == nil {
		a.writeError(w, errStatus(http.StatusNotImplemented, "dual-control approval is not enabled on this deployment"))
		return
	}
	var body approvalDenialInput
	if err := decodeJSON(r, &body); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	body.Reason = strings.TrimSpace(body.Reason)
	if body.Reason == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "reason is required for an approval denial"))
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeError(w, errStatus(http.StatusUnauthorized, "an authenticated reviewer is required"))
		return
	}
	if strings.TrimSpace(body.IntentDigest) == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "intent_digest is required: send the digest shown on the approval request"))
		return
	}
	command := ApprovalDecisionCommand{
		RequestID: strings.TrimSpace(r.PathValue("id")), IntentDigest: strings.TrimSpace(body.IntentDigest),
		Approver: principal.Subject, Decision: store.ApprovalDecisionDeny, Reason: body.Reason,
	}
	record, err := a.preflightApprovalDecision(r, command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.authorizeGenericApprovalDecision(r, record, &command); err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := approvalDecisionBinding(command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, r.Header.Get("Idempotency-Key"), binding,
		func(ctx context.Context, tenantID string) (int, any, error) {
			denied, err := a.approvals.RecordApproval(ctx, tenantID, command)
			if err != nil {
				return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, err)
			}
			return http.StatusOK, approvalResponseFor(denied, principal.Subject), nil
		})
}

// approveIdentityAction is the compatibility route. Unlike its pre-AUD-77
// shape it cannot infer authority from identity/action: the caller must carry
// the exact request ID and digest it reviewed, and the recorder verifies that
// request really targets this path and action. A missing exact binding is the
// same tenant-safe 404 as an unknown request and changes no state.
//
//trstctl:mutation
func (a *API) approveIdentityAction(w http.ResponseWriter, r *http.Request) {
	if a.approvals == nil {
		a.writeError(w, errStatus(http.StatusNotImplemented, "dual-control approval is not enabled on this deployment"))
		return
	}
	var body approvalRequest
	if err := decodeJSON(r, &body); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if !isIdentityApprovalAction(body.Action) {
		a.writeError(w, errStatus(http.StatusBadRequest, `action must be "issue", "rotate", "revoke", or "sign"`))
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeError(w, errStatus(http.StatusUnauthorized, "an authenticated approver is required"))
		return
	}
	command := ApprovalDecisionCommand{
		RequestID: strings.TrimSpace(body.RequestID), IntentDigest: strings.TrimSpace(body.IntentDigest),
		Approver: principal.Subject, Decision: store.ApprovalDecisionApprove,
		SoleOperator:         body.SingleOperator,
		ExpectedResourceKind: "identity", ExpectedResourceID: r.PathValue("id"),
		ExpectedAction: body.Action,
	}
	record, err := a.preflightApprovalDecision(r, command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.checkApprovalSelfDecision(r, record, command); err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := approvalDecisionBinding(command)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, r.Header.Get("Idempotency-Key"), binding,
		func(ctx context.Context, tenantID string) (int, any, error) {
			record, err := a.approvals.RecordApproval(ctx, tenantID, command)
			if err != nil {
				return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, err)
			}
			return http.StatusOK, approvalResponseFor(record, principal.Subject), nil
		})
}

func (a *API) preflightApprovalDecision(r *http.Request, command ApprovalDecisionCommand) (ApprovalRequestRecord, error) {
	if command.RequestID == "" || command.IntentDigest == "" {
		return ApprovalRequestRecord{}, approvalAPIError(store.ErrApprovalRequestNotFound)
	}
	if _, err := googleuuid.Parse(command.RequestID); err != nil {
		return ApprovalRequestRecord{}, approvalAPIError(store.ErrApprovalRequestNotFound)
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		return ApprovalRequestRecord{}, errStatus(http.StatusUnauthorized, "missing or invalid tenant")
	}
	record, err := a.approvals.ValidateApprovalRequest(r.Context(), tenantID, command)
	if err != nil {
		return ApprovalRequestRecord{}, approvalAPIError(err)
	}
	return record, nil
}

type approvalDomainVisibility store.OperationApprovalDomainVisibility

func (a *API) approvalListVisibility(r *http.Request, principal authz.Principal, tenantID string) approvalDomainVisibility {
	return approvalDomainVisibility{
		CertificateOperations:   a.approvalPermissionAuthorized(r, principal, tenantID, authz.CertsIssue),
		SecretOperations:        a.approvalPermissionAuthorized(r, principal, tenantID, authz.SecretsWrite),
		ManagedKeyOperations:    a.approvalPermissionAuthorized(r, principal, tenantID, authz.KeysApprove),
		PAMOperations:           a.approvalPermissionAuthorized(r, principal, tenantID, authz.AccessApprove),
		SSHKRLOperations:        a.approvalPermissionAuthorized(r, principal, tenantID, authz.SSHKRLAdopt),
		AdministratorOperations: a.approvalPermissionAuthorized(r, principal, tenantID, authz.Wildcard),
	}
}

func (a *API) approvalRecordAuthorized(r *http.Request, principal authz.Principal, tenantID string, record ApprovalRequestRecord) bool {
	permission, ok := approvalRecordPermission(record.ResourceKind, record.Action)
	if !ok || !a.approvalPermissionAuthorized(r, principal, tenantID, permission) {
		return false
	}
	// A236-L1: a request about a restricted environment's secret, or a
	// promotion into one, is listed only to the members granted it.
	allowed, err := a.approvalRecordSecretScopeAllows(r.Context(), tenantID, record, false)
	return err == nil && allowed
}

// approvalRecordSecretName is the secret-store name whose environment governs
// a secret approval record (A236-L1): a secret change's secret, or a
// promotion's target environment. ok is false for every other kind.
func approvalRecordSecretName(record ApprovalRequestRecord) (string, bool) {
	switch record.ResourceKind {
	case "secret":
		return approvalresource.DecodeSecretID(record.ResourceID)
	case secretPromotionApprovalKind:
		return record.ResourceID + "/", record.ResourceID != ""
	case scopedSyncApprovalKind:
		// A237-L1: the definition's source prefix, from its evidence.
		for _, ref := range record.EvidenceRefs {
			if source, ok := strings.CutPrefix(ref, scopedSyncSourceEvidence); ok && source != "" {
				return source, true
			}
		}
	}
	return "", false
}

// approvalRecordSecretScopeAllows says whether the caller may see (write
// false) or decide (write true) a secret approval record under its restricted
// environment; other records are governed by their kind's permission alone.
func (a *API) approvalRecordSecretScopeAllows(ctx context.Context, tenantID string, record ApprovalRequestRecord, write bool) (bool, error) {
	name, ok := approvalRecordSecretName(record)
	if !ok {
		return true, nil
	}
	return a.secretScopeAllows(ctx, tenantID, name, write)
}

func (a *API) approvalPermissionAuthorized(r *http.Request, principal authz.Principal, tenantID string, permission authz.Permission) bool {
	target := authz.Scope{TenantID: tenantID}
	return principal.Can(permission, target) && a.checkABAC(r.Context(), r, principal, permission, target) == nil
}

func (a *API) authorizeGenericApprovalDecision(r *http.Request, record ApprovalRequestRecord, command *ApprovalDecisionCommand) error {
	tenantID, ok := a.tenant(r)
	if !ok {
		return errStatus(http.StatusUnauthorized, "missing or invalid tenant")
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	permission, mapped := approvalRecordPermission(record.ResourceKind, record.Action)
	if !mapped || !a.approvalPermissionAuthorized(r, principal, tenantID, permission) {
		return errStatus(http.StatusForbidden, "forbidden: approval request belongs to another review domain")
	}
	// A236-L1: deciding a change to a restricted environment's secret, or a
	// promotion into one, needs write access there, on this route as on the
	// secret's own approval route.
	if allowed, err := a.approvalRecordSecretScopeAllows(r.Context(), tenantID, record, true); err != nil {
		return err
	} else if !allowed {
		return errStatus(http.StatusForbidden, "approving a change in a restricted environment needs write access there")
	}
	// The requester match is visible only after the caller is allowed to review
	// this domain and target. A self-decision still stops before idempotency.
	if err := a.checkApprovalSelfDecision(r, record, *command); err != nil {
		return err
	}
	// The preflight supplies the immutable target shown to the reviewer. Copy it
	// into the command so RecordApproval rechecks the exact kind/resource/action
	// under its request-row lock before appending the decision.
	command.ExpectedResourceKind = record.ResourceKind
	command.ExpectedResourceID = record.ResourceID
	command.ExpectedAction = record.Action
	return nil
}

// decidesInOwnBrowser reports whether the request comes from a browser session and carries
// no token, which would take precedence over it.
func (a *API) decidesInOwnBrowser(r *http.Request) bool {
	if a.auth == nil || hasTokenAuthHeader(r) {
		return false
	}
	_, signedIn := a.sessionFrom(r)
	return signedIn
}

// checkApprovalSelfDecision applies the requester rules every approval route
// shares: a self-approval is refused unless it carries the single-operator mark,
// and the mark is for the requester alone and never under regulated governance.
// The engine repeats the standing check under its row lock at record time.
func (a *API) checkApprovalSelfDecision(r *http.Request, record ApprovalRequestRecord, command ApprovalDecisionCommand) error {
	needsPerson := store.OperationApprovalRequest{ResourceKind: record.ResourceKind, Action: record.Action, EvidenceRefs: record.EvidenceRefs}.RequiresSignedInPerson()
	if needsPerson && command.SoleOperator && !a.decidesInOwnBrowser(r) {
		return approvalAPIError(store.ErrApprovalNeedsSignedInPerson)
	}
	if command.SoleOperator && a.regulatedGovernance {
		return errStatus(http.StatusForbidden, "single-operator approval is not available under regulated governance")
	}
	tenantID, authenticated := a.tenant(r)
	own, err := a.ownRequest(r.Context(), tenantID, record.Requester, command.Approver)
	if err != nil {
		return err
	}
	switch {
	case own && !command.SoleOperator:
		if authenticated {
			return a.approvalAPIErrorFor(r.Context(), tenantID, store.ErrApprovalSelfDecision)
		}
		return approvalAPIError(store.ErrApprovalSelfDecision)
	case !own && command.SoleOperator:
		return approvalAPIError(store.ErrApprovalSoleOperatorNotRequester)
	}
	return nil
}

// ownRequest reports whether a request counts as the principal's own; see store.OwnRequestTx.
func (a *API) ownRequest(ctx context.Context, tenantID, requester, principal string) (bool, error) {
	if authz.SameApprovalPrincipal(requester, principal) {
		return true, nil
	}
	if a.store == nil || tenantID == "" || requester == "" || principal == "" {
		return false, nil
	}
	return a.store.OwnRequest(ctx, tenantID, requester, principal)
}

// The served queue and its API contract share this list. A resource may have
// different reviewers for different operations (for example code signing).
// Always check the exact resource/action pair, never the two enums separately.
var approvalOperations = [...]struct {
	kind       string
	permission authz.Permission
	actions    []string
}{
	{"identity", authz.CertsIssue, []string{"issue", "rotate", "revoke", "sign"}},
	{"ca_authority", authz.CertsIssue, []string{"issue"}},
	// One approval covers one named set of certificates or identities that a command revokes.
	{projections.RevocationSetApprovalKind, authz.CertsIssue, []string{projections.RevocationSetActionCertificates, projections.RevocationSetActionIdentities}},
	{"ephemeral", authz.CertsIssue, []string{"issue"}},
	{"code_signing", authz.CertsIssue, []string{"sign"}},
	// C0374: changes to the key's certificate belong to key reviewers.
	{"code_signing", authz.KeysApprove, []string{"csr", "issue_certificate", "attach_certificate", "detach_certificate", "disable_key", "enable_key"}},
	{"ssh_trust_rollout", authz.CertsIssue, []string{"apply"}},
	// C0463: adopting a revocation is permanent.
	{"ssh_krl_adoption", authz.SSHKRLAdopt, []string{"adopt"}},
	// Only a tenant administrator may release an uncertain delivery.
	{projections.UncertainDeliveryApprovalKind, authz.Wildcard, []string{projections.UncertainDeliveryApprovalAction}},
	{store.MCPApprovalKind, authz.Wildcard, []string{store.MCPApprovalAction}},
	{"adcs_request", authz.CertsIssue, []string{"approve", "deny"}},
	{"mdm_device", authz.CertsIssue, []string{"check_in"}},
	{"mdm_check_in_wave", authz.CertsIssue, []string{"check_in"}},
	{"migration_run", authz.CertsIssue, []string{"start"}},
	{"pqc_migration_run", authz.CertsIssue, []string{"start"}},
	{"secret", authz.SecretsWrite, []string{"create", "rotate", "recover", "delete", "undelete"}},
	{secretPromotionApprovalKind, authz.SecretsWrite, []string{"promote"}},
	{scopedSyncApprovalKind, authz.SecretsWrite, []string{"apply"}},
	{"managed_key", authz.KeysApprove, []string{ManagedKeyActionRotate, ManagedKeyActionRevoke, ManagedKeyActionZeroize}},
	{"cloud_machine", authz.AccessApprove, []string{"revoke_key", "tighten_policy", "replace_key"}},
	{"pam", authz.AccessApprove, []string{"activate"}},
	{projections.ServiceReconcileApprovalKind, authz.AccessApprove, []string{"reconcile"}},
	{"pam_command", authz.AccessApprove, []string{"execute"}},
	{"pam_checkout", authz.AccessApprove, []string{"reveal"}},
	{"pam_import", authz.AccessApprove, []string{"import"}},
	{"pam_account", authz.AccessApprove, []string{"reassign", "rotate_disable"}},
}

func approvalRecordPermission(resourceKind, action string) (authz.Permission, bool) {
	for _, op := range approvalOperations {
		if op.kind == resourceKind && slices.Contains(op.actions, action) {
			return op.permission, true
		}
	}
	return "", false
}

func approvalOperationEnums() (kinds, actions []string, byKind map[string][]string) {
	byKind = make(map[string][]string)
	for _, op := range approvalOperations {
		if _, ok := byKind[op.kind]; !ok {
			kinds = append(kinds, op.kind)
		}
		byKind[op.kind] = append(byKind[op.kind], op.actions...)
		for _, action := range op.actions {
			if !slices.Contains(actions, action) {
				actions = append(actions, action)
			}
		}
	}
	return kinds, actions, byKind
}

// SQL limits each batch to the reviewer's domains. Restricted environments
// and request policies can still hide individual rows. Fill the public page
// with authorized records before encoding a cursor. The cursor is reversible
// and must never contain the ID or time of a row the reviewer cannot see.
func (a *API) visibleApprovalPage(r *http.Request, principal authz.Principal, tenantID string, lister ApprovalRequestLister, options ApprovalRequestListOptions) ([]ApprovalRequestRecord, string, error) {
	limit := options.Limit
	items := make([]ApprovalRequestRecord, 0, limit)
	ctx, cancel := context.WithTimeout(r.Context(), costlyReadTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var hidden map[string]bool
	refill := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		rows, err := lister.ListApprovalRequests(ctx, tenantID, options)
		if err != nil {
			return nil, "", err
		}
		for _, row := range rows {
			// Load a deny-only index lazily. A hidden environment may account
			// for many pages. Check every potentially visible record live below.
			if name, ok := approvalRecordSecretName(row); ok && a.store != nil {
				if hidden == nil {
					prefixes, err := a.hiddenSecretPrefixes(ctx, tenantID)
					if err != nil {
						return nil, "", err
					}
					hidden = make(map[string]bool, len(prefixes))
					for _, prefix := range prefixes {
						hidden[prefix] = true
					}
				}
				if parts := strings.SplitN(name, "/", 3); len(parts) == 3 && hidden[parts[0]+"/"+parts[1]+"/"] {
					continue
				}
			}
			if !a.approvalRecordAuthorized(r, principal, tenantID, row) {
				continue
			}
			items = append(items, row)
			if len(items) == limit {
				return items, encodeApprovalRequestCursor(row), nil
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if len(rows) < options.Limit {
			return items, "", nil
		}
		if !refill {
			// Bound concurrent scans when a tenant has many hidden records.
			release, ok := a.acquireCostlyRead("approval-page", tenantID)
			if !ok {
				return nil, "", errStatus(http.StatusTooManyRequests, "Approval pages are busy. Retry shortly.")
			}
			defer release()
			refill = true
		}
		last := rows[len(rows)-1]
		at, err := time.Parse(time.RFC3339Nano, last.CreatedAt)
		if err != nil || last.ID == "" || options.AfterCreatedAt != nil && (at.After(*options.AfterCreatedAt) || at.Equal(*options.AfterCreatedAt) && last.ID >= options.AfterID) {
			return nil, "", errors.New("approval queue failed to advance")
		}
		options.AfterCreatedAt, options.AfterID = &at, last.ID
		// Refill in bounded batches even for callers requesting a single item.
		options.Limit = 100
	}
}

func encodeApprovalRequestCursor(record ApprovalRequestRecord) string {
	return base64.RawURLEncoding.EncodeToString([]byte(record.CreatedAt + "\x00" + record.ID))
}

func decodeApprovalRequestCursor(cursor string) (time.Time, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", err
	}
	createdAt, id, ok := strings.Cut(string(raw), "\x00")
	if !ok {
		return time.Time{}, "", errors.New("approval cursor is incomplete")
	}
	parsed, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return time.Time{}, "", err
	}
	if _, err := googleuuid.Parse(id); err != nil {
		return time.Time{}, "", err
	}
	return parsed.UTC(), id, nil
}

func approvalResponseFor(record ApprovalRequestRecord, approver string) approvalResponse {
	return approvalResponse{
		ID: record.ID, IntentDigest: record.IntentDigest, Resource: record.ResourceID,
		Action: record.Action, Approver: approver, Approvals: record.ApprovalCount,
		ApprovalCount: record.ApprovalCount, RequiredApprovals: record.RequiredApprovals,
		Status: record.Status,
	}
}

func approvalDecisionBinding(command ApprovalDecisionCommand) (string, error) {
	raw, err := json.Marshal(struct {
		Domain  string                  `json:"domain"`
		Command ApprovalDecisionCommand `json:"command"`
	}{Domain: "trstctl.api.operation-approval-decision.v1", Command: command})
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(raw), nil
}

func approvalAPIError(err error) error {
	switch {
	case errors.Is(err, store.ErrApprovalRequestNotFound), errors.Is(err, store.ErrApprovalDigestMismatch):
		return errStatus(http.StatusNotFound, "resource not found")
	case errors.Is(err, store.ErrApprovalSelfDecision), errors.Is(err, store.ErrSelfIssuanceApproval):
		return errStatus(http.StatusForbidden, "approval requester cannot approve their own request")
	case errors.Is(err, store.ErrApprovalSoleOperatorUnavailable):
		return errStatus(http.StatusForbidden, "single-operator approval is not available: the tenant has not turned single-operator mode on, or another member can operate this tenant and must approve")
	case errors.Is(err, store.ErrApprovalSoleOperatorNotRequester):
		return errStatus(http.StatusForbidden, "single_operator is for the requester approving their own request; approve without it")
	case errors.Is(err, store.ErrApprovalIssuanceApplicant):
		return errStatus(http.StatusForbidden, "the original certificate applicant cannot review signing. Ask an independent reviewer to decide this request.")
	case errors.Is(err, store.ErrApprovalReviewerNotIndependent):
		return errStatus(http.StatusForbidden, "approval requires an independent reviewer")
	case errors.Is(err, store.ErrApprovalNeedsSignedInPerson):
		return errStatus(http.StatusForbidden, "approve this request in the console, where you are signed in: a token of yours may be the program that asked for it")
	case errors.Is(err, store.ErrApprovalExpired):
		return errStatus(http.StatusConflict, "approval request expired")
	case errors.Is(err, store.ErrApprovalWithdrawn):
		return errStatus(http.StatusConflict, "the requester withdrew this request, so there is nothing to decide. Ask them to make it again if the change is still needed")
	case errors.Is(err, store.ErrApprovalSuperseded):
		return errStatus(http.StatusConflict, "approval request superseded")
	case errors.Is(err, store.ErrApprovalNotWithdrawable):
		return errStatus(http.StatusConflict, "a reviewer denied this request, so it cannot be withdrawn")
	case errors.Is(err, store.ErrApprovalConsumed):
		return errStatus(http.StatusConflict, "approval authority already consumed")
	case errors.Is(err, store.ErrApprovalDrifted):
		return errStatus(http.StatusConflict, "approval target version or state drifted")
	case errors.Is(err, store.ErrApprovalDenied):
		return errStatus(http.StatusConflict, "a reviewer denied this request, so nothing is waiting")
	case errors.Is(err, store.ErrApprovalNotReady):
		return errStatus(http.StatusConflict, "approval request has not reached quorum")
	case errors.Is(err, store.ErrOwnershipNotReady):
		return errWithStatus(http.StatusConflict, err)
	default:
		return err
	}
}

func validApprovalStatus(status string) bool {
	switch status {
	case store.ApprovalStatusPending, store.ApprovalStatusApproved,
		store.ApprovalStatusDenied, store.ApprovalStatusExpired,
		store.ApprovalStatusSuperseded, store.ApprovalStatusConsumed:
		return true
	default:
		return false
	}
}

var identityApprovalActions = []string{"issue", "rotate", "revoke", "sign"}

func isIdentityApprovalAction(action string) bool {
	for _, allowed := range identityApprovalActions {
		if action == allowed {
			return true
		}
	}
	return false
}
