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
	// Facts are the stored lines that Asked is read from; the answer carries Asked.
	Facts []string `json:"-"`
	// NotReady says what would stop the work today, read when the request is
	// shown.
	NotReady   []string `json:"not_ready,omitempty"`
	OwnRequest bool     `json:"own_request"`
	// DeciderCount and Deciders say who can decide a waiting request; the names are for a
	// caller who may read the organization's people.
	DeciderCount      *int     `json:"deciders_count,omitempty"`
	Deciders          []string `json:"deciders,omitempty"`
	ApprovalCount     int      `json:"approval_count"`
	RequiredApprovals int      `json:"required_approvals"`
	Status            string   `json:"status"`
	// CoveredBy names the certificate request decision that stood for this
	// signing approval.
	CoveredBy *store.ApprovalCover `json:"covered_by,omitempty"`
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
// cursor plus the rights whose requests the authenticated principal may review. The store
// applies them in SQL; the API independently rechecks every returned row.
type ApprovalRequestListOptions struct {
	Status         string
	AfterCreatedAt *time.Time
	AfterID        string
	Limit          int
	Visibility     store.OperationApprovalVisibility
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
		items[i].Asked = append(askedFromEvidence(append(items[i].EvidenceRefs, items[i].Facts...)), a.migrationAsked(ctx, tenantID, items[i])...)
		items[i].Asked = append(items[i].Asked, a.keyAsked(ctx, tenantID, items[i])...)
		items[i].Asked = append(items[i].Asked, a.requestEffects(ctx, tenantID, items[i])...)
		items[i].Asked = append(items[i].Asked, askedFromReferences(items[i].EvidenceRefs)...)
		items[i].Asked = append(items[i].Asked, a.ownerAsked(ctx, tenantID, items[i].EvidenceRefs)...)
		if items[i].ResourceKind == "ordered_rollout" && items[i].Status == "pending" {
			gaps, err := a.orderedRolloutNotReady(ctx, tenantID, items[i].Facts)
			if err != nil {
				return err
			}
			items[i].NotReady = gaps
		}
		requester := items[i].Requester
		if _, known := own[requester]; !known {
			var err error
			if own[requester], err = a.ownRequest(ctx, tenantID, requester, principal); err != nil {
				return err
			}
		}
		items[i].OwnRequest = own[requester]
		if err := a.describeCover(ctx, tenantID, &items[i]); err != nil {
			return err
		}
	}
	return a.sayWhoCanDecide(ctx, tenantID, items)
}

// describeCover counts the certificate request's approval where it stood for
// the signing approval, and says who gave it.
func (a *API) describeCover(ctx context.Context, tenantID string, item *ApprovalRequestRecord) error {
	if a.store == nil || item.ResourceKind != "identity" || item.Action != "issue" || item.ApprovalCount != 0 ||
		item.Status != store.ApprovalStatusApproved && item.Status != store.ApprovalStatusConsumed {
		return nil
	}
	cover, err := a.store.SigningCover(ctx, tenantID, item.ID)
	if err != nil || cover == nil {
		return err
	}
	item.CoveredBy, item.ApprovalCount = cover, item.RequiredApprovals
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
	if len(visibility) == 0 {
		a.writeError(w, errStatus(http.StatusForbidden, "forbidden: no approval-review domain is authorized"))
		return
	}
	items, next, err := a.visibleApprovalPage(r, principal, tenantID, lister, ApprovalRequestListOptions{
		Status: status, AfterCreatedAt: afterCreatedAt, AfterID: afterID, Limit: limit, Visibility: visibility,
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
	for i := range items {
		items[i].Asked = append(items[i].Asked, a.ruleAsked(r, tenantID, items[i])...)
	}
	list := approvalRequestList{Items: items, NextCursor: next}
	if !slices.Contains(visibility, authz.Wildcard) && a.store != nil && (status == "" || status == store.ApprovalStatusPending) {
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
				return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, command.kind(), err)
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
				return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, command.kind(), err)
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
				return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, command.kind(), err)
			}
			return http.StatusOK, approvalResponseFor(record, principal.Subject), nil
		})
}

// kind is the kind of request the command decides, from the exact resource and action it expects.
func (c ApprovalDecisionCommand) kind() authz.ApprovalKind {
	return authz.ApprovalKindOf(c.ExpectedResourceKind, c.ExpectedAction)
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

func (a *API) approvalListVisibility(r *http.Request, principal authz.Principal, tenantID string) store.OperationApprovalVisibility {
	return store.OperationApprovalVisibilityFor(func(right authz.Permission) bool {
		return a.approvalReadable(r, principal, tenantID, right)
	})
}

func (a *API) approvalRecordAuthorized(r *http.Request, principal authz.Principal, tenantID string, record ApprovalRequestRecord) bool {
	permission, ok := approvalRecordPermission(record.ResourceKind, record.Action)
	if !ok || !a.approvalReadable(r, principal, tenantID, permission) {
		return false
	}
	// A236-L1: a request about a restricted environment's secret, or a
	// promotion into one, is listed only to the members granted it.
	allowed, err := a.approvalRecordSecretScopeAllows(r.Context(), tenantID, record, false)
	return err == nil && allowed
}

// approvalReadable says whether the caller may see requests of one review domain, which
// is more than who may decide them. What an assistant proposes and what only an
// administrator decides is listed to whoever administers access, also with an access key,
// so the command line shows what the console shows. A key for an assistant that reads who
// may do what reads the queue too; it can never decide.
func (a *API) approvalReadable(r *http.Request, principal authz.Principal, tenantID string, right authz.Permission) bool {
	switch {
	case principal.Assistant && a.approvalPermissionAuthorized(r, principal, tenantID, authz.AccessRead):
		return true
	case right == authz.Wildcard && a.approvalPermissionAuthorized(r, principal, tenantID, authz.AccessWrite):
		return true
	}
	return a.approvalPermissionAuthorized(r, principal, tenantID, right)
}

// approvalRecordSecretScopeAllows says whether the caller may see (write
// false) or decide (write true) a secret approval record under its restricted
// environment; other records are governed by their kind's permission alone.
func (a *API) approvalRecordSecretScopeAllows(ctx context.Context, tenantID string, record ApprovalRequestRecord, write bool) (bool, error) {
	// A236-L1, A237-L1: the environment of the secret the record changes.
	name, ok := approvalresource.SecretName(record.ResourceKind, record.ResourceID, record.EvidenceRefs)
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
		// What an assistant asked for is decided by a person who is signed in.
		if record.ResourceKind == store.MCPApprovalKind {
			return errStatus(http.StatusForbidden, "forbidden: sign in to the console, a person decides here. An access key cannot decide what an assistant asked for")
		}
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
		if !authenticated {
			return approvalAPIError(store.ErrApprovalSelfDecision)
		}
		refusal := a.approvalAPIErrorFor(r.Context(), tenantID, authz.ApprovalKindOf(record.ResourceKind, record.Action), store.ErrApprovalSelfDecision)
		if command.Decision == store.ApprovalDecisionApprove {
			// The routes call this before they record a decision, so the refusal is
			// put on record here.
			a.recordSelfApprovalRefusal(r.Context(), tenantID, r, refusal)
		}
		return refusal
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

func approvalRecordPermission(resourceKind, action string) (authz.Permission, bool) {
	right := authz.ApprovalKindOf(resourceKind, action).Right()
	return right, right != ""
}

func approvalOperationEnums() (kinds, actions []string, byKind map[string][]string) {
	byKind = make(map[string][]string)
	for _, op := range authz.ApprovalOperations() {
		if _, ok := byKind[op.Resource]; !ok {
			kinds = append(kinds, op.Resource)
		}
		byKind[op.Resource] = append(byKind[op.Resource], op.Actions...)
		for _, action := range op.Actions {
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
			if name, ok := approvalresource.SecretName(row.ResourceKind, row.ResourceID, row.EvidenceRefs); ok && a.store != nil {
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
	var short *TooFewDecidersError
	switch {
	case errors.As(err, &short):
		refusal := errStatus(http.StatusConflict, short.Detail)
		refusal.tooFew = true
		return refusal
	case errors.Is(err, store.ErrApprovalGains):
		return errStatus(http.StatusForbidden, strings.TrimPrefix(err.Error(), store.ErrApprovalGains.Error()+": ")+
			", so your approval does not count. Another person has to approve it")
	case errors.Is(err, store.ErrApprovalRequestNotFound), errors.Is(err, store.ErrApprovalDigestMismatch):
		return errStatus(http.StatusNotFound, "resource not found")
	case errors.Is(err, store.ErrApprovalSelfDecision), errors.Is(err, store.ErrSelfIssuanceApproval):
		refusal := errStatus(http.StatusForbidden, "approval requester cannot approve their own request")
		refusal.selfApproval = true
		return refusal
	case errors.Is(err, store.ErrApprovalSoleOperatorUnavailable):
		return errStatus(http.StatusForbidden, "single-operator approval is not available: the tenant has not turned single-operator mode on, or someone else can decide this request and must approve")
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
	case errors.Is(err, store.ErrApprovedTargetSettled):
		return errStatus(http.StatusConflict, "this change has just been made: send the same request again to read its result")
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
