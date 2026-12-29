// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/store"
)

// singleOperatorGuidance is the operator-facing description of the switch.
const singleOperatorGuidance = "Single-operator mode lets the only operator of this tenant approve their own " +
	"requests. It applies to a kind of request only while nobody else holds the right that decides it " +
	"(see kinds). Each such approval is recorded as a single-operator approval in this tenant's " +
	"history. It is not available under regulated governance. This setting governs who may review a request. Each operation has its own approval policy."

// singleOperatorRoutes serves the tenant's single-operator setting. Reading
// needs access:read, like the other tenant settings; changing it needs the
// administrator's wildcard permission, because it lowers an approval control.
func (a *API) singleOperatorRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/single-operator", opID: "getSingleOperator", summary: "Read whether the only operator of this tenant may approve their own requests", handler: a.getSingleOperator, resSchema: "SingleOperator", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/tenant/governance", opID: "getGovernance", summary: "Read how this installation is governed: regulated or standard, how many approvals a request needs, and who can give them", handler: a.getGovernance, resSchema: "Governance", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/tenant/single-operator", opID: "putSingleOperator", summary: "Allow or stop allowing the only operator of this tenant to approve their own requests (administrator only)", handler: a.putSingleOperator, reqSchema: "SingleOperatorInput", resSchema: "SingleOperator", successCode: "200", mutation: true, perm: authz.Wildcard},
	}
}

type singleOperatorBody struct {
	Enabled *bool `json:"enabled"`
	// Reason is why, in the operator's words; it is recorded with the change.
	Reason string `json:"reason,omitempty"`
}

// maxSingleOperatorReason bounds the recorded reason.
const maxSingleOperatorReason = 500

type singleOperatorResponse struct {
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	SetBy      string `json:"set_by"`
	SetAt      string `json:"set_at"`
	Available  bool   `json:"available"`
	// SoleOperatorStanding is true when the caller may approve their own request alone for
	// every kind they can decide; Kinds has the answer for each kind.
	SoleOperatorStanding bool `json:"sole_operator_standing"`
	// OnlyOperator says that nobody else can decide anything that the caller can decide,
	// whether or not the mode is on. With the mode off, such a caller's own requests wait for
	// an approver who does not exist. A screen about one kind of request reads Kinds instead.
	OnlyOperator bool `json:"only_operator"`
	// Kinds says, for each kind of request, whether the caller may approve their own request
	// of that kind alone now, and who else can decide it.
	Kinds []singleOperatorKind `json:"kinds"`
	// ZeroTrustApproval is true while this tenant runs zero-trust approval
	// mode (its own approver key is pinned in the signer). The setting then
	// cannot be turned on and gives no standing.
	ZeroTrustApproval            bool   `json:"zero_trust_approval"`
	Guidance                     string `json:"guidance"`
	SecretChangeApprovalRequired *bool  `json:"secret_change_approval_required,omitempty"`
}

// singleOperatorKind is one kind of request in the setting's answer.
type singleOperatorKind struct {
	Kind  string `json:"kind"`
	Title string `json:"title"`
	// MayApproveAlone is true when the mode is on and the caller holds the right that decides
	// this kind and nobody else does.
	MayApproveAlone bool `json:"may_approve_alone"`
	// OthersWhoDecide names the people besides the caller who can decide this kind.
	OthersWhoDecide []string `json:"others_who_decide"`
	// Operations are the resource and action pairs of the approval queue ("identity/issue")
	// that belong to this kind, so a screen can find the kind of a request it lists.
	Operations []string `json:"operations"`
	// YouCanDecide is true when the caller holds the right that decides this kind.
	YouCanDecide bool `json:"you_can_decide"`
}

func kindOperations(kind authz.ApprovalKind) []string {
	operations := []string{}
	for _, op := range authz.ApprovalOperations() {
		if op.Kind == kind {
			for _, action := range op.Actions {
				operations = append(operations, op.Resource+"/"+action)
			}
		}
	}
	return operations
}

func singleOperatorKindNames() []string {
	var names []string
	for _, kind := range authz.ApprovalKinds() {
		names = append(names, string(kind))
	}
	return names
}

func (a *API) singleOperatorFrom(ctx context.Context, p store.SingleOperatorPolicy, found bool) singleOperatorResponse {
	zeroTrust := a.store != nil && a.store.TenantApprovalPinned(p.TenantID)
	out := singleOperatorResponse{Configured: found, Enabled: p.Enabled, SetBy: p.SetBy,
		Available: !a.regulatedGovernance && !zeroTrust, ZeroTrustApproval: zeroTrust, Guidance: singleOperatorGuidance}
	out.Kinds = a.singleOperatorKinds(ctx, p.TenantID, out.Available)
	// The two summary fields hold only when they hold for everything the caller can decide.
	decidesAny, anyWithOthers, anyNotAlone := false, false, false
	for _, k := range out.Kinds {
		decidesAny = decidesAny || k.YouCanDecide
		anyWithOthers = anyWithOthers || k.YouCanDecide && len(k.OthersWhoDecide) > 0
		anyNotAlone = anyNotAlone || k.YouCanDecide && !k.MayApproveAlone
	}
	out.OnlyOperator = decidesAny && !anyWithOthers
	out.SoleOperatorStanding = decidesAny && !anyNotAlone
	if a.secrets != nil {
		required := a.gate.RequireApproval
		out.SecretChangeApprovalRequired = &required
	}
	if !p.SetAt.IsZero() {
		out.SetAt = p.SetAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (a *API) getSingleOperator(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	policy, found, err := a.store.SingleOperatorPolicyFor(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	policy.TenantID = tenantID
	a.writeJSON(w, http.StatusOK, a.singleOperatorFrom(r.Context(), policy, found))
}

//trstctl:mutation
func (a *API) putSingleOperator(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "whether the only operator may approve their own requests"); err != nil {
			return 0, nil, err
		}
		var body singleOperatorBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if body.Enabled == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "enabled is required")
		}
		if *body.Enabled && a.regulatedGovernance {
			return 0, nil, errStatus(http.StatusConflict, "single-operator mode is not available: this deployment runs ca.governance_mode regulated, which requires distinct approvers")
		}
		if *body.Enabled && a.store.TenantApprovalPinned(tenantID) {
			return 0, nil, errStatus(http.StatusConflict, "single-operator mode is not available: this tenant runs zero-trust approval mode (its own approver key is pinned in the signer), which requires its own approver's approval and cannot be combined with one operator approving their own requests")
		}
		reason := strings.TrimSpace(body.Reason)
		if utf8.RuneCountInString(reason) > maxSingleOperatorReason || inputtext.ValidateString(reason) != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "reason must be at most 500 characters of text")
		}
		set, err := a.orch.SetSingleOperator(ctx, tenantID, *body.Enabled, principalSubject(ctx), reason)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, a.singleOperatorFrom(ctx, store.SingleOperatorPolicy{TenantID: tenantID, Enabled: set.Enabled,
			SetBy: set.SetBy, SetAt: set.SetAt}, true), nil
	})
}

// singleOperatorKinds reads the caller's standing for every kind of request with the same
// check that the approval transaction makes. A read failure must never suggest that the
// exception is available.
func (a *API) singleOperatorKinds(ctx context.Context, tenantID string, available bool) []singleOperatorKind {
	out := make([]singleOperatorKind, 0, len(authz.ApprovalKinds()))
	var standings []store.KindStanding
	if a.store != nil {
		standings, _ = a.store.SingleOperatorStandings(ctx, tenantID, principalSubject(ctx))
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	for _, st := range standings {
		decides := principal.Can(st.Kind.Right(), authz.Scope{TenantID: tenantID})
		out = append(out, singleOperatorKind{Kind: string(st.Kind), Title: st.Kind.Title(), OthersWhoDecide: st.Others, Operations: kindOperations(st.Kind),
			MayApproveAlone: available && st.Alone && decides, YouCanDecide: decides})
	}
	return out
}

// Use the same membership and tenant checks as the approval transaction.
// A read failure must never suggest that the exception is available.
func (a *API) hasSingleOperatorStanding(ctx context.Context, tenantID string, kind authz.ApprovalKind) bool {
	if a.store == nil || a.regulatedGovernance {
		return false
	}
	ok, err := a.store.SingleOperatorStanding(ctx, tenantID, principalSubject(ctx), kind)
	return err == nil && ok
}

func (a *API) isOnlyOperator(ctx context.Context, tenantID string, kind authz.ApprovalKind) bool {
	if a.store == nil {
		return false
	}
	only, err := a.store.OnlyOperator(ctx, tenantID, principalSubject(ctx), kind)
	return err == nil && only
}

// singleOperatorHint is the sentence a refusal appends when the caller tried to
// approve their own request and nobody else can decide it: with the mode on, that they may
// mark the approval; with it off, how to turn it on. It is empty otherwise, so a
// two-person tenant never hears about an option it does not have.
func (a *API) singleOperatorHint(ctx context.Context, tenantID string, kind authz.ApprovalKind) string {
	if a.hasSingleOperatorStanding(ctx, tenantID, kind) {
		return `; single-operator mode is on for this tenant, so if you are the only one who can decide ` + kindTitle(kind) + `, send "single_operator": true with this approval`
	}
	if a.store == nil || a.regulatedGovernance || a.store.TenantApprovalPinned(tenantID) || !a.isOnlyOperator(ctx, tenantID, kind) {
		return ""
	}
	return `; nobody else can decide ` + kindTitle(kind) + `, so an administrator may turn on single-operator mode (PUT /api/v1/tenant/single-operator with "enabled": true) and approve it alone`
}

// ceremonySoleOperatorHint is singleOperatorHint for a CA ceremony, which the command line approves
// with a flag: with the mode on it names the flag.
func (a *API) ceremonySoleOperatorHint(ctx context.Context, tenantID string) string {
	if a.hasSingleOperatorStanding(ctx, tenantID, authz.ApprovalCACeremonies) {
		return `; single-operator mode is on for this tenant, so if you are its only operator, approve your own ceremony with trstctl-cli ca ceremonies approve <id> --single-operator=true`
	}
	return a.singleOperatorHint(ctx, tenantID, authz.ApprovalCACeremonies)
}

// kindTitle names a kind of request in a sentence, with a plain fallback for a kind that has
// no entry.
func kindTitle(kind authz.ApprovalKind) string {
	if title := kind.Title(); title != "" {
		return title
	}
	return "this kind of request"
}

// selfApprovalRefusal is the 403 for a requester deciding their own request,
// with the single-operator hint when it applies.
func (a *API) selfApprovalRefusal(ctx context.Context, tenantID string, kind authz.ApprovalKind, base string) *apiError {
	refusal := errStatus(http.StatusForbidden, base+a.singleOperatorHint(ctx, tenantID, kind))
	// The orchestrator records a refused rule approval itself.
	refusal.selfApproval = kind != authz.ApprovalProfiles
	return refusal
}

// selfApprovalStatus is a refused self-approval that is not answered with the usual 403.
func selfApprovalStatus(status int, detail string) *apiError {
	refusal := errStatus(status, detail)
	refusal.selfApproval = true
	return refusal
}

// recordSelfApprovalRefusal puts a refused self-approval on record, at whichever gate it
// was refused. The refusal stands whether or not the record could be written.
func (a *API) recordSelfApprovalRefusal(ctx context.Context, tenantID string, r *http.Request, err error) {
	var refusal *apiError
	if !errors.As(err, &refusal) || !refusal.selfApproval || a.orch == nil {
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if recordErr := a.orch.RecordRefusedSelfApproval(ctx, tenantID, principal.Subject, r.URL.Path, a.namesAtGate(ctx, tenantID, r.URL.Path)); recordErr != nil {
		slog.ErrorContext(ctx, "a refused self-approval could not be recorded",
			slog.String("tenant_id", tenantID), slog.String("error", recordErr.Error()))
	}
}

// approvalAPIErrorFor is approvalAPIError for a caller whose tenant is known:
// a self-decision refusal carries the single-operator hint when it applies.
func (a *API) approvalAPIErrorFor(ctx context.Context, tenantID string, kind authz.ApprovalKind, err error) error {
	if errors.Is(err, store.ErrApprovalSelfDecision) || errors.Is(err, store.ErrSelfIssuanceApproval) {
		return a.selfApprovalRefusal(ctx, tenantID, kind, "approval requester cannot approve their own request")
	}
	if errors.Is(err, store.ErrApprovalSoleOperatorUnavailable) {
		return a.soleOperatorUnavailable(ctx, tenantID, kind)
	}
	return approvalAPIError(err)
}

// SoleOperatorUnavailableText is the refusal of a single-operator mark by subject. It says
// which of the reasons holds: the tenant has not turned the mode on, the tenant runs
// zero-trust approval, or someone else can decide the kind of request. When the only person
// who can decide is not the subject, which is what happens to a token created for another
// subject, it names both.
func SoleOperatorUnavailableText(d store.SingleOperatorDiagnosis, subject string, kind authz.ApprovalKind) string {
	return soleOperatorText(d, subject, kind, "approval", "approve")
}

// soleOperatorText is SoleOperatorUnavailableText for a decision called act, made by verb.
func soleOperatorText(d store.SingleOperatorDiagnosis, subject string, kind authz.ApprovalKind, act, verb string) string {
	title := kindTitle(kind)
	prefix := "single-operator " + act + " is not available: "
	var reasons []string
	switch {
	case d.ZeroTrust:
		return prefix + "this tenant runs zero-trust approval mode, so its own approver must " + verb
	case !d.Enabled:
		reasons = append(reasons, "the tenant has not turned single-operator mode on; an administrator turns it on with trstctl-cli tenant single-operator set --enabled=true, or in the console under Settings")
	}
	others := make([]string, 0, len(d.Operators))
	for _, operator := range d.Operators {
		if !authz.SameApprovalPrincipal(subject, operator) {
			others = append(others, operator)
		}
	}
	switch {
	case len(others) == 0:
	case !d.SubjectOperates && len(others) == 1:
		reasons = append(reasons, fmt.Sprintf("you are acting as %q, but the only person who can decide %s is %q; %s with a sign-in or a token of %q (trstctl-cli token create makes one)", subject, title, others[0], verb, others[0]))
	case d.SubjectOperates:
		reasons = append(reasons, fmt.Sprintf("%s can also decide %s, so one of you approves the other's", strings.Join(others, ", "), title))
	default:
		reasons = append(reasons, fmt.Sprintf("you are acting as %q, and these members can decide %s, so one of them must %s: %s", subject, title, verb, strings.Join(others, ", ")))
	}
	if len(reasons) == 0 {
		return prefix + "the tenant has not turned single-operator mode on, or someone else can decide " + title + " and must " + verb
	}
	return prefix + strings.Join(reasons, "; ")
}

// soleOperatorUnavailable is the 403 for a single-operator mark that holds no standing. A
// failure to read the reasons gives the general text, never a different refusal.
func (a *API) soleOperatorUnavailable(ctx context.Context, tenantID string, kind authz.ApprovalKind) *apiError {
	return a.soleOperatorRefusal(ctx, tenantID, kind, "approval", "approve")
}

func (a *API) soleOperatorRefusal(ctx context.Context, tenantID string, kind authz.ApprovalKind, act, verb string) *apiError {
	subject := principalSubject(ctx)
	var d store.SingleOperatorDiagnosis
	err := errors.New("no store")
	if a.store != nil {
		d, err = a.store.DiagnoseSingleOperator(ctx, tenantID, subject, kind)
	}
	if err != nil {
		return errStatus(http.StatusForbidden, "single-operator "+act+" is not available: the tenant has not turned single-operator mode on, or someone else can decide "+kindTitle(kind)+" and must "+verb)
	}
	return errStatus(http.StatusForbidden, soleOperatorText(d, subject, kind, act, verb))
}
