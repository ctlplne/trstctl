// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify/tenantchannel"
)

// An assistant's change that needs a decision is first recorded as an approval
// request, and the route runs only after a person approves. Nobody should
// approve a change that the route would refuse anyway, so everything the route
// can already know is checked before the request is recorded: the permissions
// it needs, the contract of its request, whether its service is on, and the
// validation or review of its own.

// mcpChangeInput is what a change names: its path values, query and body.
type mcpChangeInput struct {
	path  func(name string) string
	query url.Values
	body  map[string]any
}

func (in mcpChangeInput) text(name string) string {
	switch v := in.body[name].(type) {
	case string:
		return strings.TrimSpace(v)
	}
	return ""
}

func (in mcpChangeInput) has(name string) bool { return in.body[name] != nil }

func (in mcpChangeInput) hasList(name string) bool {
	list, _ := in.body[name].([]any)
	return len(list) > 0
}

// mcpHandlerPermission is a permission that a route's handler checks beyond
// the route's own, and the request that makes it check it. A nil applies means
// every request.
type mcpHandlerPermission struct {
	perm    authz.Permission
	applies func(in mcpChangeInput) bool
}

// mcpHandlerPermissions lists, by operation, the permissions that only a
// handler checks, so that the check before a proposal sees them too. The
// handlers stay the authority: a right missing here costs a refusal after the
// approval instead of before it, never a right that is skipped.
var mcpHandlerPermissions = map[string][]mcpHandlerPermission{
	"erasePrivacySubject":                     {{perm: authz.AccessWrite}},
	"revokeRogueCertificateAtIssuer":          {{perm: authz.CertsIssue}},
	"bindIdentityConnectorTarget":             {{perm: authz.IdentitiesWrite}},
	"queuePAMServiceDependentRotation":        {{perm: authz.SecretsWrite}},
	"requestPAMServiceReconciliationApproval": {{perm: authz.SecretsWrite}},
	"bulkRevokeCertificates": {{perm: authz.CertsRevoke, applies: func(in mcpChangeInput) bool {
		return in.hasList("certificate_ids")
	}}},
	"startRehearsalRun": {{perm: authz.ConnectorsWrite, applies: func(in mcpChangeInput) bool {
		return in.text("mode") == "sandbox_execution"
	}}},
	"startFleetReissuance": {{perm: authz.IncidentsGameDay, applies: func(in mcpChangeInput) bool {
		return in.text("mode") == "game_day"
	}}},
	"claimDiscoveryFinding": {{perm: authz.IdentitiesRead, applies: func(in mcpChangeInput) bool {
		return in.text("expected_run_id") != ""
	}}},
	"requestInstallationCheck": {{perm: authz.CertsIssue, applies: func(in mcpChangeInput) bool {
		return in.text("renewal_key") == "host_generated"
	}}},
	"applySwitchingImport": accountOrderPermissions(),
	"runRemediationPlaybook": {{perm: authz.CertsIssue, applies: func(in mcpChangeInput) bool {
		return in.path("id") == remediationPlaybookRotateIdentity
	}}},
}

// accountOrderPermissions are the reads that reviewing a discovered CA account
// order needs, which only an import of such an order asks for.
func accountOrderPermissions() []mcpHandlerPermission {
	applies := func(in mcpChangeInput) bool { return in.has("account_order") }
	return []mcpHandlerPermission{
		{perm: authz.DiscoveryRead, applies: applies},
		{perm: authz.CertsRead, applies: applies},
		{perm: authz.OwnersRead, applies: applies},
	}
}

// mcpOperationCheck is the validation or review that one operation has of its
// own. It returns the refusal that the operation itself would answer.
type mcpOperationCheck func(ctx context.Context, r *http.Request, p authz.Principal) error

// mcpOperationChecks maps an operation to its own check.
func (a *API) mcpOperationChecks() map[string]mcpOperationCheck {
	return map[string]mcpOperationCheck{
		"createNotificationChannel":       a.checkNotificationChannelChange,
		"updateNotificationChannel":       a.checkNotificationChannelChange,
		"createNotificationRoutingPolicy": a.checkNotificationRoutingPolicyChange,
		"updateNotificationRoutingPolicy": a.checkNotificationRoutingPolicyChange,
		"applyChangeSet":                  a.checkChangeSetApplication,
		"erasePrivacySubject":             a.checkPrivacyErasureReview,
	}
}

// bodyRequest is the call's request with a body that can be read again.
func bodyRequest(ctx context.Context, r *http.Request, body []byte) *http.Request {
	clone := r.Clone(ctx)
	clone.Body = io.NopCloser(bytes.NewReader(body))
	clone.ContentLength = int64(len(body))
	return clone
}

// preflightMCPChange refuses a change that its route would refuse, before an
// approval request is recorded. It writes the refusal and reports false.
func (a *API) preflightMCPChange(w http.ResponseWriter, r *http.Request, rt route, body []byte) bool {
	principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return false
	}
	if enabled, why := a.runtimeRouteAvailability(rt, principal.TenantID); !enabled {
		if why == "" {
			why = "this operation's service is not attached in this deployment"
		}
		a.writeError(w, errStatus(http.StatusServiceUnavailable, why))
		return false
	}
	if what, guarded := hostTokenGuarded[rt.opID]; guarded && a.store != nil {
		if err := a.refuseHostTokenOnClaimedTenant(r.Context(), principal.TenantID, what); err != nil {
			a.writeError(w, err)
			return false
		}
	}
	input := a.mcpChangeInput(r, body)
	if !a.holdsHandlerPermissions(w, r, principal, rt, input) {
		return false
	}
	if err := a.checkMCPChangeContract(rt, r, body); err != nil {
		a.writeError(w, err)
		return false
	}
	if check := a.mcpOperationChecks()[rt.opID]; check != nil {
		if err := check(r.Context(), bodyRequest(r.Context(), r, body), principal); err != nil {
			a.writeError(w, err)
			return false
		}
	}
	return true
}

func (a *API) mcpChangeInput(r *http.Request, body []byte) mcpChangeInput {
	in := mcpChangeInput{path: r.PathValue, query: r.URL.Query()}
	if len(bytes.TrimSpace(body)) > 0 {
		_ = json.Unmarshal(body, &in.body)
	}
	return in
}

// holdsHandlerPermissions checks the permissions the route lists as required
// whatever the request and those that only its handler checks.
func (a *API) holdsHandlerPermissions(w http.ResponseWriter, r *http.Request, p authz.Principal, rt route, in mcpChangeInput) bool {
	var needed []authz.Permission
	for _, also := range rt.alsoRequires {
		if also.tenantRequired {
			needed = append(needed, also.Permission)
		}
	}
	for _, extra := range mcpHandlerPermissions[rt.opID] {
		if extra.applies == nil || extra.applies(in) {
			needed = append(needed, extra.perm)
		}
	}
	scope := authz.Scope{TenantID: p.TenantID}
	for _, perm := range needed {
		if !p.Can(perm, scope) {
			w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.record(r, p, perm))
			a.writeProblem(w, deniedRoutePermission(perm))
			return false
		}
		if authz.IsComputed(perm) {
			continue
		}
		if err := a.checkABAC(r.Context(), r, p, perm, scope); err != nil {
			a.writeError(w, err)
			return false
		}
	}
	return true
}

// checkMCPChangeContract reads the call against the route's declared query
// parameters and request schema.
func (a *API) checkMCPChangeContract(rt route, r *http.Request, body []byte) error {
	checker := newMCPRequestChecker(a.spec.Components.Schemas)
	if err := checker.checkParams(rt.query, r.URL.Query(), "query"); err != nil {
		return err
	}
	if rt.reqSchema == "" || (rt.reqContentType != "" && !strings.Contains(rt.reqContentType, "json")) {
		return nil
	}
	return checker.checkBody(rt.reqSchema, rt.reqOptional, body)
}

// checkNotificationChannelChange applies the rules a tenant channel has: its id
// is its family, the family is one a tenant can use, the address is a public
// HTTPS URL and the credential is a secret reference.
func (a *API) checkNotificationChannelChange(_ context.Context, r *http.Request, p authz.Principal) error {
	var req notificationChannelRequest
	if err := decodeJSON(r, &req); err != nil {
		return errWithStatus(http.StatusBadRequest, err)
	}
	_, err := notificationChannelFromRequest(p.TenantID, canonicalNotificationChannelID(r.PathValue("id")), req, a.notificationEgress)
	return err
}

// checkNotificationRoutingPolicyChange runs the policy through the reading
// and the readiness check that saving it runs.
func (a *API) checkNotificationRoutingPolicyChange(ctx context.Context, r *http.Request, p authz.Principal) error {
	policy, err := a.decodeNotificationRoutingPolicyRequest(r, p.TenantID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		return err
	}
	return a.requireNotificationRoutingPolicyReady(ctx, p.TenantID, policy)
}

// checkChangeSetApplication plans the set the way applying it would: a set the
// principal may not write, one that is invalid, and one whose plan is stale
// are all refused here.
func (a *API) checkChangeSetApplication(ctx context.Context, r *http.Request, p authz.Principal) error {
	var req ChangeApplyRequest
	if err := decodeJSON(r, &req); err != nil {
		return errWithStatus(http.StatusBadRequest, err)
	}
	plan, _, err := a.planChangeSet(ctx, p, p.TenantID, req.ChangeSet)
	if err != nil {
		return err
	}
	if strings.TrimSpace(req.PlanDigest) != plan.PlanDigest {
		return errStatus(http.StatusConflict, "the plan is stale: the tenant or the change set differs from what was reviewed (current plan "+plan.PlanDigest+"); plan it again and review")
	}
	return nil
}

// checkPrivacyErasureReview holds an erasure to the review it names, before
// anyone is asked to approve it over records that have changed since.
func (a *API) checkPrivacyErasureReview(ctx context.Context, r *http.Request, p authz.Principal) error {
	var req privacySubjectErasureRequest
	if err := decodeJSON(r, &req); err != nil {
		return errWithStatus(http.StatusBadRequest, err)
	}
	req, err := normalizePrivacySubjectErasureRequest(req)
	if err != nil {
		return err
	}
	if req.ReviewedFingerprint == "" {
		return errStatus(http.StatusBadRequest, errPrivacyErasureNotReviewed)
	}
	if a.store == nil {
		return nil
	}
	review, err := a.reviewPrivacySubjectErasure(ctx, p.TenantID, req)
	if err != nil {
		return err
	}
	if !privacyReviewMatches(review, req.ReviewedFingerprint) {
		return errStatus(http.StatusConflict, errPrivacyErasureChanged)
	}
	return nil
}

// tenantFamilies is the list of notification channel families a tenant can
// create, for the request schema.
func tenantFamilies() []string { return append([]string(nil), tenantchannel.TenantFamilies...) }
