// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/policy"
)

func (a *API) checkABAC(ctx context.Context, r *http.Request, principal authz.Principal, perm authz.Permission, target authz.Scope) error {
	if a.abac == nil {
		return nil
	}
	now := time.Now().UTC()
	if a.abacNow != nil {
		now = a.abacNow().UTC()
	}
	resource := map[string]string{
		"request.method": r.Method,
		"request.path":   r.URL.Path,
	}
	if target.Project != "" {
		resource["request.project"] = target.Project
		resource["project"] = target.Project
	}
	if target.Profile != "" {
		resource["request.profile"] = target.Profile
		resource["profile"] = target.Profile
	}
	if target.Issuer != "" {
		resource["request.issuer"] = target.Issuer
		resource["issuer"] = target.Issuer
	}
	in := policy.ABACInput{
		Permission: string(perm),
		TenantID:   principal.TenantID,
		Actor:      principal.Subject,
		ActorAttrs: map[string]string{
			"subject": principal.Subject,
			"roles":   strings.Join(principalRoles(principal), ","),
		},
		Resource:   resource,
		Env:        copyStringMap(a.abacEnvironment),
		Now:        now.Format(time.RFC3339),
		NowUnix:    now.Unix(),
		NowHourUTC: now.Hour(),
		NowWeekday: now.Weekday().String(),
	}
	d, err := evaluateDeny(ctx, a.abac, in, perm)
	switch {
	case errors.Is(err, bulkhead.ErrRejected), errors.Is(err, policy.ErrPolicyEvaluationBusy), errors.Is(err, context.DeadlineExceeded):
		return errStatus(http.StatusServiceUnavailable, "ABAC engine busy; retry")
	case errors.Is(err, policy.ErrDecisionAuditUnavailable):
		return errStatus(http.StatusServiceUnavailable, "ABAC decision audit unavailable; retry")
	case err != nil:
		return errStatus(http.StatusForbidden, "denied by ABAC (evaluation error)")
	case d.Deny:
		reason := d.Reason
		if reason == "" {
			reason = "denied by ABAC"
		}
		return errStatus(http.StatusForbidden, "denied by ABAC: "+reason)
	default:
		return nil
	}
}

// evaluateDeny asks the deny rules about perm and about every broader permission
// that includes it, and one denial is enough. A rule written for a wide
// permission thereby keeps stopping what was later split off it.
func evaluateDeny(ctx context.Context, rules ABACDenyEvaluator, in policy.ABACInput, perm authz.Permission) (policy.ABACDecision, error) {
	words := []authz.Permission{perm}
	for _, name := range authz.PermissionsGranting(perm) {
		if broader := authz.Permission(name); broader != perm && broader != authz.Wildcard {
			words = append(words, broader)
		}
	}
	var decision policy.ABACDecision
	var err error
	for _, word := range words {
		in.Permission = string(word)
		if decision, err = rules.EvaluateDeny(ctx, in); err != nil || decision.Deny {
			break
		}
	}
	return decision, err
}
