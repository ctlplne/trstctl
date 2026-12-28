// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"trstctl.com/trstctl/internal/authz"
)

// waitingRequestIDPattern finds the request that a refusal in the text form
// "approval_required... request_id=..." waits for.
var waitingRequestIDPattern = regexp.MustCompile(`approval_required\S*[^\n]*?request_id=([0-9a-f]{8}-[0-9a-f-]{27})`)

// waitingDecidersListed bounds how many people a refusal names.
const waitingDecidersListed = 5

// sayWhoDecides completes a refusal that waits for an approval: the request, who
// can decide it and where. It works from the refusal itself, so every step that
// waits says the same, whichever handler refused. People are named to a caller who
// may see them; the refusal is completed after the recorder of repeated commands, so
// no copy of a name stays behind.
func (a *API) sayWhoDecides(r *http.Request, tenantID string, err error) error {
	ctx := r.Context()
	var refusal *apiError
	if a.store == nil || !errors.As(err, &refusal) || refusal.status != http.StatusForbidden {
		return err
	}
	id, _ := refusal.ext["approval_request_id"].(string)
	if found := waitingRequestIDPattern.FindStringSubmatch(refusal.detail); id == "" && found != nil {
		id = found[1]
	}
	if id == "" {
		return err
	}
	request, lookupErr := a.store.GetOperationApproval(ctx, tenantID, id)
	if lookupErr != nil || request.Status != "pending" {
		return err
	}
	kind := authz.ApprovalKindOf(request.ResourceKind, request.Action)
	others, lookupErr := a.store.OthersWhoCouldDecide(ctx, tenantID, request.Requester, kind, waitingDecidersListed)
	if lookupErr != nil {
		return err
	}
	who := "Nobody else holds the right to decide it yet; give it to another person on the Access page."
	principal, known := ctx.Value(principalCtxKey).(authz.Principal)
	switch {
	case len(others) > 0 && (!known || !a.mayReadPeople(r, principal)):
		who, others = "Another person with the right to approve decides it.", nil
	case len(others) > 0:
		// A sign-in's name reads better than the identity provider's ID.
		if names, nameErr := a.store.SubjectNames(ctx, tenantID, others); nameErr == nil {
			for i, subject := range others {
				if names[subject] != "" {
					others[i] = names[subject]
				}
			}
		}
		who = "Who can decide: " + strings.Join(others, ", ") + "."
	}
	completed := *refusal
	completed.detail = strings.TrimSuffix(refusal.detail, ".") + ". " + who + " Open /approvals?request=" + id +
		", or run trstctl-cli approval-requests list."
	completed.ext = map[string]any{"approval_request_id": id}
	if len(others) > 0 {
		completed.ext["deciders"] = others
	}
	for name, value := range refusal.ext {
		completed.ext[name] = value
	}
	if completed.ext["code"] == nil {
		completed.ext["code"] = "approval_required"
	}
	return &completed
}
