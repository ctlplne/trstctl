// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A governance change alters who may do what or what stands as evidence: activating a rule,
// giving a role that decides or administers, erasing a person, releasing a legal hold,
// stopping the audit feed. Where a second person decides certificates, one decides these too.

// governedChange is one such change, in the words its approver reads.
type governedChange struct {
	// Change names the act, ResourceKind and Action are its entry in the approval queue.
	Change, ResourceKind, Action string
	ResourceID, Name             string
	// From is the state the change starts from. It makes a later change of the same kind its
	// own request.
	From, Reason string
	// Statement says what changes, one sentence each.
	Statement []string
}

// governsChanges reports whether such a change needs a second person here.
func (a *API) governsChanges() bool { return a.regulatedGovernance || a.gate.RequireApproval }

// decideGovernanceChange records one change with its reason and, where a second person
// decides, first asks for that decision. command names the request, so that a retry of it is
// not a second change.
func (a *API) decideGovernanceChange(ctx context.Context, tenantID, requester, command string, change governedChange) error {
	if a.orch == nil || a.log == nil {
		return nil
	}
	record := projections.GovernanceChangeAuthorized{Change: change.Change, ResourceID: change.ResourceID,
		Reason: strings.TrimSpace(change.Reason), Statement: change.Statement,
		CommandDigest: crypto.SHA256Hex([]byte(tenantID + "\x00" + requester + "\x00" + command))}
	if !a.governsChanges() {
		return a.orch.RecordGovernanceChange(ctx, tenantID, record)
	}
	if record.Reason == "" {
		return errStatus(http.StatusBadRequest, "say why in \"reason\": this change is decided by a second person")
	}
	exact, ok := a.gate.Checker.(ExactApprovalChecker)
	if !ok {
		return errStatus(http.StatusForbidden, "this change needs a second person's approval, and no approval store is configured")
	}
	if requester == "" {
		return errStatus(http.StatusUnauthorized, "an authenticated requester is required")
	}
	statement, err := json.Marshal(change.Statement)
	if err != nil {
		return err
	}
	digest := "statement_sha256:" + crypto.SHA256Hex(statement)
	intent := ApprovalIntent{TenantID: tenantID, ResourceKind: change.ResourceKind, ResourceID: change.ResourceID,
		ResourceName: change.Name, Action: change.Action, Requester: requester, FromState: change.From, ToState: digest,
		TargetVersion: 1, Reason: record.Reason, EvidenceRefs: []string{digest}, Facts: change.Statement}
	authority, approved, why := exact.AuthorizeApproval(ctx, intent)
	if authority.Failure != nil {
		return approvalAPIError(authority.Failure)
	}
	record.RequestID, record.IntentDigest = authority.RequestID, authority.IntentDigest
	if !approved {
		// A retry of a command that already spent its approval goes on.
		if _, spent, err := a.log.EventByID(ctx, record.EventID(tenantID)); err != nil {
			return err
		} else if spent && a.sameCommandSpent(ctx, tenantID, record) {
			return nil
		}
		if why == "" {
			why = "another person must approve this change"
		}
		return errStatus(http.StatusForbidden, fmt.Sprintf("dual control: approval_required:%s request_id=%s intent_digest=%s: %s",
			change.ResourceID, authority.RequestID, authority.IntentDigest, why))
	}
	return a.orch.RecordGovernanceChange(ctx, tenantID, record)
}

func (a *API) sameCommandSpent(ctx context.Context, tenantID string, record projections.GovernanceChangeAuthorized) bool {
	event, found, err := a.log.EventByID(ctx, record.EventID(tenantID))
	if err != nil || !found || event.TenantID != tenantID {
		return false
	}
	var spent projections.GovernanceChangeAuthorized
	return json.Unmarshal(event.Data, &spent) == nil && spent.CommandDigest == record.CommandDigest
}

// rolesThatGovern returns which of the roles can decide a request or administer the tenant.
func (a *API) rolesThatGovern(ctx context.Context, tenantID string, roles []string) ([]string, error) {
	resolved, err := a.resolveRoles(ctx, tenantID, roles)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range roles {
		role, ok := resolved[strings.TrimSpace(name)]
		if !ok {
			continue
		}
		if governingPermissions(permissionNames(role.Permissions)) {
			out = append(out, role.Name)
		}
	}
	return out, nil
}

// decideRoleGrant holds the grant of a role that decides or administers to a second person.
// While too few people could ever give that approval, the grant goes through and says so:
// otherwise a new installation could never get its second person.
func (a *API) decideRoleGrant(ctx context.Context, tenantID, requester, command, subject string, held, roles []string, reason string) error {
	granted := slices.DeleteFunc(slices.Clone(roles), func(role string) bool { return slices.Contains(held, role) })
	if len(granted) == 0 {
		return nil
	}
	governing, err := a.rolesThatGovern(ctx, tenantID, granted)
	if err != nil || len(governing) == 0 {
		return err
	}
	change := governedChange{Change: "role.grant", ResourceKind: "member_role", Action: "assign", ResourceID: subject,
		Name: subject, From: "roles:" + strings.Join(held, ",") + " " + command, Reason: reason,
		Statement: []string{fmt.Sprintf("%s gets the %s role, which decides requests or administers.", subject, strings.Join(governing, ", "))}}
	if a.governsChanges() && a.store != nil {
		required := a.requiredApprovals()
		others, err := a.store.OthersWhoDecide(ctx, tenantID, requester, authz.ApprovalAccessChanges, required)
		if err != nil {
			return err
		}
		if len(others) < required {
			change.Statement = append(change.Statement, fmt.Sprintf("Nobody could approve it yet: %d other people can decide access changes and %d are needed.", len(others), required))
			return a.orch.RecordGovernanceChange(ctx, tenantID, projections.GovernanceChangeAuthorized{Change: change.Change,
				ResourceID: subject, Reason: strings.TrimSpace(reason), Statement: change.Statement,
				CommandDigest: crypto.SHA256Hex([]byte(tenantID + "\x00" + requester + "\x00" + command))})
		}
	}
	return a.decideGovernanceChange(ctx, tenantID, requester, command, change)
}

// requiredApprovals is how many people besides the requester decide a request.
func (a *API) requiredApprovals() int {
	if a.approvalsRequired > 0 {
		return a.approvalsRequired
	}
	return 1
}

// decideHoldRelease holds the release of a legal hold to a second person. The reason travels
// in the query, because the release has no body.
func (a *API) decideHoldRelease(ctx context.Context, tenantID string, r *http.Request, id, held string) error {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	return a.decideGovernanceChange(ctx, tenantID, principal.Subject, r.Header.Get("Idempotency-Key"), governedChange{
		Change: "legal_hold.release", ResourceKind: "legal_hold", Action: "release", ResourceID: id, Name: held,
		From: r.Header.Get("Idempotency-Key"), Reason: r.URL.Query().Get("reason"),
		Statement: []string{fmt.Sprintf("Release the legal hold on %s. Retention may then remove it.", held)},
	})
}

// decideFeedRedirect holds a change that stops the audit feed to a collector, or sends it
// somewhere else, to a second person.
func (a *API) decideFeedRedirect(ctx context.Context, tenantID, command, id, endpoint string, enabled bool, reason string) error {
	if a.store == nil {
		return nil
	}
	feed, found, err := a.store.GetAuditFeed(ctx, tenantID, id)
	if err != nil || !found || !feed.Enabled || (enabled && feed.EndpointURL == endpoint) {
		return err
	}
	statement := fmt.Sprintf("Stop sending audit records to the collector %s.", feed.Name)
	if enabled {
		statement = fmt.Sprintf("Send the audit records of the collector %s to %s instead of %s.", feed.Name, endpoint, feed.EndpointURL)
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	return a.decideGovernanceChange(ctx, tenantID, principal.Subject, command, governedChange{
		Change: "audit_feed.redirect", ResourceKind: "audit_feed", Action: "redirect", ResourceID: id, Name: feed.Name,
		From: feed.EndpointURL + " " + command, Reason: reason, Statement: []string{statement},
	})
}

// decideRoleRedefinition holds a change that lets the holders of a custom role decide or
// administer to a second person: it gives them that role.
func (a *API) decideRoleRedefinition(ctx context.Context, tenantID, command, name string, permissions []string, reason string) error {
	if a.store == nil || !a.governsChanges() || !governingPermissions(permissions) {
		return nil
	}
	existing, err := a.store.GetTenantCustomRole(ctx, tenantID, name)
	if errors.Is(err, pgx.ErrNoRows) || store.IsNotFound(err) || (err == nil && governingPermissions(existing.Permissions)) {
		return nil
	}
	if err != nil {
		return err
	}
	holders, err := a.store.TenantCustomRoleHolders(ctx, tenantID, name)
	if err != nil || holders == 0 {
		return err
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	return a.decideGovernanceChange(ctx, tenantID, principal.Subject, command, governedChange{
		Change: "role.redefine", ResourceKind: "member_role", Action: "assign", ResourceID: "custom-role:" + name, Name: name,
		From: strings.Join(existing.Permissions, ",") + " " + command, Reason: reason,
		Statement: []string{fmt.Sprintf("The role %s, which %d people hold, can then decide requests or administer: %s.", name, holders, strings.Join(permissions, ", "))},
	})
}

func governingPermissions(permissions []string) bool {
	role := authz.Role{}
	for _, p := range permissions {
		role.Permissions = append(role.Permissions, authz.Permission(p))
	}
	governs := role.Allows(authz.AccessWrite) || role.Allows(authz.AccessRoleAssign)
	for _, kind := range authz.ApprovalKinds() {
		governs = governs || role.Allows(kind.Right())
	}
	return governs
}

func permissionNames(permissions []authz.Permission) []string {
	out := make([]string, 0, len(permissions))
	for _, p := range permissions {
		out = append(out, string(p))
	}
	return out
}
