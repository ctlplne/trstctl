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

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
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
	// Approvals is how many people decide it where the requester is no person; zero means
	// the installation's number.
	Approvals int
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
		TargetVersion: 1, Reason: record.Reason, EvidenceRefs: []string{digest}, Facts: statementAsked(change.Statement),
		RequiredApprovals: change.Approvals}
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
		return &decisionPendingError{requestID: authority.RequestID, apiError: errStatus(http.StatusForbidden,
			fmt.Sprintf("dual control: approval_required:%s request_id=%s intent_digest=%s: %s",
				change.ResourceID, authority.RequestID, authority.IntentDigest, why))}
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

// decisionPendingError is the refusal of a change that now waits for a second person.
type decisionPendingError struct {
	*apiError
	requestID string
}

func (e *decisionPendingError) Unwrap() error { return e.apiError }

// rolesThatGovern returns which of the roles can decide a request or administer the tenant.
func (a *API) rolesThatGovern(ctx context.Context, tenantID string, roles []string) ([]string, error) {
	resolved, err := a.resolveRoles(ctx, tenantID, roles)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range roles {
		role, ok := resolved[strings.TrimSpace(name)]
		if ok && len(authz.GoverningRights(role.Permissions)) > 0 {
			out = append(out, name)
		}
	}
	return out, nil
}

// decideRoleGrant holds the grant of a role that decides or administers to a second person.
// The context it returns carries the decision to the write, which refuses without one.
// While too few people could ever give that approval, the grant goes through and says so:
// otherwise a new installation could never get its second person. A person from whom the
// requester took the right within the last thirty days still counts.
func (a *API) decideRoleGrant(ctx context.Context, tenantID, requester, command, subject string, held, roles []string, reason string) (context.Context, error) {
	granted := slices.DeleteFunc(slices.Clone(roles), func(role string) bool { return slices.Contains(held, role) })
	if len(granted) == 0 {
		return ctx, nil
	}
	governing, err := a.rolesThatGovern(ctx, tenantID, granted)
	if err != nil || len(governing) == 0 {
		return ctx, err
	}
	decided := orchestrator.WithAuthorityDecision(ctx, orchestrator.MemberDecision(subject), governing...)
	change := governedChange{Change: "role.grant", ResourceKind: "member_role", Action: "assign", ResourceID: subject,
		Name: subject, From: "roles:" + strings.Join(held, ",") + " " + command, Reason: reason,
		Statement: []string{fmt.Sprintf("%s gets the %s role, which decides requests or administers.", subject, strings.Join(governing, ", "))}}
	if a.governsChanges() && a.store != nil {
		required := a.requiredApprovals()
		others, err := a.store.OthersWhoCouldDecide(ctx, tenantID, requester, authz.ApprovalAccessChanges, required)
		if err != nil {
			return ctx, err
		}
		if len(others) < required {
			change.Statement = append(change.Statement, fmt.Sprintf("Nobody could approve it yet: %d other people can decide access changes and %d are needed.", len(others), required))
			return decided, a.orch.RecordGovernanceChange(ctx, tenantID, projections.GovernanceChangeAuthorized{Change: change.Change,
				ResourceID: subject, Reason: strings.TrimSpace(reason), Statement: change.Statement,
				CommandDigest: crypto.SHA256Hex([]byte(tenantID + "\x00" + requester + "\x00" + command))})
		}
	}
	return decided, a.decideGovernanceChange(ctx, tenantID, requester, command, change)
}

// decideDirectoryRole holds a role that decides or administers, which an identity provider
// gives through a group, to two people: they approve once that this group gives this role.
// The directory decides every other role by itself; the member event names it as the actor.
func (a *API) decideDirectoryRole(ctx context.Context, tenantID, token, group, subject, role string) (context.Context, error) {
	if !a.governsChanges() {
		return ctx, nil
	}
	resolved, err := a.resolveRoles(ctx, tenantID, []string{role})
	if err != nil {
		return ctx, err
	}
	rights := authz.GoverningRights(resolved[role].Permissions)
	if len(rights) == 0 {
		return ctx, nil
	}
	requester := "scim:" + token
	err = a.decideGovernanceChange(ctx, tenantID, requester, "directory-mapping\x00"+group+"\x00"+role, governedChange{
		Change: "directory.role_mapping", ResourceKind: "member_role", Action: "assign", ResourceID: "directory:" + token + "/" + group,
		Name: group, From: "group " + group, Approvals: a.requiredApprovals() + 1,
		Reason:    fmt.Sprintf("the identity provider gives the members of the group %s the %s role", group, role),
		Statement: []string{fmt.Sprintf("The members of the group %s, which the identity provider manages with the token %s, get the %s role, which decides requests or administers.", group, token, role)},
	})
	var pending *decisionPendingError
	if errors.As(err, &pending) {
		return ctx, fmt.Errorf("%w: two people have to approve that the group %s gives the %s role (request %s). The directory can send it again after that",
			orchestrator.ErrDecisionRequired, group, role, pending.requestID)
	}
	if err != nil {
		return ctx, err
	}
	return orchestrator.WithAuthorityDecision(ctx, orchestrator.MemberDecision(subject), role), nil
}

// UnreachableApprovalsText says that a number of approvals can never be reached, how many
// people can approve now and who they are. The requester does not count.
func UnreachableApprovalsText(setting string, required int, others []string, grant string) string {
	return fmt.Sprintf("%s %d can never be reached: you do not count, and %d can approve this now (%s). Ask for %d, or give another colleague %s. "+
		"A colleague whose role comes from your identity provider counts after the first sign-in.",
		setting, required, len(others), strings.Join(others, ", "), len(others), grant)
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

// decideFeedChange holds every change of an audit feed that is on to a second person, except
// its name and a shorter interval: each of the others can keep records from the collector.
func (a *API) decideFeedChange(ctx context.Context, tenantID, command string, to projections.AuditFeedDestinationConfigured, reason string) error {
	if a.store == nil {
		return nil
	}
	feed, found, err := a.store.GetAuditFeed(ctx, tenantID, to.ID)
	if err != nil || !found || !feed.Enabled {
		return err
	}
	statement := feedChangeStatement(feed, to)
	if len(statement) == 0 {
		return nil
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	return a.decideGovernanceChange(ctx, tenantID, principal.Subject, command, governedChange{
		Change: "audit_feed.redirect", ResourceKind: "audit_feed", Action: "redirect", ResourceID: to.ID, Name: feed.Name,
		From: feed.EndpointURL + " " + command, Reason: reason, Statement: statement,
	})
}

// feedChangeStatement says what a change of a feed that is on does to what the collector gets.
func feedChangeStatement(feed store.AuditFeed, to projections.AuditFeedDestinationConfigured) []string {
	if !to.Enabled {
		return []string{fmt.Sprintf("Stop sending audit records to the collector %s.", feed.Name)}
	}
	var statement []string
	if feed.EndpointURL != to.EndpointURL || feed.Provider != to.Provider {
		statement = append(statement, fmt.Sprintf("Send the audit records of the collector %s to %s (%s) instead of %s (%s).",
			feed.Name, to.EndpointURL, to.Provider, feed.EndpointURL, feed.Provider))
	}
	change := func(changed bool, format string, args ...any) {
		if changed {
			statement = append(statement, fmt.Sprintf("Collector "+feed.Name+": "+format, args...))
		}
	}
	change(to.IntervalSeconds > feed.IntervalSeconds, "send every %d seconds instead of every %d.", to.IntervalSeconds, feed.IntervalSeconds)
	change(to.BatchSize != feed.BatchSize, "send %d records at a time instead of %d.", to.BatchSize, feed.BatchSize)
	change(to.TokenRef != feed.TokenRef, "use the credential %q instead of %q.", to.TokenRef, feed.TokenRef)
	change(to.AuthScheme != feed.AuthScheme, "change how the credential is presented.")
	change(to.ClientCertRef != feed.ClientCertRef, "use the client certificate %q instead of %q.", to.ClientCertRef, feed.ClientCertRef)
	change(to.AllowPrivateEndpoint != feed.AllowPrivateEndpoint || !sameStringSet(to.PrivateEgressCIDRs, feed.PrivateEgressCIDRs),
		"change the private network addresses it may reach to %q.", strings.Join(to.PrivateEgressCIDRs, ", "))
	return statement
}

// decideRoleRedefinition holds a change that gives the holders of a custom role a right to
// decide or to administer which the role did not have to a second person.
func (a *API) decideRoleRedefinition(ctx context.Context, tenantID, requester, command, name string, permissions []string, reason string) (context.Context, error) {
	if a.store == nil || a.orch == nil || !a.governsChanges() {
		return ctx, nil
	}
	gained, holders, err := a.orch.RoleGain(ctx, tenantID, name, permissions)
	if err != nil || len(gained) == 0 || holders == 0 {
		return ctx, err
	}
	existing, err := a.store.GetTenantCustomRole(ctx, tenantID, name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) && !store.IsNotFound(err) {
		return ctx, err
	}
	return orchestrator.WithAuthorityDecision(ctx, orchestrator.RoleDecision(name), gained...), a.decideGovernanceChange(ctx, tenantID, requester, command, governedChange{
		Change: "role.redefine", ResourceKind: "member_role", Action: "assign", ResourceID: "custom-role:" + name, Name: name,
		From: strings.Join(existing.Permissions, ",") + " " + command, Reason: reason,
		Statement: []string{fmt.Sprintf("The role %s, which %d people hold, gets the rights to decide or administer %s.", name, holders, strings.Join(gained, ", "))},
	})
}

// changeRequester is who asks for a change that no route names: the signed-in caller, or the
// actor of the plane that applies it.
func changeRequester(ctx context.Context) string {
	if principal, ok := ctx.Value(principalCtxKey).(authz.Principal); ok && principal.Subject != "" {
		return principal.Subject
	}
	actor, _ := events.ActorFromContext(ctx)
	return actor.Subject
}

// statementAsked is a governed change as the second person reads it.
func statementAsked(statement []string) []string {
	var asked approvalresource.Asked
	asked.Each("change", statement, "")
	return asked
}
