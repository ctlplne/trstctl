// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantsignin"
)

// Whoever runs the identity provider that an organization signs in through, or says which of
// its groups get which role, decides who is an administrator. Switching such a sign-in on is
// therefore a change that a second person decides, where the organization has that rule.

// governingMappings are the groups of s with the roles that decide requests or administer.
func (a *API) governingMappings(ctx context.Context, tenantID string, s *tenantsignin.Settings) ([]tenantsignin.Mapping, error) {
	if s == nil {
		return nil, nil
	}
	var out []tenantsignin.Mapping
	for _, mapping := range s.Groups {
		roles, err := a.rolesThatGovern(ctx, tenantID, mapping.Roles)
		if err != nil {
			return nil, err
		}
		if len(roles) != 0 {
			out = append(out, tenantsignin.Mapping{Group: mapping.Group, Roles: roles})
		}
	}
	return out, nil
}

// gainsOfSignIn reports whether switching draft on can give somebody a role that decides or
// administers who does not have it through live: another identity provider, client or claim
// means other people behind the same group names, and a new group or role means more.
func gainsOfSignIn(live, draft *tenantsignin.Settings, governing []tenantsignin.Mapping) bool {
	if len(governing) == 0 {
		return false
	}
	if live == nil || live.Kind != draft.Kind || live.Issuer != draft.Issuer ||
		live.ClientID != draft.ClientID || live.GroupsClaim != draft.GroupsClaim {
		return true
	}
	return slices.ContainsFunc(governing, func(want tenantsignin.Mapping) bool {
		return slices.ContainsFunc(want.Roles, func(role string) bool {
			return !slices.ContainsFunc(live.Groups, func(had tenantsignin.Mapping) bool {
				return had.Group == want.Group && slices.Contains(had.Roles, role)
			})
		})
	})
}

// signInTextLimit holds an issuer or a group name whole.
const signInTextLimit = 2000

// signInFacts is where people sign in and each group with the roles that it gets, one fact
// each: what it is about, then the text.
func signInFacts(s *tenantsignin.Settings) [][2]string {
	clean := func(text string) string { return mcpCleanText(text, signInTextLimit) }
	facts := [][2]string{{"sign in at", "the provider's shared identity provider"}}
	if s.Kind == tenantsignin.KindOwn {
		claim := s.GroupsClaim
		if claim == "" {
			claim = "the usual one"
		}
		facts = [][2]string{{"sign in at", clean(s.Issuer)}, {"client id", clean(s.ClientID)}, {"claim that names the groups", clean(claim)}}
	}
	for i, mapping := range s.Groups {
		facts = append(facts, [2]string{fmt.Sprintf("group %d of %d", i+1, len(s.Groups)),
			clean(mapping.Group) + " gets the roles: " + clean(strings.Join(mapping.Roles, ", "))})
	}
	return facts
}

// factLines writes the facts as the lines that an approver reads beside the request.
func factLines(facts [][2]string, prefix string) []string {
	out := make([]string, len(facts))
	for i, fact := range facts {
		out[i] = prefix + fact[0] + ": " + fact[1]
	}
	return out
}

// decideSignIn holds the switching on of a sign-in that gives governing roles to a second
// person. As for a role given by hand, while too few people could ever approve it, it goes
// through and says so: otherwise a new organization could never get its first administrator.
func (a *API) decideSignIn(ctx context.Context, tenantID, requester string, state tenantsignin.State) error {
	governing, err := a.governingMappings(ctx, tenantID, state.Draft)
	if err != nil || !gainsOfSignIn(state.Live, state.Draft, governing) {
		return err
	}
	version := strconv.Itoa(state.DraftVersion)
	command := "sign-in\x00" + version
	change := governedChange{Change: "signin.switch_on", ResourceKind: "member_role", Action: "assign", ResourceID: "sign-in",
		Name: "the organization's sign-in", From: "sign-in draft " + version,
		Reason: "switch on a sign-in that gives roles which decide requests or administer", Statement: factLines(signInFacts(state.Draft), askedPrefix)}
	if a.governsChanges() && a.store != nil {
		required := a.requiredApprovals()
		others, err := a.store.OthersWhoCouldDecide(ctx, tenantID, requester, authz.ApprovalAccessChanges, required)
		if err != nil {
			return err
		}
		if len(others) < required {
			change.Statement = append(change.Statement, fmt.Sprintf("Nobody could approve it yet: %d other people can decide access changes and %d are needed.", len(others), required))
			return a.orch.RecordGovernanceChange(ctx, tenantID, projections.GovernanceChangeAuthorized{Change: change.Change,
				ResourceID: change.ResourceID, Reason: change.Reason, Statement: change.Statement,
				CommandDigest: crypto.SHA256Hex([]byte(tenantID + "\x00" + requester + "\x00" + command))})
		}
	}
	return a.decideGovernanceChange(ctx, tenantID, requester, command, change)
}

// switchOnSignIn switches the tested draft on after whoever has to agree did, and tells the
// other administrators. The draft that is switched on is the one that was decided.
func (a *API) switchOnSignIn(ctx context.Context, tenantID, requester string, switchOn func(context.Context, int) error) error {
	state, err := a.signInSource.State(ctx, tenantID)
	if err != nil {
		return err
	}
	ready := state.Draft != nil && state.Tested
	if ready {
		if err := a.decideSignIn(ctx, tenantID, requester, state); err != nil {
			return err
		}
	}
	if err := switchOn(ctx, state.DraftVersion); err != nil || !ready || a.orch == nil {
		return err
	}
	sentence := fmt.Sprintf("%s switched on another way to sign in. %s", mcpPlainText(requester), strings.Join(factLines(signInFacts(state.Draft), ""), "; "))
	return a.orch.QueueSignInNotice(ctx, tenantID, strconv.Itoa(state.DraftVersion), requester, sentence)
}

// SwitchOnCustomerSignIn is switchOnSignIn for a provider that acts for a customer: the
// customer's own people decide.
func (a *API) SwitchOnCustomerSignIn(ctx context.Context, tenantID, operator string, switchOn func(context.Context, int) error) error {
	if a.signInSource == nil {
		return tenantsignin.ErrNotKept
	}
	// The request for a second person is the operator's, in the customer's own history.
	requester := operator + " (provider)"
	return a.switchOnSignIn(events.ContextWithActor(ctx, events.Actor{Subject: requester}), tenantID, requester, switchOn)
}

// DecisionPending reports whether err says that a second person still has to approve.
func DecisionPending(err error) bool {
	var pending *decisionPendingError
	return errors.As(err, &pending)
}
