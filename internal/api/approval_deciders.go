// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// decidersListed is the most deciders named beside a request; more are enough anywhere.
const decidersListed = 25

// TooFewDecidersError refuses a request that nobody, or not enough people, could decide. It
// says what to do instead of leaving the request to wait.
type TooFewDecidersError struct{ Detail string }

func (e *TooFewDecidersError) Error() string { return e.Detail }

// enoughCanDecide refuses to record a request that needs more approvals than there are
// people to give them. A single operator who may approve their own request is enough.
func (a *API) enoughCanDecide(ctx context.Context, tenantID, requester string, kind authz.ApprovalKind, change store.ApprovalSubject, required int) error {
	if a.store == nil || kind.Right() == "" {
		return nil
	}
	who, err := a.store.WhoCanDecide(ctx, tenantID, requester, kind, change, required)
	if err != nil || len(who) >= required {
		return err
	}
	if !a.regulatedGovernance {
		alone, err := a.store.SingleOperatorStanding(ctx, tenantID, requester, kind)
		if err != nil || alone {
			return err
		}
	}
	can := "nobody can give one"
	if len(who) > 0 {
		can = fmt.Sprintf("only %d can (%s)", len(who), strings.Join(who, ", "))
	}
	give := "the right " + string(kind.Right()) + " (the admin role has it)"
	if kind.Right() == authz.Wildcard {
		give = "the admin role"
	}
	detail := fmt.Sprintf("nobody was asked, because not enough people could decide this: it needs %d approval(s) from people who neither ask for it "+
		"nor gain by it, and %s. Give %d more person(s) %s under Access, then send the change again. "+
		"Somebody whose role comes from your identity provider counts after the first sign-in.", required, can, required-len(who), give)
	if !a.regulatedGovernance && len(who) == 0 {
		detail += " If you are the only operator of this organization, you can instead turn on single-operator mode under Access and approve your own request."
	}
	return &TooFewDecidersError{Detail: detail}
}

// sayWhoCanDecide puts beside each waiting request how many can decide it, and their names
// for a caller who may read the organization's people.
func (a *API) sayWhoCanDecide(ctx context.Context, tenantID string, items []ApprovalRequestRecord) error {
	if a.store == nil {
		return nil
	}
	named := applicationSectionAllowed(ctx, tenantID, authz.AccessRead)
	for i := range items {
		item := &items[i]
		if item.Status != store.ApprovalStatusPending {
			continue
		}
		who, err := a.store.WhoCanDecide(ctx, tenantID, item.Requester, authz.ApprovalKindOf(item.ResourceKind, item.Action),
			store.ApprovalSubject{ResourceKind: item.ResourceKind, ResourceID: item.ResourceID, ResourceName: item.ResourceName}, decidersListed)
		if err != nil {
			return err
		}
		count := len(who)
		item.DeciderCount = &count
		if named {
			item.Deciders = who
		}
	}
	return nil
}

// approverGaps says, where a second person decides, for which requests the organization has
// too few people: one asks and the others approve.
func (a *API) approverGaps(ctx context.Context, tenantID string) ([]string, error) {
	if a.store == nil || tenantID == "" || !a.governsChanges() {
		return nil, nil
	}
	required := a.requiredApprovals()
	var rights []authz.Permission
	titles := map[authz.Permission][]string{}
	for _, kind := range authz.ApprovalKinds() {
		if !slices.Contains(rights, kind.Right()) {
			rights = append(rights, kind.Right())
		}
		titles[kind.Right()] = append(titles[kind.Right()], kind.Title())
	}
	var out []string
	for _, right := range rights {
		var first authz.ApprovalKind
		for _, kind := range authz.ApprovalKinds() {
			if kind.Right() == right {
				first = kind
				break
			}
		}
		who, err := a.store.WhoCanDecide(ctx, tenantID, "", first, store.ApprovalSubject{}, required+1)
		if err != nil {
			return nil, err
		}
		if len(who) > required {
			continue
		}
		if len(who) == 1 && !a.regulatedGovernance {
			alone, err := a.store.SingleOperatorStanding(ctx, tenantID, who[0], first)
			if err != nil {
				return nil, err
			}
			if alone {
				continue
			}
		}
		people := "administrator"
		if right != authz.Wildcard {
			people = "person with the right " + string(right)
		}
		count, is := required+1-len(who), "is"
		if count > 1 {
			people, is = strings.Replace(people, "administrator", "administrators", 1), "are"
			people = strings.Replace(people, "person ", "people ", 1)
		}
		out = append(out, fmt.Sprintf("%d more %s %s needed for %s.", count, people, is, strings.Join(titles[right], ", ")))
	}
	return out, nil
}
