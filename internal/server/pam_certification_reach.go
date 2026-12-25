// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A certification campaign also answers who could reach what: one item for
// each person, listing the accounts and hosts they could open in the period
// and the approval behind each. The reference formats are read by the console
// (web/src/pages/policy/AccessReviewActs.tsx).
const (
	// PAMReachPeriod is how far back a campaign looks for approved access.
	PAMReachPeriod = 90 * 24 * time.Hour
	// PAMReachRefPrefix starts the reference of one approved account or host:
	// type, target, role, state, approvers, approval ID and day, joined by "|".
	PAMReachRefPrefix = "pam-reach:"
	// PAMReachEmergencyRefPrefix starts the reference of an emergency
	// responder's reach: the number of accounts and hosts they may open
	// without review.
	PAMReachEmergencyRefPrefix = "pam-reach-emergency:"
	// PAMReachMoreRefPrefix starts the reference that counts what did not fit.
	PAMReachMoreRefPrefix = "pam-reach-more:"
	// PAMReachPeriodRefPrefix starts the reference that names the period.
	PAMReachPeriodRefPrefix = "pam-reach-period:"

	// PAMReachPersonRefPrefix starts the reference of one person in the item that holds the
	// people a review had no room for: name, accounts and hosts, and "emergency" for a responder.
	PAMReachPersonRefPrefix = "pam-reach-person:"

	// pamReachPairs bounds the pairs of a person and an account or host that one review reads.
	pamReachPairs         = 10000
	pamReachRefsPerPerson = 17
	pamReachNames         = 5
)

type pamReachEntry struct {
	targetType, targetID, role, state string
	approvers                         []string
	approvalID                        string
	at                                time.Time
}

func (e pamReachEntry) ref() string {
	return PAMReachRefPrefix + strings.Join([]string{reachField(e.targetType), reachField(e.targetID), reachField(e.role), e.state,
		reachField(strings.Join(e.approvers, ",")), e.approvalID, e.at.UTC().Format("2006-01-02")}, "|")
}

// reachField keeps a value from breaking the reference's separators.
func reachField(v string) string { return strings.ReplaceAll(v, "|", "/") }

// reachState reads how a request ended: opened ("used") or still open.
func reachState(status string, soleOperator bool) string {
	switch {
	case soleOperator && status == store.ApprovalStatusConsumed:
		return "opened, approved by the person themselves"
	case soleOperator:
		return "approved by the person themselves"
	case status == store.ApprovalStatusConsumed:
		return "opened"
	default:
		return "approved, not opened"
	}
}

func reachTarget(resourceName string) (targetType, targetID, role string) {
	kind, rest, ok := strings.Cut(resourceName, "/")
	if !ok {
		return resourceName, "", ""
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		return kind, rest[:i], rest[i+1:]
	}
	return kind, rest, ""
}

// pamReachPerson is what one person could open.
type pamReachPerson struct {
	subject   string
	entries   []pamReachEntry // one for each account or host and role
	responder bool
}

// pamReachPeople reads who could open what in [from, to): everyone who held an approved request,
// and every emergency responder, who may open any account or host without review. Those with the
// widest reach come first.
func (s *pamService) pamReachPeople(ctx context.Context, tenantID string, from, to time.Time) ([]pamReachPerson, error) {
	approvals, err := s.store.ListPAMReachApprovals(ctx, tenantID, from, to, pamReachPairs)
	if err != nil {
		return nil, err
	}
	if len(approvals) > pamReachPairs {
		return nil, fmt.Errorf("%w: more than %d pairs of a person and an account were approved in the period of the review", api.ErrPAMInvalid, pamReachPairs)
	}
	responders, err := s.store.ListPAMEmergencyResponders(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	bySubject := map[string]*pamReachPerson{}
	person := func(subject string) *pamReachPerson {
		if bySubject[subject] == nil {
			bySubject[subject] = &pamReachPerson{subject: subject}
		}
		return bySubject[subject]
	}
	for _, a := range approvals {
		kind, id, role := reachTarget(a.ResourceName)
		p := person(a.Requester)
		p.entries = append(p.entries, pamReachEntry{targetType: kind, targetID: id, role: role,
			state: reachState(a.Status, a.SoleOperator), approvers: a.Approvers, approvalID: a.ApprovalRequestID, at: a.CreatedAt})
	}
	for _, r := range responders {
		person(r).responder = true
	}
	people := make([]pamReachPerson, 0, len(bySubject))
	for _, p := range bySubject {
		people = append(people, *p)
	}
	slices.SortFunc(people, func(a, b pamReachPerson) int {
		if a.responder != b.responder {
			if a.responder {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(len(b.entries), len(a.entries)), cmp.Compare(a.subject, b.subject))
	})
	return people, nil
}

// pamReachItems makes one item for each person. When a review has no room for all of them, its
// last item names the others, so that nobody is missing without a word. targets is how many
// enabled accounts and hosts exist.
func pamReachItems(people []pamReachPerson, targets, room int, period string) []orchestrator.NHIReviewItemRequest {
	single := people
	if len(people) > room {
		single = people[:max(room-1, 0)]
	}
	items := make([]orchestrator.NHIReviewItemRequest, 0, len(single)+1)
	for _, p := range single {
		items = append(items, pamReachItem(p, targets, period))
	}
	if rest := people[len(single):]; len(rest) > 0 && room > 0 {
		items = append(items, pamReachRest(rest, period))
	}
	return items
}

func pamReachItem(p pamReachPerson, targets int, period string) orchestrator.NHIReviewItemRequest {
	refs, names := []string{period}, make([]string, 0, pamReachNames)
	for i, e := range p.entries {
		if i < pamReachNames {
			names = append(names, e.targetID)
		}
		if i < pamReachRefsPerPerson {
			refs = append(refs, e.ref())
		}
	}
	if extra := len(p.entries) - pamReachRefsPerPerson; extra > 0 {
		refs = append(refs, PAMReachMoreRefPrefix+strconv.Itoa(extra))
	}
	// An item's text is short, so what weighs most comes first.
	risk, entitlement := "medium", ""
	if p.responder {
		risk = "high"
		refs = append(refs, PAMReachEmergencyRefPrefix+strconv.Itoa(targets))
		entitlement = fmt.Sprintf("emergency access to all %d without review; ", targets)
	}
	entitlement += fmt.Sprintf("%d accounts and hosts with approval", len(p.entries))
	if len(names) > 0 {
		entitlement += ": " + strings.Join(names, ", ")
	}
	if more := len(p.entries) - len(names); more > 0 {
		entitlement += fmt.Sprintf(" and %d more", more)
	}
	return orchestrator.NHIReviewItemRequest{NHIID: "pam-person:" + p.subject, NHIKind: "person_access", DisplayName: p.subject,
		Resource: fmt.Sprintf("%d accounts and hosts a person could open", len(p.entries)), Entitlement: entitlement, Risk: risk, EvidenceRefs: refs}
}

func pamReachRest(people []pamReachPerson, period string) orchestrator.NHIReviewItemRequest {
	refs, risk := []string{period}, "medium"
	for i, p := range people {
		if p.responder {
			risk = "high"
		}
		if i >= pamReachRefsPerPerson {
			continue
		}
		fields := []string{reachField(p.subject), strconv.Itoa(len(p.entries))}
		if p.responder {
			fields = append(fields, "emergency")
		}
		refs = append(refs, PAMReachPersonRefPrefix+strings.Join(fields, "|"))
	}
	if extra := len(people) - pamReachRefsPerPerson; extra > 0 {
		refs = append(refs, PAMReachMoreRefPrefix+strconv.Itoa(extra))
	}
	return orchestrator.NHIReviewItemRequest{NHIID: "pam-people:more", NHIKind: "person_access", DisplayName: fmt.Sprintf("%d more people", len(people)),
		Resource: "people whom this review has no room to list one by one", Entitlement: "accounts and hosts that they could open with approval", Risk: risk, EvidenceRefs: refs}
}
