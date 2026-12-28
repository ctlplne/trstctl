// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/store"
)

type candidate struct{ subject, why string }

// candidates are whom one rule names for a row, best first.
func (d *directory) candidates(rule Rule, it *Item, load map[string]int) []candidate {
	var out []candidate
	add := func(why string, subjects ...string) {
		for _, s := range subjects {
			out = append(out, candidate{s, why})
		}
	}
	byLoad := func(subjects []string) []string {
		sorted := slices.Clone(subjects)
		slices.SortStableFunc(sorted, func(a, b string) int { return load[a] - load[b] })
		return sorted
	}
	switch rule.Kind {
	case RuleOwner:
		if o, ok := d.owner(it.OwnerRecord); ok {
			add("owner named by the owner record", d.names(o)...)
			// The address of a team's or workload's record is its contact.
			if s, found := d.person(o.Email); found && o.Kind != store.OwnerUser {
				add("owner named by the owner record", s)
			}
		}
	case RuleManager:
		// The manager is who the holder's own owner record names after them.
		// Access that no person holds goes to the next name of its owner record.
		record, ok := d.own(it.Holder)
		if it.Holder == "" || !ok {
			record, ok = d.owner(it.OwnerRecord)
		}
		if ok {
			names := d.names(record)
			if it.Holder != "" {
				names = slices.DeleteFunc(names, func(s string) bool { return s == it.Holder })
			} else if len(names) > 0 {
				names = names[1:]
			}
			add("manager named by the owner record", names...)
		}
	case RuleNamed:
		add("named reviewer", byLoad(rule.Subjects)...)
	case RoleHolders:
		var holders []string
		for _, subject := range d.order {
			if d.active(subject) && slices.Contains(d.members[subject].Roles, rule.Role) {
				holders = append(holders, subject)
			}
		}
		add("holds the role "+rule.Role, byLoad(holders)...)
	}
	return out
}

// assign gives the row the first independent reviewer of the rules, or says why
// there is none.
func (d *directory) assign(ctx context.Context, rules []Rule, it *Item, load map[string]int) error {
	var skipped []string
	ownerAsked := false
	for _, rule := range rules {
		for _, c := range d.candidates(rule, it, load) {
			why, err := d.eligible(ctx, c.subject, it.Concerned)
			if err != nil {
				return err
			}
			if why == "" {
				it.Reviewer, it.ReviewerRule = c.subject, c.why
				if ownerAsked && rule.Kind != RuleOwner {
					it.ReviewerRule += ": the owner record names nobody who can review this"
				}
				load[c.subject]++
				return nil
			}
			if !slices.Contains(skipped, why) && len(skipped) < 4 {
				skipped = append(skipped, why)
			}
		}
		if rule.Kind == RuleOwner && it.OwnerRecord != "" {
			ownerAsked = true
		}
	}
	it.ReviewerRule = "no independent reviewer"
	if len(skipped) > 0 {
		it.ReviewerRule += ": " + strings.Join(skipped, "; ")
	}
	return nil
}
