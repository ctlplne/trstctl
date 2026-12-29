// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// An approval request binds what is asked by evidence lines such as
// "pam-ttl-seconds:900". A second person reads facts, so the lines that carry a
// readable value are said in words. Digests stay in the evidence.
var referenceWords = []struct{ prefix, argument string }{
	{"pam-subject:", "who gets the session"},
	{"pam-attestor:", "how that identity is proven"},
	{"pam-ttl-seconds:", "for how long"},
	{"pam-checkout-ttl:", "for how long"},
	{"pam-checkout-target:", "system"},
	{"pam-checkout-account:", "credential that is revealed"},
	{"pam-folder:", "account folder and its revision"},
	{"pam-template:", "access template and its revision"},
	{"pam-ssh-host:", "host"},
	{"pam-ssh-principal:", "signs in as"},
	{"pam-web-origin:", "web console"},
	{"pam-web-account-secret:", "account secret"},
	{"pam-web-sign-in-origin:", "identity provider of the console"},
	{"pam-account-flag:", "why the account is flagged"},
	{"pam-account-flagged-at:", "flagged at"},
	{"pam-account-rotate:", "credential that is rotated and disabled"},
	{"pam-account-rotate-from:", "account its consumers use now"},
	{"pam-import-folder:", "into the folder"},
	{"pam-import-accounts:", "number of accounts"},
	{"pam-import-account:", "account"},
	{"pam-operations:", "operations the held command would run"},
	{"destination:", "destination"},
	{"markers:", "deliveries with an unknown outcome"},
	{"agent-attempts:", "unresolved agent attempts"},
}

func askedFromReferences(refs []string) []approvalAsked {
	var asked []approvalAsked
	for _, entry := range referenceWords {
		var values []string
		for _, ref := range refs {
			if value, ok := strings.CutPrefix(ref, entry.prefix); ok && value != "" {
				if strings.HasSuffix(entry.prefix, "-seconds:") || strings.HasSuffix(entry.prefix, "-ttl:") {
					if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
						value = lifetimeWords(seconds)
					}
				}
				values = append(values, value)
			}
		}
		slices.Sort(values)
		for i, value := range values {
			argument := entry.argument
			if len(values) > 1 {
				argument += " " + strconv.Itoa(i+1)
			}
			asked = append(asked, approvalAsked{Argument: argument, Text: mcpPlainText(value)})
		}
	}
	return asked
}

// ownerAsked names the new owner of an account, which the evidence holds by ID.
func (a *API) ownerAsked(ctx context.Context, tenantID string, refs []string) []approvalAsked {
	for _, ref := range refs {
		if id, ok := strings.CutPrefix(ref, "pam-account-new-owner:"); ok && a.store != nil {
			if names, err := a.store.OwnerNames(ctx, tenantID, []string{id}); err == nil && names[id] != "" {
				id = names[id]
			}
			return []approvalAsked{{Argument: "new owner", Text: mcpPlainText(id)}}
		}
	}
	return nil
}

// ruleLinesAsked bounds how many changed lines a request lists; the version
// itself is read whole by its ID.
const ruleLinesAsked = 60

// ruleAsked says what an activation or rollback of a certificate request rule
// does, for a reader who has only the request: who wrote the version, which
// lines change against the rule in force, and what a trial on the requests of
// the last 30 days gives.
func (a *API) ruleAsked(r *http.Request, tenantID string, item ApprovalRequestRecord) []approvalAsked {
	if item.ResourceKind != "policy_version" || item.Status != "pending" {
		return nil
	}
	ctx := r.Context()
	state, err := a.policyVersions(ctx, tenantID)
	if err != nil {
		return nil
	}
	version := state.items[item.ResourceID]
	if version == nil {
		return nil
	}
	proposed := version
	if item.Action == "rollback" {
		// Going back puts the rule before this version in force again.
		proposed = state.items[version.previousID]
	}
	var current, next string
	if live, ok := a.liveLifecyclePolicy(); ok {
		current, _, err = live.ActiveModule(ctx, tenantID)
		if err != nil {
			return nil
		}
		next, _ = live.BootModule()
	}
	author := ""
	if proposed != nil {
		if next, err = a.policyVersionModuleText(ctx, proposed); err != nil {
			return nil
		}
		author = proposed.CreatedBy
	}
	asked := []approvalAsked{{Argument: "version", Text: mcpPlainText(item.ResourceID)}}
	if author != "" {
		asked = append(asked, approvalAsked{Argument: "written by", Text: mcpPlainText(author)})
	}
	if proposed != nil && proposed.Description != "" {
		asked = append(asked, approvalAsked{Argument: "described as", Text: mcpPlainText(proposed.Description)})
	}
	changes, compared := changedLines(current, next)
	switch {
	case !compared:
		asked = append(asked, approvalAsked{Argument: "changed lines", Text: "too many to compare here: read both versions whole"})
	case len(changes) == 0:
		asked = append(asked, approvalAsked{Argument: "changed lines", Text: "none: the two versions hold the same lines in the same order"})
	}
	for i, line := range changes {
		if i == ruleLinesAsked {
			asked = append(asked, approvalAsked{Argument: "more changed lines", Text: "read both versions whole"})
			break
		}
		asked = append(asked, approvalAsked{Argument: "change " + strconv.Itoa(i+1), Text: mcpPlainText(line)})
	}
	if trial, err := a.tryPolicy(r, tenantID, policyTryRequest{Module: next}); err == nil {
		asked = append(asked, approvalAsked{Argument: "trial on the last 30 days", Text: strconv.Itoa(trial.Evaluated) + " past requests: " +
			strconv.Itoa(trial.NowRefused) + " would now be refused, " + strconv.Itoa(trial.NowAllowed) + " would now be allowed"})
	}
	return asked
}

// ruleLinesCompared bounds the lines of each version between the first and the last difference.
const ruleLinesCompared = 2000

// changedLines says line by line what next adds to current and removes from it. The order of the
// lines counts: a condition that moves from one body into another is taken out of the first and
// added to the second, and the line before it says where. Indentation and empty lines do not count.
// It reports false for versions that differ over more lines than it compares.
func changedLines(current, next string) ([]string, bool) {
	lines := func(module string) []string {
		var out []string
		for _, line := range strings.Split(module, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				out = append(out, line)
			}
		}
		return out
	}
	old, updated := lines(current), lines(next)
	before := ""
	for len(old) > 0 && len(updated) > 0 && old[0] == updated[0] {
		before, old, updated = old[0], old[1:], updated[1:]
	}
	for len(old) > 0 && len(updated) > 0 && old[len(old)-1] == updated[len(updated)-1] {
		old, updated = old[:len(old)-1], updated[:len(updated)-1]
	}
	if len(old) > ruleLinesCompared || len(updated) > ruleLinesCompared {
		return nil, false
	}
	// common[i][j] is the length of the longest run of lines, in order, that old from i on and
	// updated from j on share.
	common := make([][]uint16, len(old)+1)
	for i := range common {
		common[i] = make([]uint16, len(updated)+1)
	}
	for i := len(old) - 1; i >= 0; i-- {
		for j := len(updated) - 1; j >= 0; j-- {
			if old[i] == updated[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	var out []string
	oldBefore, updatedBefore := before, before
	continues := "" // the kind of change that the line before was
	add := func(kind, line, after string) {
		text := kind + line
		if continues != kind {
			if after == "" {
				text += " (at the start)"
			} else {
				text += " (after: " + after + ")"
			}
		}
		out, continues = append(out, text), kind
	}
	for i, j := 0, 0; i < len(old) || j < len(updated); {
		switch {
		case i < len(old) && j < len(updated) && old[i] == updated[j]:
			oldBefore, updatedBefore, continues = old[i], updated[j], ""
			i, j = i+1, j+1
		case j == len(updated) || (i < len(old) && common[i+1][j] >= common[i][j+1]):
			add("removes: ", old[i], oldBefore)
			oldBefore, i = old[i], i+1
		default:
			add("adds: ", updated[j], updatedBefore)
			updatedBefore, j = updated[j], j+1
		}
	}
	return out, true
}
