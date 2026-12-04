// SPDX-License-Identifier: BUSL-1.1

// Package quorum is the tiny, signer-safe break-glass quorum primitive. It is
// kept separate from the wider breakglass package so AN-4 signer integrations can
// reuse distinct-operator m-of-n verification without linking admin, store, or
// event-log dependencies.
package quorum

import (
	"errors"
	"fmt"
)

// ErrNotSatisfied marks an approval set that does not authorize the operation:
// an approver outside the roster, or too few distinct approvers. Callers answer
// it as a refused request, not as an internal failure.
var ErrNotSatisfied = errors.New("breakglass: quorum not satisfied")

// Quorum enforces m-of-n operator authorization.
type Quorum struct {
	Threshold int      // m
	Operators []string // the n authorized operators
}

// Verify checks that the approvals meet the quorum: every approver is an
// authorized operator and the count of distinct approvers is at least Threshold.
func (q Quorum) Verify(approvals []string) error {
	if q.Threshold <= 0 {
		return fmt.Errorf("breakglass: quorum threshold must be positive")
	}
	allowed := make(map[string]bool, len(q.Operators))
	for _, op := range q.Operators {
		allowed[op] = true
	}
	seen := map[string]bool{}
	count := 0
	for _, a := range approvals {
		if !allowed[a] {
			return fmt.Errorf("%w: %q is not an authorized break-glass operator", ErrNotSatisfied, a)
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		count++
	}
	if count < q.Threshold {
		return fmt.Errorf("%w: %d of %d required approvals", ErrNotSatisfied, count, q.Threshold)
	}
	return nil
}
