// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
)

// A licensed feature that brings change sets to an installation plans, checks and
// applies them through the same code as the installation's own change sets, with
// the rights of the person who asks.

type compareOnlyKey struct{}

// comparingOnly says that a change set is read to compare it, by nobody who would
// write it, so the rules about who may write it do not apply.
func comparingOnly(ctx context.Context) bool {
	only, _ := ctx.Value(compareOnlyKey{}).(bool)
	return only
}

// ChangeUndo is what applying a plan can put back, read before anything is written.
type ChangeUndo struct {
	Rollback    ChangeSet           `json:"rollback"`
	NotRestored []ChangeNotRestored `json:"not_restored"`
}

// Objects counts the objects of the change set.
func (cs ChangeSet) Objects() int { return cs.objects() }

// Normalized is the set with each list in key order.
func (cs ChangeSet) Normalized() ChangeSet { return cs.normalized() }

// CheckChangeSet refuses what the change-set routes refuse: a malformed set, a secret
// value, an object that the caller may not write, or a person without the right to plan it.
func (a *API) CheckChangeSet(ctx context.Context, tenantID string, cs ChangeSet) (ChangePlan, error) {
	plan, _, err := a.PlanChanges(ctx, tenantID, cs)
	return plan, err
}

// PlanChanges plans a change set for the caller and says what applying it could put back.
func (a *API) PlanChanges(ctx context.Context, tenantID string, cs ChangeSet) (ChangePlan, ChangeUndo, error) {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	plan, planned, err := a.planChangeSet(ctx, principal, tenantID, cs)
	undo := ChangeUndo{NotRestored: []ChangeNotRestored{}}
	if err != nil {
		return plan, undo, err
	}
	undo.Rollback = ChangeSet{Name: "undo of " + plan.Name}
	for i, p := range planned {
		item := plan.Items[i]
		if item.Action == ChangeUnchanged {
			continue
		}
		if reason := p.step.restore(p.current, &undo.Rollback); reason != "" {
			undo.NotRestored = append(undo.NotRestored, ChangeNotRestored{Kind: item.Kind, Key: item.Key, ObjectID: item.ObjectID, Reason: reason})
		}
	}
	return plan, undo, nil
}

// ApplyChanges applies a plan that the caller reviewed.
func (a *API) ApplyChanges(ctx context.Context, tenantID string, req ChangeApplyRequest) (ChangeApplication, error) {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	return a.applyChangeSet(ctx, principal, tenantID, req)
}

// CompareChanges says for each object whether the installation holds it as the set
// says. It reads only and returns no content, so a licensed worker can watch for
// local changes; who sees which object is decided by the caller of this.
func (a *API) CompareChanges(ctx context.Context, tenantID string, cs ChangeSet) ([]BaselineObjectState, error) {
	ctx = context.WithValue(ctx, compareOnlyKey{}, true)
	out := []BaselineObjectState{}
	for _, step := range a.changeSteps(tenantID, cs.normalized()) {
		state, _, err := step.step.read(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, state)
	}
	return out, nil
}

// TryRuleOnPast decides the requests of the last days again with a candidate rule,
// with what the caller may read of them, and stores nothing.
func (a *API) TryRuleOnPast(r *http.Request, tenantID, module string, days int) (any, error) {
	return a.tryPolicy(r, tenantID, policyTryRequest{Module: module, Days: days})
}
