// SPDX-License-Identifier: BUSL-1.1

package authz

import "context"

type decisionBarKey struct{}

// DecisionBar answers why the caller of this request may not decide on a request in a
// tenant, or nil.
type DecisionBar func(ctx context.Context, tenantID string) error

// WithDecisionBar returns a context of a caller whose credential may not be a person's. A
// route check cannot name every way to a decision, so the code that records one asks MayDecide.
func WithDecisionBar(ctx context.Context, bar DecisionBar) context.Context {
	return context.WithValue(ctx, decisionBarKey{}, bar)
}

// WithoutDecisionBar returns a context for a decision that people made before, such as an
// automatic review rule that answers inside the requester's own request.
func WithoutDecisionBar(ctx context.Context) context.Context {
	return context.WithValue(ctx, decisionBarKey{}, DecisionBar(nil))
}

// MayDecide asks the bar of the request, if it carries one. Every code path that records an
// approval or a refusal calls it.
func MayDecide(ctx context.Context, tenantID string) error {
	if bar, ok := ctx.Value(decisionBarKey{}).(DecisionBar); ok && bar != nil {
		return bar(ctx, tenantID)
	}
	return nil
}
