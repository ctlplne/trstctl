// SPDX-License-Identifier: BUSL-1.1

package authz

import "context"

type writeBarKey struct{}

// WriteBar answers why the caller of this request may not change what in a tenant, or nil.
type WriteBar func(ctx context.Context, tenantID, what string) error

// WithWriteBar returns a context of a caller that may not make every change. A route check
// cannot name every way to a write, so the code that records one asks MayWrite.
func WithWriteBar(ctx context.Context, bar WriteBar) context.Context {
	return context.WithValue(ctx, writeBarKey{}, bar)
}

// MayWrite asks the bar of the request, if it carries one. what names the thing for the
// refusal, such as "who is a member".
func MayWrite(ctx context.Context, tenantID, what string) error {
	if bar, ok := ctx.Value(writeBarKey{}).(WriteBar); ok {
		return bar(ctx, tenantID, what)
	}
	return nil
}
