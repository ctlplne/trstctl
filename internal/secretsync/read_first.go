// SPDX-License-Identifier: BUSL-1.1

package secretsync

import "context"

type readFirstContextKey struct{}

// WithReadBeforeWrite marks a delivery that a person asked for as one that must not replace
// a value that trstctl did not deliver.
func WithReadBeforeWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, readFirstContextKey{}, true)
}

// ReadsBeforeWrite reports the mark of WithReadBeforeWrite.
func ReadsBeforeWrite(ctx context.Context) bool {
	marked, _ := ctx.Value(readFirstContextKey{}).(bool)
	return marked
}
