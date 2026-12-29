// SPDX-License-Identifier: BUSL-1.1

package ca

import "context"

// CheckStep is one thing a connection check asked a CA, and what came back.
// Detail is a plain sentence that says what to do when OK is false.
type CheckStep struct {
	Name   string
	OK     bool
	Detail string
}

// Checker is a CA adapter that can verify its own settings without issuing,
// revoking or changing anything at the CA.
type Checker interface {
	Check(ctx context.Context) []CheckStep
}
