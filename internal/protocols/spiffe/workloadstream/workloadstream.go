// SPDX-License-Identifier: BUSL-1.1

// Package workloadstream holds the timing that both Workload API servers share:
// the control plane's own socket and the host agent's socket keep a stream open
// and send an update when a certificate is due for renewal, as SPIFFE
// implementations do. It imports only the standard library so the agent binary
// can use it.
package workloadstream

import (
	"context"
	"time"
)

// MinWait keeps a stream from spinning when a certificate lives only seconds.
const MinWait = time.Second

// RenewAt is the moment half of a certificate's life has passed, counted from
// when it was issued. NotBefore is not used because issuers backdate it.
func RenewAt(issuedAt, notAfter time.Time) time.Time {
	return issuedAt.Add(notAfter.Sub(issuedAt) / 2)
}

// Wait is how long to wait until at, never shorter than MinWait.
func Wait(now, at time.Time) time.Duration {
	return max(at.Sub(now), MinWait)
}

// Loop calls step until ctx ends or step fails. Each step returns how long to
// wait before the next one.
func Loop(ctx context.Context, step func(context.Context) (time.Duration, error)) error {
	for {
		wait, err := step(ctx)
		if err != nil {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
