// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"
)

// abandonedChangeGrace is how long a change goes on after its client went away. With the 30
// seconds that clients commonly wait it stays below the two minutes after which an
// idempotency claim counts as abandoned.
const abandonedChangeGrace = time.Minute

type changeContextKey struct{}

// changeContext is the context a change runs under. A client that stops waiting does not stop
// the change: many take several steps, and a browser that was closed or a script with a short
// timeout left a site half set up, with nothing queued that would finish it. The result is
// recorded, so the client can ask for it again with the same Idempotency-Key.
func (a *API) changeContext(r *http.Request) (context.Context, context.CancelFunc) {
	if r.Context().Value(changeContextKey{}) != nil {
		// Part of a larger change, such as a reviewed request of an assistant: one grace for all.
		return context.WithCancel(r.Context())
	}
	ctx, cancel := context.WithCancel(context.WithValue(context.WithoutCancel(r.Context()), changeContextKey{}, true))
	stop := context.AfterFunc(r.Context(), func() {
		grace := time.NewTimer(abandonedChangeGrace)
		defer grace.Stop()
		select {
		case <-ctx.Done():
		case <-a.stopping:
		case <-grace.C:
		}
		cancel()
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

// Stop ends the changes whose clients have gone, when the server stops.
func (a *API) Stop() {
	a.stopOnce.Do(func() { close(a.stopping) })
}
