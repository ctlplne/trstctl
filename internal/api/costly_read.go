// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"
)

// costlyReadTimeout bounds one whole-inventory report or scoring request.
const costlyReadTimeout = 30 * time.Second

// costlyReadSlots is how many of one kind of report a tenant may run at once,
// and costlyReadWait is how long a further request waits for a slot before it
// is refused, so two operators opening the same page are both served.
const costlyReadSlots = 2

var costlyReadWait = 10 * time.Second

// acquireCostlyRead gives each tenant a few slots per kind of whole-inventory
// read (N0237, N0224, N0112): the request-count rate limiter counts every
// request as one unit, so a tenant cannot otherwise bound how many of these
// run at once. Empty counters are removed.
func (a *API) acquireCostlyRead(kind, tenantID string) (func(), bool) {
	key := kind + "\x00" + tenantID
	a.costlyReadMu.Lock()
	if a.costlyReadActive[key] >= costlyReadSlots {
		a.costlyReadMu.Unlock()
		return nil, false
	}
	if a.costlyReadActive == nil {
		a.costlyReadActive = make(map[string]int)
	}
	a.costlyReadActive[key]++
	a.costlyReadMu.Unlock()
	return func() {
		a.costlyReadMu.Lock()
		if a.costlyReadActive[key] <= 1 {
			delete(a.costlyReadActive, key)
		} else {
			a.costlyReadActive[key]--
		}
		a.costlyReadMu.Unlock()
	}, true
}

// admitCostlyRead takes the tenant's slot and puts a deadline on the request.
// It answers 429 with Retry-After when no slot frees within costlyReadWait. The caller defers
// the returned function and uses the returned request.
func (a *API) admitCostlyRead(w http.ResponseWriter, r *http.Request, kind, tenantID string) (*http.Request, func(), bool) {
	release, ok := a.acquireCostlyRead(kind, tenantID)
	if !ok {
		wait := time.NewTimer(costlyReadWait)
		defer wait.Stop()
		poll := time.NewTicker(50 * time.Millisecond)
		defer poll.Stop()
	waiting:
		for {
			select {
			case <-r.Context().Done():
				break waiting
			case <-wait.C:
				break waiting
			case <-poll.C:
				if release, ok = a.acquireCostlyRead(kind, tenantID); ok {
					break waiting
				}
			}
		}
	}
	if !ok {
		w.Header().Set("Retry-After", "5")
		a.writeError(w, errStatus(http.StatusTooManyRequests, "this tenant already has this report running: retry when it finishes"))
		return r, func() {}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), costlyReadTimeout)
	return r.WithContext(ctx), func() { cancel(); release() }, true
}
