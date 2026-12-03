// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"sync"
)

// privacyErasureDeploymentLimit is how many subject erasures this process
// carries at once, the running one included. An erasure copies the shared
// event log under a deployment-wide lock, so they run one at a time and each
// holds an API worker while it waits its turn.
const privacyErasureDeploymentLimit = 3

var errPrivacyErasureBusy = errors.New("api: a subject erasure is already running or waiting")

// privacyErasureSameRequestLimit is how many calls carrying one tenant's same
// idempotency key are carried at once: the request and one retry of it. They
// are the same erasure, and the later one is answered from the first's result.
const privacyErasureSameRequestLimit = 2

// privacyErasureAdmission admits one erasure per tenant and a bounded number
// across tenants (C0140). Without it one tenant's operator could queue
// erasures behind each other until they held every API worker, and keep the
// event log locked against every other tenant's commands.
type privacyErasureAdmission struct {
	mu       sync.Mutex
	inFlight map[string]*privacyErasureInFlight
}

type privacyErasureInFlight struct {
	idempotencyKey string
	calls          int
}

func (p *privacyErasureAdmission) admit(tenantID, idempotencyKey string) (release func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	running := p.inFlight[tenantID]
	switch {
	case running != nil && (running.idempotencyKey != idempotencyKey || running.calls >= privacyErasureSameRequestLimit):
		return nil, false
	case running != nil:
		running.calls++
	case len(p.inFlight) >= privacyErasureDeploymentLimit:
		return nil, false
	default:
		if p.inFlight == nil {
			p.inFlight = make(map[string]*privacyErasureInFlight)
		}
		p.inFlight[tenantID] = &privacyErasureInFlight{idempotencyKey: idempotencyKey, calls: 1}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if current := p.inFlight[tenantID]; current != nil {
				if current.calls--; current.calls <= 0 {
					delete(p.inFlight, tenantID)
				}
			}
		})
	}, true
}
