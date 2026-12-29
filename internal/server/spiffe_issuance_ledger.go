// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"sync"
	"time"
)

// spiffeIssuance is the newest X.509-SVID a host agent fetched for one entry.
type spiffeIssuance struct {
	Serial    string
	NotAfter  time.Time
	Agent     string
	IssuedAt  time.Time
	Delivered int64
}

// spiffeIssuanceLedger remembers, for each registration entry the settings
// name, the newest SVID that a host agent fetched for it, so the Protocols
// page can say which workload has which certificate without a search of the
// audit log. It is kept in memory, per replica: a restart empties it, and an
// entry shows nothing until its workload fetches again, which a rotating
// workload does within half of its certificate's life.
type spiffeIssuanceLedger struct {
	mu   sync.Mutex
	last map[string]spiffeIssuance // by SPIFFE ID
	// known bounds the table to the entries the settings name.
	known map[string]bool
}

func newSPIFFEIssuanceLedger(spiffeIDs []string) *spiffeIssuanceLedger {
	known := make(map[string]bool, len(spiffeIDs))
	for _, id := range spiffeIDs {
		known[id] = true
	}
	return &spiffeIssuanceLedger{last: map[string]spiffeIssuance{}, known: known}
}

// record notes an SVID. An ID that no entry names is ignored.
func (l *spiffeIssuanceLedger) record(spiffeID string, issuance spiffeIssuance) {
	if l == nil || !l.known[spiffeID] {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	previous := l.last[spiffeID]
	issuance.Delivered = previous.Delivered + 1
	l.last[spiffeID] = issuance
}

func (l *spiffeIssuanceLedger) lastFor(spiffeID string) (spiffeIssuance, bool) {
	if l == nil {
		return spiffeIssuance{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	issuance, ok := l.last[spiffeID]
	return issuance, ok
}

// agentNameFromNode is the agent name in a node ID made by mtls.AgentSPIFFEID.
func agentNameFromNode(nodeID string) string {
	_, name, _ := strings.Cut(nodeID, "/agent/")
	return name
}
