// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"sync"
	"time"

	"trstctl.com/trstctl/internal/servicedependents"
	"trstctl.com/trstctl/internal/store"
)

// A sealed rotation proves each host's signed inventory against the event log
// before every native step. The proof decodes the whole inventory and reads
// its queued and observed events, so a rotation of N dependents on one host
// paid for the inventory N times and could outlast its own review deadline.
//
// verifiedScanSources keeps a proof for a short time, keyed by a database
// digest of the whole scan row. A step whose row still has that digest reuses
// the decoded, verified inventory. Any change to the row is a new digest and a
// full proof, and no proof outlives verifiedScanSourceTTL, which bounds how
// long a change to the retained events could go unseen.
const (
	verifiedScanSourceTTL = time.Minute
	verifiedScanSourceMax = 8
)

type verifiedScanSource struct {
	fingerprint   string
	scan          store.ServiceDependentScan
	queuedBinding servicedependents.HostBinding
	// input is the scan's inventory, proven once so each step need not
	// validate and hash it again.
	input      servicedependents.RotationHostInput
	verifiedAt time.Time
}

type verifiedScanSources struct {
	mu      sync.Mutex
	entries map[string]verifiedScanSource
}

func (c *verifiedScanSources) get(tenantID, scanID, fingerprint string, now time.Time) (verifiedScanSource, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[tenantID+"\x00"+scanID]
	if !ok || entry.fingerprint != fingerprint || fingerprint == "" || now.Sub(entry.verifiedAt) >= verifiedScanSourceTTL || now.Before(entry.verifiedAt) {
		return verifiedScanSource{}, false
	}
	return entry, true
}

func (c *verifiedScanSources) put(tenantID string, entry verifiedScanSource) {
	if entry.fingerprint == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]verifiedScanSource{}
	}
	key := tenantID + "\x00" + entry.scan.ID
	if _, replacing := c.entries[key]; !replacing && len(c.entries) >= verifiedScanSourceMax {
		oldest, at := "", time.Time{}
		for k, v := range c.entries {
			if oldest == "" || v.verifiedAt.Before(at) {
				oldest, at = k, v.verifiedAt
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[key] = entry
}
