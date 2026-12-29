// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const (
	// samlReplayTTL outlasts the verifier's 90 second freshness window plus clock
	// skew, so a response cannot be replayed while it would still verify.
	samlReplayTTL = 10 * time.Minute
	// samlReplayMax bounds memory; at the bound the oldest entries are dropped
	// first, and a response older than the TTL no longer verifies anyway.
	samlReplayMax = 50000
)

// samlReplayCache remembers the digests of SAML responses that already minted a
// session (C0292). It is per process: a multi-replica deployment still relies on
// the IdP's short validity window across replicas.
type samlReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newSAMLReplayCache() *samlReplayCache {
	return &samlReplayCache{seen: map[string]time.Time{}}
}

// firstUse records response and reports whether it had not been seen. A nil
// cache or an empty response never blocks (the verifier already refused those).
func (c *samlReplayCache) firstUse(response string, now time.Time) bool {
	if c == nil || response == "" {
		return true
	}
	key := crypto.SHA256Hex([]byte(response))
	c.mu.Lock()
	defer c.mu.Unlock()
	if at, ok := c.seen[key]; ok && now.Sub(at) < samlReplayTTL {
		return false
	}
	if len(c.seen) >= samlReplayMax {
		for k, at := range c.seen {
			if now.Sub(at) >= samlReplayTTL {
				delete(c.seen, k)
			}
		}
		for len(c.seen) >= samlReplayMax {
			var oldestKey string
			var oldest time.Time
			for k, at := range c.seen {
				if oldestKey == "" || at.Before(oldest) {
					oldestKey, oldest = k, at
				}
			}
			delete(c.seen, oldestKey)
		}
	}
	c.seen[key] = now
	return true
}
