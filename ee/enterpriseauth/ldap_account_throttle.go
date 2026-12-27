// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const (
	// ldapAccountFailureBudget is how many failed binds one directory account
	// may see inside ldapAccountWindow before further attempts are refused. The
	// per-source and global limiters stay in front of it; this one stops a
	// guesser who rotates source addresses against a single account (C0313).
	ldapAccountFailureBudget = 10
	ldapAccountWindow        = 15 * time.Minute
	ldapAccountMaxEntries    = 20000
)

// accountFailures counts one account's failed binds until its window ends.
type accountFailures struct {
	Count int
	Reset time.Time
}

func pruneAccountFailures(m map[string]accountFailures, now time.Time) {
	for key, counter := range m {
		if counter.Reset.IsZero() || !now.Before(counter.Reset) {
			delete(m, key)
		}
	}
}

// ldapAccountThrottle counts failed directory binds per account. It keys on a
// digest of the lower-cased, trimmed username, so no account name is held, and
// it is bounded: expired entries are pruned and, when still full, the entry
// with the fewest failures is evicted.
type ldapAccountThrottle struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]accountFailures
}

func newLDAPAccountThrottle() *ldapAccountThrottle {
	return &ldapAccountThrottle{now: time.Now, entries: map[string]accountFailures{}}
}

func ldapAccountKey(username string) string {
	return "ldap:" + crypto.SHA256Hex([]byte(strings.ToLower(strings.TrimSpace(username))))
}

// allow reports whether the account may attempt a bind, with the wait when not.
func (t *ldapAccountThrottle) allow(username string) (bool, time.Duration) {
	if t == nil {
		return true, 0
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.entries[ldapAccountKey(username)]
	if !ok || c.Reset.IsZero() || !now.Before(c.Reset) {
		return true, 0
	}
	if c.Count >= ldapAccountFailureBudget {
		return false, c.Reset.Sub(now)
	}
	return true, 0
}

// fail records one failed bind; success clears the account's count.
func (t *ldapAccountThrottle) fail(username string) {
	if t == nil {
		return
	}
	now := t.now()
	key := ldapAccountKey(username)
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.entries[key]
	if c.Reset.IsZero() || !now.Before(c.Reset) {
		c = accountFailures{Reset: now.Add(ldapAccountWindow)}
	}
	c.Count++
	if _, exists := t.entries[key]; !exists && len(t.entries) >= ldapAccountMaxEntries {
		pruneAccountFailures(t.entries, now)
		if len(t.entries) >= ldapAccountMaxEntries {
			evict, low := "", int(^uint(0)>>1)
			for k, v := range t.entries {
				if v.Count < low {
					evict, low = k, v.Count
				}
			}
			delete(t.entries, evict)
		}
	}
	t.entries[key] = c
}

func (t *ldapAccountThrottle) succeed(username string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.entries, ldapAccountKey(username))
	t.mu.Unlock()
}
