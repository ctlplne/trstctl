// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/netip"
	"sync"
	"time"

	guuid "github.com/google/uuid"
)

const (
	defaultSpecialRouteAbuseWindow = time.Minute
	defaultSpecialRouteAbuseGlobal = 1200
	// defaultSpecialRouteAbuseAuthGlobal is the per-replica ceiling of the sign-in
	// and setup families. It exists only to protect the process from a flood; every
	// real bound on guessing is per source or per account, and a correct setup or
	// reset code, and a device-cookie sign-in, never wait on it.
	defaultSpecialRouteAbuseAuthGlobal     = 60000
	defaultSpecialRouteAbusePerSource      = 120
	defaultSpecialRouteAbusePerToken       = 60
	defaultSpecialRouteAbusePerTenant      = 300
	defaultOIDCPreLoginMaxEntries          = 10000
	defaultOIDCPreLoginMaxEntriesPerSource = 100
)

// SpecialRouteAbuseLimits bounds public auth, enrollment, and SCIM routes that
// live outside the normal authenticated route registry. Zero fields select
// conservative defaults; every API instance gets a limiter even when this option
// is not set.
type SpecialRouteAbuseLimits struct {
	Window            time.Duration
	Global            int
	AuthGlobal        int // ceiling of the sign-in and setup families (see defaultSpecialRouteAbuseAuthGlobal)
	PerSource         int
	PerToken          int
	PerTenant         int
	PreLoginGlobal    int
	PreLoginPerSource int
}

// WithSpecialRouteAbuseLimits overrides the default special-route abuse budgets.
// It is primarily used by tests and small deployments that need tighter public
// endpoint budgets than the default served path.
func WithSpecialRouteAbuseLimits(limits SpecialRouteAbuseLimits) Option {
	return func(c *config) { c.specialAbuseLimits = limits.withDefaults() }
}

func (l SpecialRouteAbuseLimits) withDefaults() SpecialRouteAbuseLimits {
	if l.Window <= 0 {
		l.Window = defaultSpecialRouteAbuseWindow
	}
	if l.Global <= 0 {
		l.Global = defaultSpecialRouteAbuseGlobal
	}
	if l.AuthGlobal <= 0 {
		l.AuthGlobal = defaultSpecialRouteAbuseAuthGlobal
	}
	if l.PerSource <= 0 {
		l.PerSource = defaultSpecialRouteAbusePerSource
	}
	if l.PerToken <= 0 {
		l.PerToken = defaultSpecialRouteAbusePerToken
	}
	if l.PerTenant <= 0 {
		l.PerTenant = defaultSpecialRouteAbusePerTenant
	}
	if l.PreLoginGlobal <= 0 {
		l.PreLoginGlobal = defaultOIDCPreLoginMaxEntries
	}
	if l.PreLoginPerSource <= 0 {
		l.PreLoginPerSource = defaultOIDCPreLoginMaxEntriesPerSource
	}
	return l
}

func (l SpecialRouteAbuseLimits) preLoginLimits() oidcPreLoginLimits {
	l = l.withDefaults()
	return oidcPreLoginLimits{MaxEntries: l.PreLoginGlobal, MaxPerSource: l.PreLoginPerSource}
}

type specialRouteAbuseRequest struct {
	Source   string
	TokenKey string
	TenantID string
	Family   string
	// SourceOnly judges the per-source budgets and leaves the global ceiling
	// alone (neither checked nor counted); GlobalOnly is the reverse. A handler
	// that must recognize a correct code before the global ceiling can refuse it
	// asks for SourceOnly first and GlobalOnly only for a wrong code.
	SourceOnly bool
	GlobalOnly bool
}

// globalLimit is the family's ceiling per window.
func (l *specialRouteAbuseLimiter) globalLimit(family string) int {
	switch family {
	case "signin", "signin_device", "setup":
		return l.limits.AuthGlobal
	}
	return l.limits.Global
}

type specialRouteAbuseLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	limits  SpecialRouteAbuseLimits
	globals map[string]abuseCounter
	sources map[string]abuseCounter
	tokens  map[string]abuseCounter
	tenants map[string]abuseCounter
}

type abuseCounter struct {
	Count int
	Reset time.Time
}

func newSpecialRouteAbuseLimiter(limits SpecialRouteAbuseLimits) *specialRouteAbuseLimiter {
	return &specialRouteAbuseLimiter{
		now:     time.Now,
		limits:  limits.withDefaults(),
		globals: map[string]abuseCounter{},
		sources: map[string]abuseCounter{},
		tokens:  map[string]abuseCounter{},
		tenants: map[string]abuseCounter{},
	}
}

func (l *specialRouteAbuseLimiter) allow(req specialRouteAbuseRequest) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if req.Family == "" {
		req.Family = "other"
	}
	if tenant, err := guuid.Parse(req.TenantID); err == nil {
		req.TenantID = tenant.String()
	}
	sourceKey := req.Family + "\x00" + req.Source
	tokenKey := req.Family + "\x00" + req.TokenKey
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)

	global := l.activeMapCounter(l.globals, req.Family, now)
	if !req.SourceOnly {
		if retryAfter, denied := denyRetryAfter(global, l.globalLimit(req.Family), now); denied {
			return false, retryAfter
		}
	}
	if req.GlobalOnly {
		l.globals[req.Family] = incrementCounter(global)
		return true, 0
	}
	source := l.activeMapCounter(l.sources, sourceKey, now)
	if retryAfter, denied := denyRetryAfter(source, l.limits.PerSource, now); denied {
		return false, retryAfter
	}
	token := l.activeMapCounter(l.tokens, tokenKey, now)
	if retryAfter, denied := denyRetryAfter(token, l.limits.PerToken, now); denied {
		return false, retryAfter
	}
	tenant := l.activeMapCounter(l.tenants, req.TenantID, now)
	if retryAfter, denied := denyRetryAfter(tenant, l.limits.PerTenant, now); denied {
		return false, retryAfter
	}

	if !req.SourceOnly {
		l.globals[req.Family] = incrementCounter(global)
	}
	if req.Source != "" {
		l.sources[sourceKey] = incrementCounter(source)
	}
	if req.TokenKey != "" {
		l.tokens[tokenKey] = incrementCounter(token)
	}
	if req.TenantID != "" {
		l.tenants[req.TenantID] = incrementCounter(tenant)
	}
	return true, 0
}

func (l *specialRouteAbuseLimiter) activeCounter(c abuseCounter, now time.Time) abuseCounter {
	if c.Reset.IsZero() || !now.Before(c.Reset) {
		return abuseCounter{Reset: now.Add(l.limits.Window)}
	}
	return c
}

func (l *specialRouteAbuseLimiter) activeMapCounter(m map[string]abuseCounter, key string, now time.Time) abuseCounter {
	if key == "" {
		return abuseCounter{Reset: now.Add(l.limits.Window)}
	}
	return l.activeCounter(m[key], now)
}

func (l *specialRouteAbuseLimiter) pruneLocked(now time.Time) {
	pruneAbuseCounters(l.globals, now)
	pruneAbuseCounters(l.sources, now)
	pruneAbuseCounters(l.tokens, now)
	pruneAbuseCounters(l.tenants, now)
}

// specialRouteSource groups IPv6 addresses by their ordinary delegated subnet
// so rotating one host address does not reset a public-route source budget.
func specialRouteSource(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if !addr.Is6() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func pruneAbuseCounters(m map[string]abuseCounter, now time.Time) {
	for key, counter := range m {
		if counter.Reset.IsZero() || !now.Before(counter.Reset) {
			delete(m, key)
		}
	}
}

func denyRetryAfter(c abuseCounter, limit int, now time.Time) (time.Duration, bool) {
	if limit <= 0 || c.Count < limit {
		return 0, false
	}
	retryAfter := c.Reset.Sub(now)
	if retryAfter <= 0 {
		retryAfter = time.Second
	}
	return retryAfter, true
}

func incrementCounter(c abuseCounter) abuseCounter {
	c.Count++
	return c
}
