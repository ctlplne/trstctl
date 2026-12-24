// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/store"
)

const defaultOIDCPreLoginTTL = 10 * time.Minute

var errOIDCPreLoginNotFound = errors.New("oidc pre-login state not found")

// oidcPreLoginEntry holds digests only. The browser keeps the pre-login ID,
// state, nonce and PKCE verifier in its cookies; the callback compares them
// with these digests, so a copy of the record finishes no sign-in.
type oidcPreLoginEntry struct {
	StateDigest     []byte
	NonceDigest     []byte
	VerifierDigest  []byte
	ReturnTo        string
	ClientIP        string
	UserAgentDigest []byte
	ExpiresAt       time.Time
	// Reauth marks a fresh sign-in (A277): the provider was asked to
	// authenticate the person again, so the callback requires an auth_time no
	// earlier than StartedAt.
	Reauth    bool
	StartedAt time.Time
}

// oidcPreLoginStore keeps started sign-ins in PostgreSQL, so the callback may
// reach any replica. Without a database (an assembly with no store) it keeps
// them in this process.
type oidcPreLoginStore struct {
	db           *store.Store
	mu           sync.Mutex
	now          func() time.Time
	ttl          time.Duration
	limits       oidcPreLoginLimits
	entries      map[string]oidcPreLoginEntry
	sourceCounts map[string]int
}

type oidcPreLoginLimits struct {
	MaxEntries   int
	MaxPerSource int
}

type oidcPreLoginCapacityError struct {
	retryAfter time.Duration
}

func (e oidcPreLoginCapacityError) Error() string {
	return "OIDC pre-login store is over capacity"
}

func newOIDCPreLoginStore(db *store.Store, ttl time.Duration, limits oidcPreLoginLimits) *oidcPreLoginStore {
	if ttl <= 0 {
		ttl = defaultOIDCPreLoginTTL
	}
	if limits.MaxEntries <= 0 {
		limits.MaxEntries = defaultOIDCPreLoginMaxEntries
	}
	if limits.MaxPerSource <= 0 {
		limits.MaxPerSource = defaultOIDCPreLoginMaxEntriesPerSource
	}
	return &oidcPreLoginStore{
		db:           db,
		now:          time.Now,
		ttl:          ttl,
		limits:       limits,
		entries:      map[string]oidcPreLoginEntry{},
		sourceCounts: map[string]int{},
	}
}

func preLoginDigest(value string) []byte {
	return crypto.SHA256Sum([]byte(value))
}

func (s *oidcPreLoginStore) create(ctx context.Context, state, nonce, verifier, clientIP, userAgent, returnTo string, reauth ...bool) (string, error) {
	id, err := auth.RandomState()
	if err != nil {
		return "", err
	}
	source := normalizePreLoginSource(clientIP)
	var userAgentDigest []byte
	if userAgent != "" {
		userAgentDigest = preLoginDigest(userAgent)
	}
	wantReauth := len(reauth) > 0 && reauth[0]
	if s.db != nil {
		err := s.db.CreateOIDCPreLogin(ctx, store.OIDCPreLogin{
			IDDigest: preLoginDigest(id), StateDigest: preLoginDigest(state),
			NonceDigest: preLoginDigest(nonce), VerifierDigest: preLoginDigest(verifier),
			UserAgentDigest: userAgentDigest, ClientIP: source, ReturnTo: returnTo, Reauth: wantReauth,
		}, s.ttl, s.limits.MaxEntries, s.limits.MaxPerSource)
		var capacity store.OIDCPreLoginCapacityError
		if errors.As(err, &capacity) {
			return "", oidcPreLoginCapacityError{retryAfter: capacity.RetryAfter}
		}
		if err != nil {
			return "", err
		}
		return id, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	if retryAfter, over := s.capacityRetryAfterLocked(now, source); over {
		return "", oidcPreLoginCapacityError{retryAfter: retryAfter}
	}
	key := string(preLoginDigest(id))
	if old, ok := s.entries[key]; ok {
		s.decrementSourceLocked(old.ClientIP)
	}
	s.entries[key] = oidcPreLoginEntry{
		StateDigest: preLoginDigest(state), NonceDigest: preLoginDigest(nonce), VerifierDigest: preLoginDigest(verifier),
		ReturnTo: returnTo, ClientIP: source, UserAgentDigest: userAgentDigest, ExpiresAt: now.Add(s.ttl),
		Reauth: wantReauth, StartedAt: now,
	}
	s.sourceCounts[preLoginSourceKey(source)]++
	return id, nil
}

func (s *oidcPreLoginStore) consume(ctx context.Context, id string) (oidcPreLoginEntry, error) {
	if id == "" {
		return oidcPreLoginEntry{}, errOIDCPreLoginNotFound
	}
	if s.db != nil {
		p, err := s.db.ConsumeOIDCPreLogin(ctx, preLoginDigest(id))
		if errors.Is(err, store.ErrOIDCPreLoginNotFound) {
			return oidcPreLoginEntry{}, errOIDCPreLoginNotFound
		}
		if err != nil {
			return oidcPreLoginEntry{}, err
		}
		return oidcPreLoginEntry{
			StateDigest: p.StateDigest, NonceDigest: p.NonceDigest, VerifierDigest: p.VerifierDigest,
			ReturnTo: p.ReturnTo, ClientIP: p.ClientIP, UserAgentDigest: p.UserAgentDigest,
			ExpiresAt: p.ExpiresAt, Reauth: p.Reauth, StartedAt: p.StartedAt,
		}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	key := string(preLoginDigest(id))
	entry, ok := s.entries[key]
	if ok {
		delete(s.entries, key)
		s.decrementSourceLocked(entry.ClientIP)
	}
	s.pruneLocked(now)
	if !ok || !entry.ExpiresAt.After(now) {
		return oidcPreLoginEntry{}, errOIDCPreLoginNotFound
	}
	return entry, nil
}

func (s *oidcPreLoginStore) pruneLocked(now time.Time) {
	for id, entry := range s.entries {
		if !entry.ExpiresAt.After(now) {
			delete(s.entries, id)
			s.decrementSourceLocked(entry.ClientIP)
		}
	}
}

func (s *oidcPreLoginStore) decrementSourceLocked(source string) {
	source = preLoginSourceKey(source)
	count := s.sourceCounts[source]
	if count <= 1 {
		delete(s.sourceCounts, source)
		return
	}
	s.sourceCounts[source] = count - 1
}

func (s *oidcPreLoginStore) capacityRetryAfterLocked(now time.Time, source string) (time.Duration, bool) {
	var retryAfter time.Duration
	if len(s.entries) >= s.limits.MaxEntries {
		retryAfter = maxDuration(retryAfter, s.retryAfterForLocked(now, ""))
	}
	if s.sourceCounts[preLoginSourceKey(source)] >= s.limits.MaxPerSource {
		retryAfter = maxDuration(retryAfter, s.retryAfterForLocked(now, source))
	}
	if retryAfter <= 0 {
		return 0, false
	}
	return retryAfter, true
}

func (s *oidcPreLoginStore) retryAfterForLocked(now time.Time, source string) time.Duration {
	var earliest time.Time
	for _, entry := range s.entries {
		if source != "" && preLoginSourceKey(entry.ClientIP) != preLoginSourceKey(source) {
			continue
		}
		if earliest.IsZero() || entry.ExpiresAt.Before(earliest) {
			earliest = entry.ExpiresAt
		}
	}
	if earliest.IsZero() {
		return s.ttl
	}
	retryAfter := earliest.Sub(now)
	if retryAfter <= 0 {
		return time.Second
	}
	return retryAfter
}

func normalizePreLoginSource(source string) string {
	source = strings.TrimSpace(source)
	if source == "" {
		return "unknown"
	}
	return source
}

// preLoginSourceKey groups an IPv6 /64, which one customer line has as a whole.
func preLoginSourceKey(source string) string {
	return netsec.LimiterKey(normalizePreLoginSource(source))
}

func maxDuration(a, b time.Duration) time.Duration {
	if b > a {
		return b
	}
	return a
}

// requestClientIP is the client behind a request (M1-L1): the connection's
// peer, or behind a load balancer in server.trusted_proxies the address it
// forwarded.
func requestClientIP(r *http.Request) string {
	return netsec.ClientIP(r)
}
