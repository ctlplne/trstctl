// SPDX-License-Identifier: BUSL-1.1

// Package revcache serves the control plane's CRLs inside a dark segment
// (epic R3).
//
// Revocation checking is the part of PKI that fails quietly. A relying party
// that cannot reach a CRL distribution point usually does not refuse the
// connection — it proceeds, because refusing would break more than it protects —
// so a segment with no route to the control plane silently stops checking
// revocation at all, and nobody finds out until a compromised certificate is
// used.
//
// The relay already has the one outbound pipe those segments allow, so it can
// hold the CRL locally and serve it to relying parties that cannot reach the
// control plane themselves.
//
// IT SIGNS NOTHING. The CRL is signed by the CA; this cache holds bytes and
// hands them over. A relying party validates the signature exactly as it would
// against the control plane, so a compromised relay can withhold a CRL — which
// is visible, because the fetch fails — but cannot forge one, which would not be.
//
// AND IT FAILS CLOSED ON STALENESS. That is the property this package exists
// for and the one that is easy to get wrong, because a stale CRL is dangerous
// precisely BECAUSE it still looks valid: nextUpdate has passed but the
// signature verifies, so a relying party that accepts it will happily trust a
// certificate revoked yesterday. Serving nothing produces a fetch error somebody
// notices. Serving a stale list produces confident, wrong answers.
package revcache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
)

// ErrNoFreshCRL is returned when the cache holds nothing it may serve.
//
// Distinct from a transport error on purpose: "I could not reach the control
// plane" and "I reached it and what I have is too old to serve" call for
// different responses, and only the second means a relying party should treat
// revocation as unavailable rather than retry.
var ErrNoFreshCRL = errors.New("revcache: no CRL fresh enough to serve")

// Cache holds one tenant's CRL and serves it while it is fresh.
type Cache struct {
	upstream string
	// A trstctl tenant route must never accept an old issuer-signed CRL with
	// no tenant IDP, even on the first cache fill when no serial history exists.
	requireScope bool
	// rootList says that the issuer is a root with a list of its own, which carries no scope.
	// The list that all organizations' certificates share keeps the rule above, root or not.
	rootList bool
	client   *http.Client
	// issuerDER is the CA certificate the cached CRL must verify against.
	//
	// Held so the relay can refuse to cache a CRL that does not verify. That is
	// not the relay adding trust — a relying party checks the signature itself
	// regardless — it is the relay declining to spend its one outbound fetch
	// storing something no client would accept.
	issuerDER []byte
	// grace is how long past nextUpdate a CRL may still be served.
	//
	// Zero by default, and that is deliberate. A grace period is a decision to
	// serve a list the CA said had expired, and the only party who can weigh
	// that against their own risk is the operator. A library default would make
	// it somebody else's choice, silently.
	grace time.Duration

	mu      sync.RWMutex
	der     []byte
	info    crypto.CRLInfo
	fetched time.Time
	now     func() time.Time
}

// Options configure a cache.
type Options struct {
	// Grace extends how long past nextUpdate a cached CRL may be served.
	// Zero — the default — serves nothing past nextUpdate.
	Grace time.Duration
	// Client is the HTTP client used to fetch. Nil uses an SSRF-checked default.
	Client *http.Client
}

// New builds a cache for one CRL distribution point.
func New(upstream string, issuerDER []byte, opts Options) (*Cache, error) {
	if upstream == "" {
		return nil, errors.New("revcache: no upstream CRL URL")
	}
	if len(issuerDER) == 0 {
		// Without the issuer the relay cannot tell a CRL from a page of HTML,
		// and would cache whatever a captive portal returned.
		return nil, errors.New("revcache: an issuer certificate is required to validate fetched CRLs")
	}
	c := &Cache{
		upstream: upstream, rootList: crypto.IsSelfSignedCA(issuerDER) && !sharedCRLRoute(upstream),
		requireScope: tenantCRLRoute(upstream), issuerDER: issuerDER,
		grace: opts.Grace, client: opts.Client, now: time.Now,
	}
	return c, nil
}

// Refresh fetches the CRL and caches it if it verifies.
//
// A fetch that fails leaves the previous CRL in place: a transient outage should
// not throw away a list that is still within its validity window. What it must
// never do is extend that window, which is why serving checks freshness rather
// than trusting that a refresh happened.
func (c *Cache) Refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.upstream, nil)
	if err != nil {
		return err
	}
	client := c.client
	if client == nil {
		return errors.New("revcache: no HTTP client configured")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("revcache: fetch CRL: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("revcache: fetch CRL: status %d", resp.StatusCode)
	}
	der, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("revcache: read CRL: %w", err)
	}

	// Verified against the issuer before it is stored. A relay that cached
	// unverified bytes would serve them confidently to a segment full of
	// clients, and the one that noticed would be the last one to check.
	info, err := crypto.ParseCRL(der, c.issuerDER)
	if err != nil {
		return fmt.Errorf("revcache: fetched CRL does not verify against the issuer: %w", err)
	}
	if info.NumberBig == nil || info.NumberBig.Sign() < 0 {
		return errors.New("revcache: CRL has no valid number")
	}
	if info.HasDeltaCRLIndicator {
		return errors.New("revcache: delta CRL cannot replace a complete CRL")
	}
	// C0265: nextUpdate is syntactically optional, but a list without a
	// usable freshness window can never be served and cannot be reported in
	// the signed posture, so it is not cached.
	if info.ThisUpdate.IsZero() || info.ThisUpdate.Unix() < 0 {
		return errors.New("revcache: CRL has no usable thisUpdate")
	}
	if info.NextUpdate.IsZero() || !info.NextUpdate.After(info.ThisUpdate) {
		return errors.New("revcache: CRL has no nextUpdate after its thisUpdate")
	}
	unscopedRootList := c.rootList && len(info.IssuingDistributionPointURLs) == 0
	if c.requireScope && len(info.IssuingDistributionPointURLs) == 0 && !unscopedRootList {
		return errors.New("revcache: tenant CRL route returned a list without a signed distribution-point scope")
	}
	if scopes := info.IssuingDistributionPointURLs; len(scopes) != 0 && !slices.Contains(scopes, c.upstream) {
		return fmt.Errorf("revcache: CRL scope %q does not match distribution point %q", scopes, c.upstream)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	// A CRL number that went BACKWARD is a rollback, and the cache refuses it.
	// Whoever served it is either badly out of date or replaying an older list
	// to un-revoke something, and neither is a reason to replace a newer one.
	if len(c.der) > 0 && info.NumberBig.Cmp(c.info.NumberBig) < 0 {
		return fmt.Errorf("revcache: refusing CRL number %s, older than the cached %s",
			info.NumberBig, c.info.NumberBig)
	}
	if len(c.der) > 0 && !slices.Equal(c.info.IssuingDistributionPointURLs, info.IssuingDistributionPointURLs) && !unscopedRootList {
		return errors.New("revcache: refusing a change in CRL distribution-point scope")
	}
	// The issuer never removes a revoked serial from its full list. This also
	// protects a running relay from older, unscoped shard artifacts that were
	// signed before shard IDPs were introduced.
	if len(c.der) > 0 {
		present := make(map[string]struct{}, len(info.RevokedSerials))
		for _, serial := range info.RevokedSerials {
			present[serial] = struct{}{}
		}
		for _, serial := range c.info.RevokedSerials {
			if _, ok := present[serial]; !ok {
				return fmt.Errorf("revcache: CRL omits previously revoked serial %s", serial)
			}
		}
	}
	c.der = der
	c.info = info
	c.fetched = c.now()
	return nil
}

// sharedCRLRoute is /crl/{organization}: the one list of the built-in CA.
func sharedCRLRoute(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	parts := strings.Split(u.Path, "/")
	return len(parts) >= 2 && parts[len(parts)-2] == "crl"
}

func tenantCRLRoute(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	parts := strings.Split(u.Path, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] != "crl" {
			continue
		}
		tenant := strings.TrimSuffix(parts[i+1], ".crl")
		if _, err := uuid.Parse(tenant); err != nil {
			continue
		}
		if i+2 == len(parts) {
			return true
		}
		if i+3 == len(parts) && parts[i+2] == "" {
			return true
		}
		if i+4 == len(parts) && parts[i+2] == "authorities" {
			_, err := uuid.Parse(parts[i+3])
			return err == nil
		}
	}
	return false
}

// Serve returns the cached CRL if it is fresh enough to serve.
func (c *Cache) Serve() ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.der) == 0 {
		return nil, ErrNoFreshCRL
	}
	if !c.freshAt(c.now()) {
		// Nothing is returned. Not the stale list with a warning header, not a
		// best-effort copy: a relying party that receives bytes will use them,
		// and a header it does not read cannot stop it trusting a certificate
		// revoked yesterday.
		return nil, ErrNoFreshCRL
	}
	return append([]byte(nil), c.der...), nil
}

// freshAt reports whether the cached CRL may be served at t.
func (c *Cache) freshAt(t time.Time) bool {
	if c.info.NextUpdate.IsZero() {
		// A CRL with no nextUpdate never expires by its own terms, which means
		// nothing here can tell when it went stale. Refusing is the only answer
		// that does not amount to serving it forever.
		return false
	}
	return !t.After(c.info.NextUpdate.Add(c.grace))
}

// Status is what the agent reports about this cache.
type Status struct {
	// Cached is whether any CRL is held at all.
	Cached bool
	// Fresh is whether it may currently be served. False with Cached true is
	// the state an operator most needs to see: the relay has a list and is
	// refusing to serve it, which is correct and looks like an outage.
	Fresh      bool
	Number     int64
	ThisUpdate time.Time
	NextUpdate time.Time
	FetchedAt  time.Time
}

// Status snapshots the cache.
func (c *Cache) Status() Status {
	if c == nil {
		return Status{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.der) == 0 {
		return Status{}
	}
	return Status{
		Cached: true, Fresh: c.freshAt(c.now()),
		Number: c.info.Number, ThisUpdate: c.info.ThisUpdate,
		NextUpdate: c.info.NextUpdate, FetchedAt: c.fetched,
	}
}

// ServeHTTP serves the cached CRL to a LAN relying party.
func (c *Cache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	der, err := c.Serve()
	if err != nil {
		// 503, not 404. The distinction is real: 404 says this distribution
		// point does not exist and a client may stop looking, while 503 says it
		// exists and has nothing valid right now, which is what a client should
		// retry and an operator should investigate.
		http.Error(w, "no fresh CRL is available from this relay", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}
