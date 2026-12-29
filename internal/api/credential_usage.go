// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"trstctl.com/trstctl/internal/authz"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Credential usage (M1). Each authenticated API-token request is noted off the
// request path: the first use of a token from a client network for an action
// in an hour is queued at once, and later uses in that hour only when the
// hour's count reaches 2, 4, … 1,048,576 (C0079). One recorder per process drains a bounded
// queue into the event log. A use that cannot be queued or recorded becomes a
// recorded gap, so missing telemetry is never read as non-use.

const (
	credentialUsageQueueSize = 4096
	credentialUsageMaxKeys   = 100_000
	credentialUsageMaxCount  = 1 << 20
	// One tenant may hold at most this share of the process-wide key map and of
	// the queue, so one tenant's token traffic cannot leave another tenant's first
	// uses unrecorded (C0113).
	credentialUsageTenantMaxKeys  = credentialUsageMaxKeys / 10
	credentialUsageTenantMaxQueue = credentialUsageQueueSize / 4
)

var credentialUsageNamespace = googleuuid.MustParse("5d2a8c71-0e4f-4b9a-9c3d-7f1e6a2b8d40")

// WithCredentialUsageClock sets the clock the usage recorder stamps uses with.
// Production uses the wall clock; tests drive windows and days with it.
func WithCredentialUsageClock(now func() time.Time) Option {
	return func(c *config) { c.credentialUsageClock = now }
}

// credentialUseKey counts one credential's uses in the hour. A secret read
// (B4-04) is also counted per secret and outcome, in the same bounded map.
type credentialUseKey struct{ tenant, kind, credential, source, action, secret, outcome string }

type credentialUseNote struct {
	tenant string
	used   projections.CredentialUsed
	// read, when set, is a per-secret read record instead of a use.
	read *projections.SecretReadRecorded
}

type credentialUsageGapNote struct {
	from, to time.Time
	dropped  int64
}

// credentialUsageSink is where noted uses are recorded (the orchestrator).
type credentialUsageSink interface {
	RecordCredentialUse(ctx context.Context, tenantID, eventID string, used projections.CredentialUsed) error
	RecordSecretRead(ctx context.Context, tenantID, eventID string, read projections.SecretReadRecorded) error
	RecordCredentialUsageGap(ctx context.Context, tenantID, eventID string, gap projections.CredentialUsageGap) error
}

type credentialUsageRecorder struct {
	// replica names this process in what it records: it counts only the
	// requests it served, so the hour's total is the sum over replicas
	// (C0079). A restart is a new replica, whose count starts again.
	replica string
	now     func() time.Time
	queue   chan credentialUseNote
	mu      sync.Mutex
	window  time.Time
	counts  map[credentialUseKey]int
	// tenantKeys and tenantQueued are each tenant's share of counts and queue.
	tenantKeys   map[string]int
	tenantQueued map[string]int
	gaps         map[string]*credentialUsageGapNote
}

func newCredentialUsageRecorder(now func() time.Time) *credentialUsageRecorder {
	if now == nil {
		now = time.Now
	}
	replica := ""
	if id, err := crypto.RandomBytes(8); err == nil {
		replica = hex.EncodeToString(id)
	}
	return &credentialUsageRecorder{
		replica: replica,
		now:     now, queue: make(chan credentialUseNote, credentialUsageQueueSize),
		counts: map[credentialUseKey]int{}, gaps: map[string]*credentialUsageGapNote{},
		tenantKeys: map[string]int{}, tenantQueued: map[string]int{},
	}
}

// note records one authenticated use of an API token.
func (r *credentialUsageRecorder) note(tenantID, credentialID, principal, source, action string) {
	r.noteKind(store.CredentialUsageAPIToken, tenantID, credentialID, principal, source, action)
}

// noteKind records one use of a credential of kind: an API token's request,
// or a person's browser sign-in (M1-L2).
func (r *credentialUsageRecorder) noteKind(kind, tenantID, credentialID, principal, source, action string) {
	at := r.now().UTC()
	window := at.Truncate(time.Hour)
	key := credentialUseKey{tenant: tenantID, kind: kind, credential: credentialID, source: source, action: action}
	count, ok := r.admit(key, tenantID, window, at)
	if !ok {
		return
	}
	r.enqueue(credentialUseNote{tenant: tenantID, used: projections.CredentialUsed{
		Kind: kind, CredentialID: credentialID, Principal: principal,
		SourceKind: store.CredentialUsageSourceNetwork, Source: source, Action: action,
		WindowStart: window, UsedAt: at, Count: count, Replica: r.replica,
	}}, at)
}

// noteSecretRead records one read of a stored secret by a credential, with
// its outcome (B4-04), under the same hourly doubling and the same per-tenant
// key and queue shares as every other use.
func (r *credentialUsageRecorder) noteSecretRead(kind, tenantID, credentialID, principal, secretName, outcome string) {
	at := r.now().UTC()
	window := at.Truncate(time.Hour)
	key := credentialUseKey{tenant: tenantID, kind: kind, credential: credentialID, action: projections.EventSecretReadRecorded,
		secret: secretName, outcome: outcome}
	count, ok := r.admit(key, tenantID, window, at)
	if !ok {
		return
	}
	r.enqueue(credentialUseNote{tenant: tenantID, read: &projections.SecretReadRecorded{
		CredentialKind: kind, CredentialID: credentialID, Principal: principal, Secret: secretName, Outcome: outcome,
		WindowStart: window, ReadAt: at, Count: count, Replica: r.replica,
	}}, at)
}

// admit counts one use of key in the hour and says whether it is recorded:
// the first, and each time the count doubles. A use that does not fit the
// bounded map or the tenant's queue share becomes part of a recorded gap.
func (r *credentialUsageRecorder) admit(key credentialUseKey, tenantID string, window, at time.Time) (int, bool) {
	r.mu.Lock()
	if !window.Equal(r.window) {
		r.window, r.counts, r.tenantKeys = window, map[credentialUseKey]int{}, map[string]int{}
	}
	count, seen := r.counts[key]
	if !seen && (len(r.counts) >= credentialUsageMaxKeys || r.tenantKeys[tenantID] >= credentialUsageTenantMaxKeys) {
		r.dropLocked(tenantID, at)
		r.mu.Unlock()
		return 0, false
	}
	if !seen {
		r.tenantKeys[tenantID]++
	}
	count++
	r.counts[key] = count
	if count > 1 && (count > credentialUsageMaxCount || count&(count-1) != 0) {
		r.mu.Unlock()
		return 0, false
	}
	if r.tenantQueued[tenantID] >= credentialUsageTenantMaxQueue {
		r.dropLocked(tenantID, at)
		r.mu.Unlock()
		return 0, false
	}
	r.tenantQueued[tenantID]++
	r.mu.Unlock()
	return count, true
}

func (r *credentialUsageRecorder) enqueue(n credentialUseNote, at time.Time) {
	select {
	case r.queue <- n:
	default:
		r.mu.Lock()
		r.tenantQueued[n.tenant]--
		r.dropLocked(n.tenant, at)
		r.mu.Unlock()
	}
}

func (r *credentialUsageRecorder) dropLocked(tenantID string, at time.Time) {
	gap := r.gaps[tenantID]
	if gap == nil {
		gap = &credentialUsageGapNote{from: at, to: at}
		r.gaps[tenantID] = gap
	}
	if at.Before(gap.from) {
		gap.from = at
	}
	if at.After(gap.to) {
		gap.to = at
	}
	gap.dropped++
}

// drain records every queued use, then every gap. A use that cannot be
// recorded becomes part of a gap; a gap that cannot be recorded waits for the
// next drain.
func (r *credentialUsageRecorder) drain(ctx context.Context, sink credentialUsageSink) error {
	var firstErr error
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for drained := false; !drained; {
		select {
		case n := <-r.queue:
			r.mu.Lock()
			if r.tenantQueued[n.tenant] > 0 {
				r.tenantQueued[n.tenant]--
			}
			r.mu.Unlock()
			var err error
			at := n.used.UsedAt
			if n.read != nil {
				at = n.read.ReadAt
				err = sink.RecordSecretRead(ctx, n.tenant, secretReadEventID(n.tenant, *n.read), *n.read)
			} else {
				err = sink.RecordCredentialUse(ctx, n.tenant, credentialUseEventID(n), n.used)
			}
			if err != nil {
				r.mu.Lock()
				r.dropLocked(n.tenant, at)
				r.mu.Unlock()
				note(err)
			}
		default:
			drained = true
		}
	}
	r.mu.Lock()
	gaps := r.gaps
	r.gaps = map[string]*credentialUsageGapNote{}
	r.mu.Unlock()
	for tenantID, gap := range gaps {
		id := googleuuid.NewSHA1(credentialUsageNamespace, []byte("gap\x00"+tenantID+"\x00"+gap.from.Format(time.RFC3339Nano)+"\x00"+
			gap.to.Format(time.RFC3339Nano)+"\x00"+strconv.FormatInt(gap.dropped, 10))).String()
		if err := sink.RecordCredentialUsageGap(ctx, tenantID, id, projections.CredentialUsageGap{From: gap.from, To: gap.to, Dropped: gap.dropped}); err != nil {
			r.mu.Lock()
			if kept := r.gaps[tenantID]; kept == nil {
				r.gaps[tenantID] = gap
			} else {
				kept.dropped += gap.dropped
				if gap.from.Before(kept.from) {
					kept.from = gap.from
				}
				if gap.to.After(kept.to) {
					kept.to = gap.to
				}
			}
			r.mu.Unlock()
			note(err)
		}
	}
	return firstErr
}

// credentialUseEventID names a note by its token, network, action, window,
// count and the replica that counted, so one replica's retry records one
// event and two replicas' counts are two.
func credentialUseEventID(n credentialUseNote) string {
	digest := crypto.SHA256Hex([]byte(n.used.CredentialID + "\x00" + n.used.Source + "\x00" + n.used.Action))
	return googleuuid.NewSHA1(credentialUsageNamespace, []byte(n.tenant+"\x00"+digest+"\x00"+
		n.used.WindowStart.Format(time.RFC3339)+"\x00"+strconv.Itoa(n.used.Count)+"\x00"+n.used.Replica)).String()
}

// secretReadEventID names a read record by its reader, secret, outcome,
// window, count and replica, so one replica's retry records one event.
func secretReadEventID(tenant string, read projections.SecretReadRecorded) string {
	digest := crypto.SHA256Hex([]byte(read.CredentialKind + "\x00" + read.CredentialID + "\x00" + read.Secret + "\x00" + read.Outcome))
	return googleuuid.NewSHA1(credentialUsageNamespace, []byte("secret-read\x00"+tenant+"\x00"+digest+"\x00"+
		read.WindowStart.Format(time.RFC3339)+"\x00"+strconv.Itoa(read.Count)+"\x00"+read.Replica)).String()
}

// noteSecretRead records a read of a stored secret with its outcome (B4-04):
// by an API token, or by a person signed in to the console.
func (a *API) noteSecretRead(r *http.Request, tenantID, secretName, outcome string) {
	if a.usage == nil || tenantID == "" || secretName == "" {
		return
	}
	principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok {
		return
	}
	kind, credential := store.CredentialUsageAPIToken, principal.TokenID
	if credential == "" {
		if principal.Subject == "" {
			return
		}
		kind, credential = store.CredentialUsageBrowserSession, privacy.SubjectRef(tenantID, principal.Subject)
	}
	a.usage.noteSecretRead(kind, tenantID, credential, principal.Subject, secretName, outcome)
}

// noteAuthorizedUse notes an API-token request that passed authorization and
// the tenant limit (C0113). Browser sessions carry no token id and are noted at
// sign-in instead.
func (a *API) noteAuthorizedUse(r *http.Request, principal authz.Principal) {
	if a.usage == nil {
		return
	}
	id := principal.TokenID
	if id == "" || principal.TenantID == "" {
		return
	}
	a.usage.note(principal.TenantID, id, principal.Subject, credentialUseNetwork(netsec.ClientIP(r)), credentialUseAction(r))
}

// noteBrowserSignIn notes a browser session issued to a person (M1-L2): its
// credential is the tenant-bound subject reference (privacy.SubjectRef), so
// the event's opaque credential id never carries the subject, and the
// principal is the subject, erased with it.
func (a *API) noteBrowserSignIn(r *http.Request, tenantID, subject string) {
	if a.usage == nil || tenantID == "" || subject == "" {
		return
	}
	a.usage.noteKind(store.CredentialUsageBrowserSession, tenantID, privacy.SubjectRef(tenantID, subject), subject,
		credentialUseNetwork(netsec.ClientIP(r)), projections.CredentialActionSignIn)
}

// credentialUseNetwork is the client network a request came from: its /24 for
// IPv4, its /64 for IPv6. The client is the connection's peer, or behind a
// load balancer in server.trusted_proxies the address it forwarded (M1-L1); a
// forwarded-for header from any other peer is not trusted.
func credentialUseNetwork(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap().WithZone("")
	bits := 64
	if addr.Is4() {
		bits = 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return "unknown"
	}
	return prefix.String()
}

// credentialUseAction classes a request as a secret read, a lease request or
// another API call.
func credentialUseAction(r *http.Request) string {
	pattern := r.Pattern
	switch {
	case pattern == "POST /api/v1/secrets/leases" ||
		(r.Method == http.MethodGet && strings.HasPrefix(pattern, "GET /v1/") && strings.Contains(pattern, "/creds/")):
		return projections.CredentialActionLeaseRequest
	case pattern == "GET /api/v1/secrets/store/{name...}" || pattern == "GET /api/v1/secrets/store/history/{name...}" ||
		(strings.HasPrefix(pattern, "GET /v1/") && strings.Contains(pattern, "/data/")):
		return projections.CredentialActionSecretRead
	default:
		return projections.CredentialActionAPICall
	}
}

// browserSignInSeedPage bounds one read of the sign-in seeds (AN-7).
const browserSignInSeedPage = 500

// SeedBrowserSignIns (M1-L4) records, once, each active member's latest
// browser sign-in that the session store held when usage began, for members
// whose sign-ins usage has not recorded: a credential.used of kind
// browser_session, source_kind seeded, source session_store, under the
// subject reference. Its event id is fixed per member, so replicas and
// restarts record it once, and a member with a recorded sign-in is never
// seeded. API-token use before M1 cannot be seeded: no per-token record of
// it was kept (an event's actor is its subject and roles only).
func (a *API) SeedBrowserSignIns(ctx context.Context) error {
	if a.orch == nil || a.store == nil {
		return nil
	}
	tenants, err := a.store.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		seen := map[string]bool{}
		for {
			seeds, err := a.store.BrowserSignInSeeds(ctx, t.TenantID, browserSignInSeedPage)
			if err != nil {
				return err
			}
			fresh := 0
			for _, seed := range seeds {
				if seen[seed.SubjectRef] {
					continue
				}
				seen[seed.SubjectRef] = true
				fresh++
				at := seed.SignedInAt.UTC()
				used := projections.CredentialUsed{Kind: store.CredentialUsageBrowserSession, CredentialID: seed.SubjectRef, Principal: seed.Subject,
					SourceKind: store.CredentialUsageSourceSeeded, Source: store.CredentialUsageSeedSessionStore,
					Action: projections.CredentialActionSignIn, WindowStart: at.Truncate(time.Hour), UsedAt: at, Count: 1}
				id := googleuuid.NewSHA1(credentialUsageNamespace, []byte(t.TenantID+"\x00seed\x00"+store.CredentialUsageSeedSessionStore+"\x00"+seed.SubjectRef)).String()
				if err := a.orch.RecordCredentialUse(ctx, t.TenantID, id, used); err != nil {
					return err
				}
			}
			if len(seeds) < browserSignInSeedPage || fresh == 0 {
				break
			}
		}
	}
	return nil
}

// RunCredentialUsageRecorder records noted API-token uses until ctx ends, then
// drains once more. It first seeds people's sign-ins from the session store
// (M1-L4).
func (a *API) RunCredentialUsageRecorder(ctx context.Context) {
	if a.usage == nil || a.orch == nil {
		return
	}
	if err := a.SeedBrowserSignIns(ctx); err != nil {
		slog.Warn("credential usage could not seed sign-ins from the session store; it tries again at the next start", slog.String("error", err.Error()))
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = a.usage.drain(final, a.orch)
			cancel()
			return
		case <-ticker.C:
			if err := a.usage.drain(ctx, a.orch); err != nil {
				slog.Warn("credential usage recorder could not record every use; the rest is recorded as a gap", slog.String("error", err.Error()))
			}
		}
	}
}

// DrainCredentialUsage records every noted use now.
func (a *API) DrainCredentialUsage(ctx context.Context) error {
	if a.usage == nil || a.orch == nil {
		return nil
	}
	return a.usage.drain(ctx, a.orch)
}
