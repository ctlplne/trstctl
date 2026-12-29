// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type usageSinkStub struct {
	uses    []projections.CredentialUsed
	reads   []projections.SecretReadRecorded
	gaps    []projections.CredentialUsageGap
	failUse bool
	failGap bool
}

func (s *usageSinkStub) RecordSecretRead(_ context.Context, _, eventID string, read projections.SecretReadRecorded) error {
	if s.failUse {
		return errors.New("event log unavailable")
	}
	if eventID == "" {
		return errors.New("no event id")
	}
	s.reads = append(s.reads, read)
	return nil
}

func (s *usageSinkStub) RecordCredentialUse(_ context.Context, _, eventID string, used projections.CredentialUsed) error {
	if s.failUse {
		return errors.New("event log unavailable")
	}
	if eventID == "" {
		return errors.New("no event id")
	}
	s.uses = append(s.uses, used)
	return nil
}

func (s *usageSinkStub) RecordCredentialUsageGap(_ context.Context, _, _ string, gap projections.CredentialUsageGap) error {
	if s.failGap {
		return errors.New("event log unavailable")
	}
	s.gaps = append(s.gaps, gap)
	return nil
}

// M1: one token's uses in an hour are recorded at counts 1, 2, 4, … 2048 for 3000 uses and
// no more; a new hour starts again at 1. A use that cannot be queued or
// recorded becomes a recorded gap, never silence.
func TestCredentialUsageRecorderBoundsUsesAndRecordsGapsM1(t *testing.T) {
	at := time.Date(2026, 11, 1, 10, 15, 0, 0, time.UTC)
	r := newCredentialUsageRecorder(func() time.Time { return at })
	for i := 0; i < 3000; i++ {
		r.note("tenant-a", "token-1", "ci", "10.20.30.0/24", projections.CredentialActionSecretRead)
	}
	sink := &usageSinkStub{}
	if err := r.drain(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	var counts []int
	for _, u := range sink.uses {
		counts = append(counts, u.Count)
		if !u.WindowStart.Equal(at.Truncate(time.Hour)) || u.Source != "10.20.30.0/24" || u.Action != projections.CredentialActionSecretRead {
			t.Fatalf("use = %+v", u)
		}
	}
	if want := []int{1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048}; !slices.Equal(counts, want) {
		t.Fatalf("recorded counts %v, want %v", counts, want)
	}
	at = at.Add(time.Hour)
	r.note("tenant-a", "token-1", "ci", "10.20.30.0/24", projections.CredentialActionSecretRead)
	sink.uses = nil
	if err := r.drain(context.Background(), sink); err != nil || len(sink.uses) != 1 || sink.uses[0].Count != 1 {
		t.Fatalf("a new hour = %+v (%v)", sink.uses, err)
	}

	// The queue is full: the overflow is a gap with its count. No one tenant
	// may hold more than its share (C0113), so five tenants fill it together.
	for i := 0; i < 5*900; i++ {
		r.note(fmt.Sprintf("tenant-b%d", i%5), fmt.Sprintf("token-%d", i), "svc", "10.0.0.0/24", projections.CredentialActionAPICall)
	}
	sink.uses, sink.gaps = nil, nil
	if err := r.drain(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	var dropped int64
	for _, g := range sink.gaps {
		dropped += g.Dropped
	}
	if len(sink.uses) != credentialUsageQueueSize || dropped != 5*900-credentialUsageQueueSize {
		t.Fatalf("overflow: %d uses, gaps %+v", len(sink.uses), sink.gaps)
	}

	// The event log refuses: the uses become a gap, kept until it is recorded.
	r.note("tenant-c", "token-x", "svc", "10.0.0.0/24", projections.CredentialActionAPICall)
	failing := &usageSinkStub{failUse: true, failGap: true}
	if err := r.drain(context.Background(), failing); err == nil {
		t.Fatal("a failed recording reported success")
	}
	sink.uses, sink.gaps = nil, nil
	if err := r.drain(context.Background(), sink); err != nil || len(sink.gaps) != 1 || sink.gaps[0].Dropped != 1 {
		t.Fatalf("the kept gap = %+v (%v)", sink.gaps, err)
	}
}

func TestCredentialUseSourceAndActionM1(t *testing.T) {
	for addr, want := range map[string]string{
		"10.20.30.40:5555":       "10.20.30.0/24",
		"127.0.0.1:61000":        "127.0.0.0/24",
		"[2001:db8::1]:443":      "2001:db8::/64",
		"[::ffff:10.1.2.3]:80":   "10.1.2.0/24",
		"[fe80::1%eth0]:443":     "fe80::/64",
		"not-an-address":         "unknown",
		"192.0.2.9":              "192.0.2.0/24",
		"[2001:db8:1:2:3::]:900": "2001:db8:1:2::/64",
	} {
		if got := credentialUseNetwork(addr); got != want {
			t.Errorf("credentialUseNetwork(%q) = %q, want %q", addr, got, want)
		}
	}
	for pattern, want := range map[string]string{
		"POST /api/v1/secrets/leases":                 projections.CredentialActionLeaseRequest,
		"GET /v1/{mount}/creds/{role}":                projections.CredentialActionLeaseRequest,
		"GET /api/v1/secrets/store/{name...}":         projections.CredentialActionSecretRead,
		"GET /api/v1/secrets/store/history/{name...}": projections.CredentialActionSecretRead,
		"GET /v1/{mount}/data/{name...}":              projections.CredentialActionSecretRead,
		"GET /api/v1/certificates":                    projections.CredentialActionAPICall,
		"POST /v1/{mount}/data/{name...}":             projections.CredentialActionAPICall,
	} {
		method, _, _ := cutPattern(pattern)
		r := httptest.NewRequest(method, "/", nil)
		r.Pattern = pattern
		if got := credentialUseAction(r); got != want {
			t.Errorf("credentialUseAction(%q) = %q, want %q", pattern, got, want)
		}
	}
}

func cutPattern(pattern string) (string, string, bool) {
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == ' ' {
			return pattern[:i], pattern[i+1:], true
		}
	}
	return http.MethodGet, pattern, false
}

// M1: "unused" needs complete telemetry: before the first recorded use in the
// tenant nothing is unused, an expired token is not idle, and a recorded gap
// in the window suspends the verdict with the gap as its evidence.
func TestNHIUsageUnusedNeedsCompleteTelemetryM1(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	created := now.AddDate(0, 0, -45)
	item := nhiInventoryItem{Source: "access_api_token"}
	meta := map[string]any{}
	if unused, ev := nhiUsageUnused(item, meta, created, nil, now, defaultNHIStaleOptions()); unused || !slices.Equal(ev, []string{"usage:not_recorded_yet"}) {
		t.Fatalf("before tracking: %v %v", unused, ev)
	}
	meta["usage_tracked_since"] = now.AddDate(0, 0, -40).Format(time.RFC3339)
	opts := nhiStaleOptions{unusedDays: 30}
	if unused, ev := nhiUsageUnused(item, meta, created, nil, now, opts); !unused || len(ev) != 1 {
		t.Fatalf("40 idle days at 30: %v %v", unused, ev)
	}
	opts.gaps = []store.CredentialUsageGap{{ID: "gap-1", From: now.AddDate(0, 0, -20), To: now.AddDate(0, 0, -19), Dropped: 3}}
	if unused, ev := nhiUsageUnused(item, meta, created, nil, now, opts); unused || !slices.Equal(ev, []string{"usage:gap:gap-1"}) {
		t.Fatalf("with a gap: %v %v", unused, ev)
	}
	meta["expires_at"] = now.Add(-time.Hour).Format(time.RFC3339)
	if unused, _ := nhiUsageUnused(item, meta, created, nil, now, nhiStaleOptions{unusedDays: 30}); unused {
		t.Fatal("an expired token was called idle")
	}
}

// TestStaleFindingCarriesTheCredentialsUsageM1L3: a tracked credential's
// stale finding carries its recorded usage — last use and where from, and
// each source newest first with the days seen, the new one marked — so the
// console can show it beside the finding; an untracked credential carries
// none.
func TestStaleFindingCarriesTheCredentialsUsageM1L3(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	at := func(d int) string { return now.AddDate(0, 0, d).Format(time.RFC3339) }
	meta, err := json.Marshal(map[string]any{
		"usage_tracked": true, "usage_tracked_since": at(-40),
		"last_used_at": at(-1), "last_used_source": "198.51.100.0/24",
		"usage_sources": []any{
			map[string]any{"source_kind": "network", "source": "203.0.113.0/24", "days_seen": 9, "first_seen_at": at(-30), "last_seen_at": at(-2)},
			map[string]any{"source_kind": "network", "source": "198.51.100.0/24", "days_seen": 1, "first_seen_at": at(-1), "last_seen_at": at(-1)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	item := nhiInventoryItem{ID: "api-token/t1", Kind: "api_token", Source: "access_api_token", DisplayName: "ci-deployer",
		Status: "active", Metadata: meta, CreatedAt: now.AddDate(0, 0, -60)}
	finding, ok := nhiStaleFindingForItemWith(item, now, nhiStaleOptions{unusedDays: 30})
	if !ok || !slices.Contains(finding.FindingTypes, "new_source") {
		t.Fatalf("finding = %+v (ok %v)", finding, ok)
	}
	// What a client receives.
	raw, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Usage *struct {
			TrackedSince   string `json:"tracked_since"`
			LastUsedAt     string `json:"last_used_at"`
			LastUsedSource string `json:"last_used_source"`
			Sources        []struct {
				Source   string `json:"source"`
				DaysSeen int    `json:"days_seen"`
				New      bool   `json:"new"`
			} `json:"sources"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil || wire.Usage == nil {
		t.Fatalf("the finding carries no usage: %s", raw)
	}
	u := wire.Usage
	if u.LastUsedSource != "198.51.100.0/24" || u.LastUsedAt != at(-1) || u.TrackedSince != at(-40) || len(u.Sources) != 2 {
		t.Fatalf("usage = %+v", u)
	}
	if u.Sources[0].Source != "198.51.100.0/24" || !u.Sources[0].New || u.Sources[0].DaysSeen != 1 ||
		u.Sources[1].Source != "203.0.113.0/24" || u.Sources[1].New || u.Sources[1].DaysSeen != 9 {
		t.Fatalf("sources = %+v; want the new network first and marked", u.Sources)
	}
	untracked, err := json.Marshal(map[string]any{"last_seen_at": at(-200)})
	if err != nil {
		t.Fatal(err)
	}
	item.Metadata = untracked
	f, ok := nhiStaleFindingForItemWith(item, now, nhiStaleOptions{unusedDays: 30})
	raw, _ = json.Marshal(f)
	if !ok || strings.Contains(string(raw), `"usage"`) {
		t.Fatalf("an untracked credential's finding = %s (ok %v); want no usage", raw, ok)
	}
}

// M1-L2: a browser sign-in is noted as a use of kind browser_session with
// action sign_in from the client's network, under the tenant-bound subject
// reference (never the subject) as its credential id; the subject is the
// principal.
func TestBrowserSignInIsNotedUnderTheSubjectReferenceM1L2(t *testing.T) {
	const tenant = "7a6b5c4d-3e2f-4a1b-8c9d-0e1f2a3b4c5d"
	at := time.Date(2026, 11, 14, 9, 30, 0, 0, time.UTC)
	a := &API{usage: newCredentialUsageRecorder(func() time.Time { return at })}
	r := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
	r.RemoteAddr = "198.51.100.7:51234"
	a.noteBrowserSignIn(r, tenant, "dana@corp.example")
	a.noteBrowserSignIn(r, "", "dana@corp.example")
	a.noteBrowserSignIn(r, tenant, "")
	select {
	case n := <-a.usage.queue:
		u := n.used
		if n.tenant != tenant || u.Kind != store.CredentialUsageBrowserSession || u.CredentialID != privacy.SubjectRef(tenant, "dana@corp.example") ||
			u.CredentialID == "dana@corp.example" || u.Principal != "dana@corp.example" || u.Action != projections.CredentialActionSignIn ||
			u.SourceKind != store.CredentialUsageSourceNetwork || u.Source != "198.51.100.0/24" || !u.WindowStart.Equal(at.Truncate(time.Hour)) || u.Count != 1 {
			t.Fatalf("noted %+v", n)
		}
	default:
		t.Fatal("a browser sign-in was not noted")
	}
	select {
	case n := <-a.usage.queue:
		t.Fatalf("a sign-in without a tenant or subject was noted: %+v", n)
	default:
	}
}

// TestC0113OneTenantCannotFillTheUsageRecorder proves a tenant that floods the
// recorder with new tokens is held to its share of the key map and the queue, so
// another tenant's first use is still recorded.
func TestC0113OneTenantCannotFillTheUsageRecorder(t *testing.T) {
	at := time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)
	r := newCredentialUsageRecorder(func() time.Time { return at })
	for i := 0; i < credentialUsageQueueSize*2; i++ {
		r.note("noisy", fmt.Sprintf("token-%d", i), "svc", "10.0.0.0/24", projections.CredentialActionAPICall)
	}
	r.note("quiet", "token-q", "svc", "10.0.0.0/24", projections.CredentialActionAPICall)
	sink := &usageSinkStub{}
	if err := r.drain(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	quiet, noisy := 0, 0
	for _, u := range sink.uses {
		if u.CredentialID == "token-q" {
			quiet++
		} else {
			noisy++
		}
	}
	if quiet != 1 || noisy != credentialUsageTenantMaxQueue {
		t.Fatalf("recorded quiet=%d noisy=%d, want 1 and %d", quiet, noisy, credentialUsageTenantMaxQueue)
	}
}

// TestC0113RefusedRequestsAreNotNoted proves a token whose request is refused
// for lack of permission is not noted, and one that is allowed is.
func TestC0113RefusedRequestsAreNotNoted(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	role := authz.Role{Name: "owner-reader", Permissions: []authz.Permission{authz.OwnersRead}}
	principal := authz.Principal{TenantID: tenant, Subject: "svc", TokenID: "tok-1",
		Grants: []authz.Grant{{Role: role, Scope: authz.Scope{TenantID: tenant}}}}
	a := New(nil, nil, nil, WithRoles(role), WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return principal, nil }))
	a.usage = newCredentialUsageRecorder(nil)
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	rec := httptest.NewRecorder()
	a.guard(authz.CertsIssue, nil, ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusForbidden || len(a.usage.queue) != 0 {
		t.Fatalf("refused request: status %d, %d notes; want 403 and none", rec.Code, len(a.usage.queue))
	}
	rec = httptest.NewRecorder()
	a.guard(authz.OwnersRead, nil, ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusNoContent || len(a.usage.queue) != 1 {
		t.Fatalf("allowed request: status %d, %d notes; want 204 and one", rec.Code, len(a.usage.queue))
	}
}

// TestC0079CountsPastOneThousandAreRecorded proves a token's hourly count keeps
// doubling past 1024, so a bulk read from one network stays visible.
func TestC0079CountsPastOneThousandAreRecorded(t *testing.T) {
	at := time.Date(2026, 11, 1, 10, 15, 0, 0, time.UTC)
	r := newCredentialUsageRecorder(func() time.Time { return at })
	for i := 0; i < 4096; i++ {
		r.note("tenant-a", "token-1", "ci", "10.20.30.0/24", projections.CredentialActionSecretRead)
	}
	sink := &usageSinkStub{}
	if err := r.drain(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	if got := sink.uses[len(sink.uses)-1].Count; got != 4096 {
		t.Fatalf("highest recorded count = %d, want 4096", got)
	}
}

// B4-04: secret reads are recorded per reader, secret and outcome, with the
// same hourly doubling as every other use, so "who read this secret" is
// answerable from the audit log without a record per read.
func TestSecretReadsAreRecordedPerReaderSecretAndOutcome(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 15, 0, 0, time.UTC)
	r := newCredentialUsageRecorder(func() time.Time { return now })
	for i := 0; i < 5; i++ {
		r.noteSecretRead("api_token", "t1", "tok-alice", "alice", "payments/db", projections.SecretReadOutcomeRead)
	}
	r.noteSecretRead("api_token", "t1", "tok-alice", "alice", "payments/api", projections.SecretReadOutcomeRead)
	r.noteSecretRead("api_token", "t1", "tok-bob", "bob", "payments/db", projections.SecretReadOutcomeDenied)
	sink := &usageSinkStub{}
	if err := r.drain(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	type row struct {
		who, secret, outcome string
		count                int
	}
	got := map[row]bool{}
	for _, read := range sink.reads {
		got[row{read.Principal, read.Secret, read.Outcome, read.Count}] = true
		if read.WindowStart != now.Truncate(time.Hour) || read.ReadAt != now {
			t.Fatalf("read window/time = %v %v", read.WindowStart, read.ReadAt)
		}
	}
	want := []row{
		{"alice", "payments/db", "read", 1}, {"alice", "payments/db", "read", 2}, {"alice", "payments/db", "read", 4},
		{"alice", "payments/api", "read", 1}, {"bob", "payments/db", "denied", 1},
	}
	if len(sink.reads) != len(want) {
		t.Fatalf("recorded %d reads, want %d: %+v", len(sink.reads), len(want), sink.reads)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing read record %+v", w)
		}
	}
	if len(sink.uses) != 0 {
		t.Fatalf("a secret read was recorded as a credential use: %+v", sink.uses)
	}
}
