// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/eventauth"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
)

// The comparison: a history with several tenants, protected and older
// unprotected events, erasures, an archived prefix, destroyed keys, removed
// entries and appends during questions; every answer of the remembering search
// is compared byte for byte with the one that reads everything.

const (
	compareA         = "a1111111-1111-4111-8111-111111111111"
	compareB         = "b2222222-2222-4222-8222-222222222222"
	compareC         = "c3333333-3333-4333-8333-333333333333"
	compareProtected = "audit.compare.protected"
)

type compareSealedPayload struct {
	Email string `json:"email"`
	Note  string `json:"note"`
}

func init() {
	if err := events.RegisterPrivacyEventPolicy(compareProtected, 1, events.PrivacyEventPolicy{
		Rules:        []events.PrivacyFieldRule{{Path: "/email", Mode: events.PrivacyFieldIdentityExact}, {Path: "/note", Mode: events.PrivacyFieldFreeTextClear}},
		PayloadShape: events.PrivacyPayloadShapeOf[compareSealedPayload]()}); err != nil {
		panic(err)
	}
}

// compareWorld is the custodian, the erasure list and the archived prefix, all
// of which the test changes between questions.
type compareWorld struct {
	mu          sync.Mutex
	protect     map[string]string // tenant -> key ID for new protected events
	keys        map[string]*seal.LocalKEK
	destroyed   map[string]bool
	unavailable bool
	borrows     int
	held        time.Duration
	refs        map[string]map[string]struct{}
	checkpoints map[string]Checkpoint
}

func (w *compareWorld) WithKey(_ context.Context, ref eventprotect.KeyRef, visit func(seal.KeyWrapper) error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case w.unavailable:
		return eventprotect.ErrKey
	case w.destroyed[ref.ID]:
		return eventprotect.ErrDestroyed
	}
	w.borrows++
	start := time.Now()
	defer func() { w.held = max(w.held, time.Since(start)) }()
	return visit(w.keys[ref.ID])
}

func (w *compareWorld) WithTenantEventProtection(ctx context.Context, _ string, visit func(context.Context) error) error {
	return visit(ctx)
}

func (w *compareWorld) EventProtectionFor(_ context.Context, e events.Event) (events.EventProtectionDecision, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if id := w.protect[e.TenantID]; id != "" && e.Type == compareProtected {
		return events.EventProtectionDecision{Mode: events.EventProtectionSensitive, Ref: eventprotect.KeyRef{TenantID: e.TenantID, ID: id}}, nil
	}
	return events.EventProtectionDecision{Mode: events.EventProtectionLegacy}, nil
}

func (w *compareWorld) LatestAuditCheckpoint(_ context.Context, tenantID string) (Checkpoint, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	cp, ok := w.checkpoints[tenantID]
	return cp, ok, nil
}

func (w *compareWorld) ListPrivacyErasureRefs(_ context.Context, tenantID string) (map[string]struct{}, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]struct{}{}
	for ref := range w.refs[tenantID] {
		out[ref] = struct{}{}
	}
	return out, nil
}

func (w *compareWorld) newKey(t testing.TB, id string) {
	t.Helper()
	raw, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	key, err := seal.NewLocalKEK(raw)
	if err != nil {
		t.Fatal(err)
	}
	w.keys[id] = key
}

func openCompare(t testing.TB) (*events.Log, *compareWorld) {
	t.Helper()
	w := &compareWorld{protect: map[string]string{}, keys: map[string]*seal.LocalKEK{}, destroyed: map[string]bool{},
		refs: map[string]map[string]struct{}{}, checkpoints: map[string]Checkpoint{}}
	for tenant, id := range map[string]string{compareA: "0a000000-0000-4000-8000-000000000001", compareC: "0c000000-0000-4000-8000-000000000001"} {
		w.protect[tenant] = id
		w.newKey(t, id)
	}
	base := t.TempDir()
	authKey := filepath.Join(base, "auth", "event.key")
	if err := os.MkdirAll(filepath.Dir(authKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := eventauth.Provision(authKey); err != nil {
		t.Fatal(err)
	}
	log, err := events.Open(context.Background(), config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(base, "events"), EventAuthKeyFile: authKey},
		events.WithEventProtection(events.EventProtection{Admission: w, Keys: w}),
		events.WithAppendAdmission(func(ctx context.Context, e events.Event, publish func(context.Context) (events.Event, error)) (events.Event, error) {
			return publish(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log, w
}

var comparePeople = []string{"ada@example.invalid", "bo@example.invalid", "cy@example.invalid", "operator-7"}

var compareBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// compareEvent makes one event of a random kind about one of a few things.
func compareEvent(r *rand.Rand, tenant string, i int) events.Event {
	person := comparePeople[r.IntN(len(comparePeople))]
	thing := r.IntN(8)
	kinds := []struct{ typ, data string }{
		{"identity.created", fmt.Sprintf(`{"id":"id-%d","kind":%q,"name":"svc-%d","owner_id":"own-%d"}`, thing, []string{"x509_certificate", "workload_identity"}[thing%2], thing, thing%3)},
		{"identity.revoked", fmt.Sprintf(`{"identity_id":"id-%d","by":%q}`, thing, person)},
		{"certificate.recorded", fmt.Sprintf(`{"id":"cert-%d","fingerprint":"fp-%d","source":%q,"owner_id":"own-%d","subject":%q}`, thing, thing, []string{"api", "attested:node"}[r.IntN(2)], thing%3, person)},
		{"certificate.revoked", fmt.Sprintf(`{"fingerprint":"fp-%d","serial":"00A%d"}`, thing, thing)},
		{"approval.requested", fmt.Sprintf(`{"id":"apr-%d","resource_kind":"identity","resource_id":"id-%d","action":"issue","intent_digest":"d%d"}`, thing, thing, thing)},
		{"approval.decision.recorded", fmt.Sprintf(`{"request_id":"apr-%d","intent_digest":"d%d","decided_by":%q}`, thing, thing, person)},
		{"owner.updated", fmt.Sprintf(`{"id":"own-%d","name":"team %d","contact":%q}`, thing%3, thing%3, person)},
		{"secret.rotated", fmt.Sprintf(`{"name":"db-%d","sync":{"id":"job-%d","value_digest":"digest-%d"}}`, thing, thing, thing)},
		{"test.lease", fmt.Sprintf(`{"id":"lease-%d","sealed_credential":"c2VhbGVkLSVk%d","by":%q}`, thing, i, person)},
		{"audit.feed.batch_queued", fmt.Sprintf(`{"feed":"f-%d"}`, thing)},
		{compareProtected, fmt.Sprintf(`{"email":%q,"note":"cert-%d fp-%d note"}`, person, thing, thing)},
		{compareProtected, fmt.Sprintf(`{"email":%q,"note":"svc-%d"}`, person, thing)},
	}
	kind := kinds[r.IntN(len(kinds))]
	e := events.Event{Type: kind.typ, TenantID: tenant, Data: []byte(kind.data),
		// Times mostly grow, with some that step back.
		Time: compareBase.Add(time.Duration(i)*time.Minute - time.Duration(r.IntN(3))*time.Hour*time.Duration(r.IntN(2)))}
	if r.IntN(3) > 0 {
		e.Actor = &events.Actor{Subject: comparePeople[r.IntN(len(comparePeople))], Roles: []string{"admin"}}
	}
	return e
}

func appendCompare(t testing.TB, log *events.Log, r *rand.Rand, from, to int) {
	t.Helper()
	for i := from; i < to; i++ {
		tenant := []string{compareA, compareA, compareA, compareB, compareC}[r.IntN(5)]
		if _, err := log.Append(context.Background(), compareEvent(r, tenant, i)); err != nil {
			t.Fatal(err)
		}
	}
}

// compareQuery draws each field of a query with some chance.
func compareQuery(r *rand.Rand, tenant string, count int) Query {
	q := Query{TenantID: tenant}
	p := func(n int) bool { return r.IntN(n) == 0 }
	pick := func(values ...string) string { return values[r.IntN(len(values))] }
	if p(7) {
		q.Tool = pick("certificates", "workloads_machines", "operations", "secrets", "discover", "nope")
	}
	if p(5) {
		q.Types = []string{pick("identity.created", "certificate.recorded", compareProtected, "test.lease", "absent.type")}
		if p(2) {
			q.Types = append(q.Types, "secret.rotated")
		}
	}
	if p(8) {
		q.ExcludeTypePrefixes = []string{pick("audit.feed.", "identity.", " ")}
	}
	if p(20) {
		q.FeatureID, q.Action = pick("F6", "F9", "F1"), pick("", "revoke", "issue")
	}
	if p(5) {
		q.Since = compareBase.Add(time.Duration(r.IntN(count+1)) * time.Minute)
	}
	if p(5) {
		q.Until = compareBase.Add(time.Duration(r.IntN(count+1)) * time.Minute)
	}
	if p(5) {
		q.AsOfSequence = uint64(1 + r.IntN(count)) // #nosec G115 -- small counts of a test (CWE-190)
	}
	if p(6) {
		q.AfterSequence = uint64(r.IntN(count)) // #nosec G115 -- small counts of a test (CWE-190)
	}
	if p(6) {
		q.Contains = pick("cert-3", "ADA@example", "admin", "svc-1", "sealed", "digest-", "erased", "zzz", "lease")
	}
	if p(10) {
		q.ContainsAny = []string{pick("fp-1", "cert-2"), pick("id-4", "bo@")}
	}
	if p(15) {
		q.AnyEventIDs = map[string]struct{}{"no-such-event": {}}
	}
	if p(12) {
		q.About = NewAbout("svc-2", "name", "svc-2", []string{"id-2", "cert-2"}, nil)
		q.About.FollowOwners([]string{"own-2"})
	}
	if p(4) {
		q.FullChainHashes = true
	}
	if p(15) {
		q.ChainFrom = strings.Repeat("ab", 32)
	}
	if !p(3) {
		q.Limit = []int{1, 2, 6, 50, 1000}[r.IntN(5)]
		q.Latest = p(2)
	}
	if p(12) {
		q.MaxRecords = []int{1, 10, 100}[r.IntN(3)]
	}
	if p(10) {
		q.MaxBytes = []int{300, 2000, 9000, 40000}[r.IntN(4)]
	}
	return q
}

func compareAnswer(records []Record, seed string, prefix ArchivedPrefix, views []ReadableEvent, err error) string {
	message := ""
	if err != nil {
		message = err.Error()
	}
	stream := make([]uint64, len(records))
	for i := range records {
		stream[i] = records[i].StreamSequence
	}
	wire, marshalErr := json.Marshal([]any{records, records == nil, stream, seed, prefix, views, message})
	if marshalErr != nil {
		return marshalErr.Error()
	}
	return string(wire)
}

// assertSameAnswer asks both ways and reports how the answer ended.
func assertSameAnswer(t testing.TB, s *Service, q Query, label string) string {
	t.Helper()
	ctx := context.Background()
	for _, readable := range []bool{false, true} {
		var want, got map[uint64]ReadableEvent
		if readable {
			want, got = map[uint64]ReadableEvent{}, map[uint64]ReadableEvent{}
		}
		list := func(records []Record, views map[uint64]ReadableEvent) []ReadableEvent {
			var out []ReadableEvent
			for _, record := range records {
				if view, ok := views[record.Sequence]; ok {
					out = append(out, view)
				}
			}
			return out
		}
		records, seed, prefix, err := s.referenceSearch(ctx, q, want)
		wantWire := compareAnswer(records, seed, prefix, list(records, want), err)
		records, seed, prefix, err = s.searchWithCapturedViews(ctx, q, got)
		if gotWire := compareAnswer(records, seed, prefix, list(records, got), err); gotWire != wantWire {
			wire, _ := json.Marshal(q)
			t.Fatalf("%s: query %s full=%v any=%v about=%v max=%d/%d readable=%v\nwant %s\ngot  %s", label, wire,
				q.FullChainHashes, q.ContainsAny, q.About != nil, q.MaxRecords, q.MaxBytes, readable, wantWire, gotWire)
		}
		if readable {
			return wantWire[strings.LastIndex(wantWire, ",")+1:]
		}
	}
	return ""
}

func compareRound(t *testing.T, s *Service, r *rand.Rand, count, questions int, label string) {
	t.Helper()
	outcomes := map[string]int{}
	for _, tenant := range []string{compareA, compareB, compareC, "d4444444-4444-4444-8444-444444444444"} {
		assertSameAnswer(t, s, Query{TenantID: tenant}, label+" everything")
		assertSameAnswer(t, s, Query{TenantID: tenant, Limit: 6, Latest: true}, label+" newest")
		want, wantErr := s.referenceChainHead(context.Background(), tenant)
		got, gotErr := s.ChainHead(context.Background(), tenant)
		if fmt.Sprint(wantErr) != fmt.Sprint(gotErr) || want.Sequence != got.Sequence || want.Head != got.Head || want.Type != got.Type || !want.Time.Equal(got.Time) {
			t.Fatalf("%s: chain head %+v %v, want %+v %v", label, got, gotErr, want, wantErr)
		}
	}
	for range questions {
		tenant := []string{compareA, compareA, compareB, compareC}[r.IntN(4)]
		outcomes[assertSameAnswer(t, s, compareQuery(r, tenant, count*3/5), label)]++
	}
	t.Logf("%s: %d questions, outcomes %d kinds %v", label, questions, len(outcomes), outcomes)
}

func TestRememberedSearchAnswersAsTheWholeHistoryReadDoes(t *testing.T) {
	log, w := openCompare(t)
	r := rand.New(rand.NewPCG(7, 11)) // #nosec G404 -- a repeatable test history
	s := NewService(log, nil, WithCheckpoints(w), WithPrivacyErasures(w))
	assertSameAnswer(t, s, Query{}, "no tenant")
	// TRSTCTL_AUDIT_COMPARE=5 compares a five times larger history with five
	// times the questions.
	scale, _ := strconv.Atoi(os.Getenv("TRSTCTL_AUDIT_COMPARE"))
	scale = max(scale, 1)
	count := 240 * scale
	appendCompare(t, log, r, 0, count)
	compareRound(t, s, r, count, 90*scale, "first")

	appendCompare(t, log, r, count, count+60)
	compareRound(t, s, r, count+60, 30*scale, "after appends")

	// Entries that arrive while questions run.
	done := make(chan struct{})
	go func() {
		defer close(done)
		appendCompare(t, log, rand.New(rand.NewPCG(1, 2)), count+60, count+90) // #nosec G404 -- repeatable test data, not a security decision (CWE-338)
	}()
	for range 12 * scale {
		q := compareQuery(r, compareA, count*3/5)
		q.AsOfSequence = uint64(1 + r.IntN(count/2)) // #nosec G115 -- small counts of a test (CWE-190)
		q.Tool = ""
		assertSameAnswer(t, s, q, "during appends")
		if _, err := s.Search(context.Background(), Query{TenantID: compareA, Limit: 3, Latest: true}); err != nil {
			t.Fatal(err)
		}
	}
	<-done

	// A person is erased, then another.
	for _, person := range comparePeople[:2] {
		w.mu.Lock()
		if w.refs[compareA] == nil {
			w.refs[compareA] = map[string]struct{}{}
		}
		w.refs[compareA][privacy.SubjectRef(compareA, person)] = struct{}{}
		w.mu.Unlock()
		compareRound(t, s, r, count+90, 16*scale, "erased "+person)
		records, err := s.Search(context.Background(), Query{TenantID: compareA, Types: []string{"identity.revoked"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if strings.Contains(string(record.Data), person) {
				t.Fatalf("erased subject still in %s", record.Data)
			}
		}
	}

	// A prefix is archived, and later a longer one.
	for _, at := range []int{20, 50} {
		records, _, _, err := s.referenceSearch(context.Background(), Query{TenantID: compareA}, nil)
		if err != nil {
			t.Fatal(err)
		}
		base := 0
		if cp, ok := w.checkpoints[compareA]; ok {
			base = cp.RecordCount
		}
		last := records[at-1]
		w.mu.Lock()
		w.checkpoints[compareA] = Checkpoint{TenantID: compareA, BoundarySeq: last.StreamSequence, BoundaryHash: last.Hash, RecordCount: base + at}
		w.mu.Unlock()
		compareRound(t, s, r, count+90, 16*scale, fmt.Sprintf("archived %d", base+at))
	}

	// A key is destroyed: its events show as erased.
	w.mu.Lock()
	w.destroyed[w.protect[compareC]] = true
	w.protect[compareC] = ""
	w.mu.Unlock()
	compareRound(t, s, r, count+90, 24*scale, "destroyed key")

	// The custodian goes away and comes back.
	w.mu.Lock()
	w.unavailable = true
	w.mu.Unlock()
	assertSameAnswer(t, s, Query{TenantID: compareA, Limit: 1, Latest: true}, "no custodian")
	if _, err := s.Search(context.Background(), Query{TenantID: compareA, Limit: 1, Latest: true}); !errors.Is(err, eventprotect.ErrKey) {
		t.Fatalf("a missing custodian must fail closed: %v", err)
	}
	w.mu.Lock()
	w.unavailable = false
	w.mu.Unlock()

	// An anchor taken before sealed values were withheld keeps what it covers
	// in its recorded form; a later one does not extend that.
	through := 12
	for _, id := range []string{"audit-anchor-old", AnchorEventIDPrefix + "new"} {
		if _, err := log.Append(context.Background(), events.Event{ID: id, Type: anchoredEventType, TenantID: compareB,
			Data: []byte(fmt.Sprintf(`{"through_sequence":%d}`, through))}); err != nil {
			t.Fatal(err)
		}
		compareRound(t, s, r, count+90, 8*scale, "anchored "+id)
		through = 30
	}
	leases, err := s.Search(context.Background(), Query{TenantID: compareB, Types: []string{"test.lease"}})
	if err != nil || len(leases) == 0 {
		t.Fatal(err)
	}
	for _, lease := range leases {
		if sealed := strings.Contains(string(lease.Data), `"sealed_credential":"sealed"`); sealed != (lease.Sequence > 12) {
			t.Fatalf("record %d: %s", lease.Sequence, lease.Data)
		}
	}

	// Another generation: entries leave the source.
	all, err := s.Search(context.Background(), Query{TenantID: compareA})
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{3, len(all) / 2} {
		if err := log.Delete(context.Background(), all[i].StreamSequence); err != nil {
			t.Fatal(err)
		}
		compareRound(t, s, r, count+90, 12*scale, fmt.Sprintf("removed %d", i))
	}

	// A new service, as after a restart, and one with no archived prefix.
	compareRound(t, NewService(log, nil, WithCheckpoints(w), WithPrivacyErasures(w)), r, count+90, 10*scale, "restart")
	compareRound(t, NewService(log, nil), r, count+90, 10*scale, "no options")
	// Both kinds of history hold memory only of positions, times, types and hashes.
	for _, field := range reflect.VisibleFields(reflect.TypeOf(rememberedEntry{})) {
		if kind := field.Type.Kind(); kind == reflect.String || kind == reflect.Slice || kind == reflect.Pointer {
			t.Fatalf("remembered entry holds %s", field.Name)
		}
	}
	t.Logf("key borrows %d, longest hold %s", w.borrows, w.held)
}

func TestRememberedSearchEndsWhenTheCallerGoesAway(t *testing.T) {
	log, w := openCompare(t)
	appendCompare(t, log, rand.New(rand.NewPCG(3, 4)), 0, 60) // #nosec G404 -- repeatable test data, not a security decision (CWE-338)
	s := NewService(log, nil, WithPrivacyErasures(w))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Search(ctx, Query{TenantID: compareA, Contains: "svc"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled question: %v", err)
	}
	assertSameAnswer(t, s, Query{TenantID: compareA, Contains: "svc"}, "after a canceled question")
}
