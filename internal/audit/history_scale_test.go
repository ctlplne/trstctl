// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/eventauth"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
)

// The measurement of the questions people ask of the change history. It runs
// small in every test run. TRSTCTL_AUDIT_SCALE=100000 builds the full history
// (that many protected entries of one tenant among twice as many of others), and
// TRSTCTL_AUDIT_SCALE_BEFORE=1 also times the newest entries the way that reads
// everything, which takes minutes at that size.

const scaleOther = "audit.compare.scale_other"

func init() {
	if err := events.RegisterPrivacyEventPolicy(scaleOther, 1, events.PrivacyEventPolicy{
		Rules:        []events.PrivacyFieldRule{{Path: "/email", Mode: events.PrivacyFieldIdentityExact}, {Path: "/note", Mode: events.PrivacyFieldFreeTextClear}},
		PayloadShape: events.PrivacyPayloadShapeOf[compareSealedPayload]()}); err != nil {
		panic(err)
	}
}

type scaleCustody struct{ ref eventprotect.KeyRef }

func (s scaleCustody) WithKeyLock(ctx context.Context, _ eventprotect.KeyRef, visit func(context.Context) error) error {
	return visit(ctx)
}
func (s scaleCustody) WithTenantEventProtection(ctx context.Context, _ string, visit func(context.Context) error) error {
	return visit(ctx)
}
func (s scaleCustody) EventProtectionFor(_ context.Context, e events.Event) (events.EventProtectionDecision, error) {
	if e.TenantID != s.ref.TenantID {
		return events.EventProtectionDecision{Mode: events.EventProtectionLegacy}, nil
	}
	return events.EventProtectionDecision{Mode: events.EventProtectionSensitive, Ref: s.ref}, nil
}
func (s scaleCustody) AuthorizeDestruction(context.Context, eventprotect.DestructionRequest) error {
	return errors.New("not destroyed here")
}

func openScale(t *testing.T) *events.Log {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	signer, err := jose.GenerateRSASigningKey("audit-scale")
	if err != nil {
		t.Fatal(err)
	}
	custody := scaleCustody{ref: eventprotect.KeyRef{TenantID: compareA, ID: "0a000000-0000-4000-8000-00000000000a"}}
	keys, err := eventprotect.NewFileAuthority(eventprotect.FileAuthorityConfig{Directory: filepath.Join(base, "keys"),
		BackupRoots: []string{filepath.Join(base, "events")}, Locker: custody, EvidenceKey: signer, DestructionAuthority: custody})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	if err := keys.Provision(ctx, custody.ref); err != nil {
		t.Fatal(err)
	}
	authKey := filepath.Join(base, "auth", "event.key")
	if err := os.MkdirAll(filepath.Dir(authKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := eventauth.Provision(authKey); err != nil {
		t.Fatal(err)
	}
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(base, "events"), EventAuthKeyFile: authKey},
		events.WithEventProtection(events.EventProtection{Admission: custody, Keys: keys}),
		events.WithAppendAdmission(func(ctx context.Context, _ events.Event, publish func(context.Context) (events.Event, error)) (events.Event, error) {
			return publish(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func scaleEvent(i, size int) events.Event {
	// A year of history, one certificate in every thousand entries.
	at := compareBase.Add(time.Duration(i) * (365 * 24 * time.Hour) / time.Duration(3*size))
	data, _ := json.Marshal(compareSealedPayload{Email: fmt.Sprintf("person-%d@example.invalid", i%97),
		Note: fmt.Sprintf("certificate fp-%04d-end renewed by rule %d for service svc-%d in the payments estate", i%1000, i%13, i%251)})
	e := events.Event{Type: compareProtected, TenantID: compareA, Time: at, Data: data, Actor: &events.Actor{Subject: "operator-7", Roles: []string{"admin"}}}
	switch {
	case i%3 != 0:
		e.TenantID = []string{compareB, compareC}[i%3-1]
		e.Type = "certificate.recorded"
	case i%30 == 0:
		e.Type = scaleOther
	}
	return e
}

func fillScale(t *testing.T, log *events.Log, size int) {
	t.Helper()
	var next atomic.Int64
	var wait sync.WaitGroup
	for range 16 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= 3*size {
					return
				}
				if _, err := log.Append(context.Background(), scaleEvent(i, size)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wait.Wait()
	// The background indexers of a running server keep the event-ID index and the
	// tenant index at the head, and both outlive a restart.
	for {
		_, _, err := log.EventByID(context.Background(), "no such event")
		if err == nil {
			break
		}
		if !errors.Is(err, events.ErrEventIDIndexBehind) {
			t.Fatal(err)
		}
	}
	head, err := log.LastSequence(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for {
		_, err := log.OpenTenantView(context.Background(), compareA, head)
		if err == nil {
			return
		}
		if !errors.Is(err, events.ErrTenantIndexBehind) {
			t.Fatal(err)
		}
	}
}

// writeLatency appends protected events for a while and returns the median and
// the 95th percentile of one append.
func writeLatency(t *testing.T, log *events.Log, size, count int) (time.Duration, time.Duration) {
	t.Helper()
	took := make([]time.Duration, 0, count)
	for i := range count {
		e := scaleEvent(i*3, size)
		e.Time = time.Time{}
		e.TenantID, e.Type = compareA, compareProtected
		start := time.Now()
		if _, err := log.Append(context.Background(), e); err != nil {
			t.Error(err)
			return 0, 0
		}
		took = append(took, time.Since(start))
		time.Sleep(5 * time.Millisecond)
	}
	slices.Sort(took)
	return took[len(took)/2], took[len(took)*95/100]
}

func TestHistoryQuestionsAtScale(t *testing.T) {
	size, _ := strconv.Atoi(os.Getenv("TRSTCTL_AUDIT_SCALE"))
	if size <= 0 {
		size = 200
	}
	log := openScale(t)
	start := time.Now()
	fillScale(t, log, size)
	t.Logf("history of %d entries (%d of the asked tenant) written in %s", 3*size, size, time.Since(start))

	ctx := context.Background()
	week := compareBase.Add(100 * 24 * time.Hour)
	questions := []struct {
		name string
		q    Query
	}{
		{"newest 6", Query{TenantID: compareA, Limit: 6, Latest: true}},
		{"newest 50", Query{TenantID: compareA, Limit: 50, Latest: true}},
		{"newest 50 of one type", Query{TenantID: compareA, Types: []string{scaleOther}, Limit: 50, Latest: true}},
		{"one week", Query{TenantID: compareA, Since: week, Until: week.Add(7 * 24 * time.Hour), Limit: 10000}},
		{"one certificate", Query{TenantID: compareA, Contains: "fp-0123-end", Limit: 50, Latest: true}},
		{"free text over everything", Query{TenantID: compareA, Contains: "no such words", Limit: 50, Latest: true}},
	}
	ask := func(s *Service, q Query) time.Duration {
		q.MaxRecords, q.MaxBytes = MaxServedAuditRecords, MaxServedAuditBytes
		start := time.Now()
		if _, err := s.SearchReadableView(ctx, q); err != nil && !errors.Is(err, ErrAuditResultTooLarge) {
			t.Error(err)
		}
		return time.Since(start)
	}
	service := NewService(log, nil)
	t.Logf("first question after a restart: %s", ask(service, questions[0].q))
	for _, slot := range service.history.slots {
		t.Logf("remembered: %d entries of %d bytes, capacity for %d",
			len(slot.history.entries), unsafe.Sizeof(rememberedEntry{}), cap(slot.history.entries))
	}
	for _, question := range questions {
		times := []time.Duration{ask(service, question.q), ask(service, question.q), ask(service, question.q)}
		slices.Sort(times)
		t.Logf("%-28s %s (best %s, worst %s)", question.name, times[1], times[0], times[2])
	}

	if os.Getenv("TRSTCTL_AUDIT_SCALE_BEFORE") == "1" || size <= 1000 {
		start := time.Now()
		q := questions[0].q
		if _, _, _, err := service.referenceSearch(ctx, q, map[uint64]ReadableEvent{}); err != nil {
			t.Fatal(err)
		}
		t.Logf("before (reads everything), newest 6: %s", time.Since(start))
	}

	writes := 200
	if size <= 1000 {
		writes = 20
	}
	quietMedian, quietTail := writeLatency(t, log, size, writes)
	stop := make(chan struct{})
	var wait sync.WaitGroup
	var asked atomic.Int64
	for n := range 10 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for i := n; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				ask(service, questions[i%len(questions)].q)
				asked.Add(1)
			}
		}()
	}
	start = time.Now()
	busyMedian, busyTail := writeLatency(t, log, size, writes)
	busy := time.Since(start)
	close(stop)
	wait.Wait()
	t.Logf("protected append: median %s p95 %s quiet; median %s p95 %s with ten questions at once (%d answered, writes took %s)",
		quietMedian, quietTail, busyMedian, busyTail, asked.Load(), busy)
}
