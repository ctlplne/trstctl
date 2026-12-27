// SPDX-License-Identifier: BUSL-1.1

package server

// The archive hold tests need completed reports in an archive; these are the
// fixtures that make them.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type a206Retention struct {
	h        *servedHarness
	runs     []store.ComplianceReportRun
	archive  string
	writer   string
	auditor  string
	schedule []string
	due      time.Time
}

func newA206Retention(t *testing.T, objects objectstore.Store, count int) *a206Retention {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	signer := evidencePackReportSigner{&reportWorkerSigner{key: key}}
	r := &a206Retention{archive: filepath.Join(t.TempDir(), "archive"), due: time.Now().UTC().Add(-time.Hour)}
	if err := os.Mkdir(r.archive, 0o700); err != nil {
		t.Fatal(err)
	}
	r.h = newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		if objects != nil {
			d.ArchiveObjectStore = objects
		} else {
			d.AuditArchiveDir = r.archive
		}
		d.APIOptions = append(d.APIOptions, api.WithComplianceEvidence(signer))
	})
	ctx := t.Context()
	for i := 0; i < count; i++ {
		scheduleID := fmt.Sprintf("a2060000-0000-4000-8000-%012x", 0xd00+i)
		r.schedule = append(r.schedule, scheduleID)
		r.upsertSchedule(t, scheduleID, i, true)
	}
	for _, scheduleID := range r.schedule {
		schedule, err := r.h.store.GetComplianceReportSchedule(ctx, r.h.tenant, scheduleID)
		if err != nil {
			t.Fatal(err)
		}
		produceScheduledReport(t, r.h.srv, schedule)
	}
	for _, scheduleID := range r.schedule {
		run, err := r.h.store.GetComplianceReportRunByDue(ctx, r.h.tenant, scheduleID, r.due)
		if err != nil || run.Status != "completed" {
			t.Fatalf("evidence-pack run = %+v, %v", run, err)
		}
		r.runs = append(r.runs, run)
	}
	r.writer = seedScopedToken(t, r.h.store, r.h.tenant, "audit:write")
	r.auditor = seedScopedToken(t, r.h.store, r.h.tenant, "audit:read")
	return r
}

func (r *a206Retention) upsertSchedule(t *testing.T, scheduleID string, i int, enabled bool) {
	t.Helper()
	ctx := t.Context()
	seed, err := r.h.log.Append(ctx, events.Event{
		TenantID: r.h.tenant, Type: projections.EventComplianceReportScheduleUpserted,
		Time: r.due.Add(-7 * 24 * time.Hour), SchemaVersion: 1,
		Data: []byte(fmt.Sprintf(`{"id":%q,"framework":"soc2","name":"retention pack %d","report_type":"framework_evidence_pack","interval_seconds":604800,"enabled":%t,"delivery":"audit_export"}`,
			scheduleID, i, enabled)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(r.h.store).Apply(ctx, seed); err != nil {
		t.Fatal(err)
	}
}

func (r *a206Retention) drain(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := r.h.srv.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
}

func (r *a206Retention) hold(t *testing.T, id, reason string) (int, []byte) {
	t.Helper()
	return secretsReq(t, r.h, http.MethodPost, "/api/v1/compliance/report-runs/"+id+"/legal-hold", r.writer, map[string]string{"reason": reason})
}

func (r *a206Retention) release(t *testing.T, id string) (int, []byte) {
	t.Helper()
	return secretsReq(t, r.h, http.MethodDelete, "/api/v1/compliance/report-runs/"+id+"/legal-hold", r.writer, nil)
}

type lockingObjectStore struct {
	objectstore.Store
	mu    sync.Mutex
	until map[string]time.Time
	holds map[string]bool
	// configured reports the deployment writing under Object Lock; ignore
	// acknowledges a legal hold change without applying it; noLock answers
	// as a bucket without Object Lock.
	configured, ignore, noLock bool
}

func (s *lockingObjectStore) SetLegalHold(ctx context.Context, name string, on bool) error {
	if _, err := s.Head(ctx, name); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.noLock:
		return objectstore.ErrNoObjectLock
	case s.ignore:
		return nil
	}
	s.holds[name] = on
	return nil
}

func (s *lockingObjectStore) LockConfigured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configured
}

func (s *lockingObjectStore) held(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.holds[name]
}

func (s *lockingObjectStore) Lock(ctx context.Context, name string) (objectstore.LockState, error) {
	if _, err := s.Head(ctx, name); err != nil {
		return objectstore.LockState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := objectstore.LockState{LegalHold: s.holds[name]}
	if until, ok := s.until[name]; ok {
		state.Mode, state.RetainUntil = "COMPLIANCE", &until
	}
	return state, nil
}

func (s *lockingObjectStore) set(name string, until *time.Time, hold bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if until != nil {
		s.until[name] = *until
	} else {
		delete(s.until, name)
	}
	s.holds[name] = hold
}
