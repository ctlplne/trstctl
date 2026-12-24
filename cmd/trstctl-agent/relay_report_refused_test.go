// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"trstctl.com/trstctl/internal/agent/reportstate"
	"trstctl.com/trstctl/internal/agent/transport"
)

// A control plane that keeps refusing the same report must not end all work:
// after a bounded time the agent sets the report aside, intact, and claims again.
func TestAgentSetsAsideAReportThatTheControlPlaneKeepsRefusing(t *testing.T) {
	var claims atomic.Int32
	ch := newReceiptRetryChannel(t, func(context.Context, *transport.ReportJobResultRequest) (*transport.ReportJobResultResponse, error) {
		return nil, status.Error(codes.Internal, "ingest signed agent result: no rows in result set")
	}, func(s *receiptRetryChannelServer) {
		s.claim = func(context.Context, *transport.ClaimJobsRequest) (*transport.ClaimJobsResponse, error) {
			claims.Add(1)
			return &transport.ClaimJobsResponse{}, nil
		}
	})
	dir := t.TempDir()
	pending, err := reportstate.Open(dir, "refused-identity")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pending.Close() })
	var notice atomic.Pointer[transport.ReportSetAside]
	ch.pending, ch.setAside = pending, &notice
	clock := time.Now()
	ch.now = func() time.Time { return clock }
	if _, err := ch.ReportJobResult(t.Context(), 41, 2, transport.JobOutcomeExecuted, "owned result", ""); err == nil {
		t.Fatal("the refused report was accepted")
	}
	if _, err := ch.ClaimJobs(t.Context(), []string{"endpoint.contain"}, 1, 60); err == nil || claims.Load() != 0 {
		t.Fatalf("claimed work while a report was still fresh and refused: %v", err)
	}
	clock = clock.Add(reportRefusalLimit + time.Minute)
	if _, err := ch.ClaimJobs(t.Context(), []string{"endpoint.contain"}, 1, 60); err != nil || claims.Load() != 1 {
		t.Fatalf("the agent did not go on after the limit: %v, claims=%d", err, claims.Load())
	}
	got := notice.Load()
	if got == nil || got.JobID != 41 || got.Attempt != 2 || !strings.HasPrefix(got.File, "set-aside-") {
		t.Fatalf("heartbeat notice = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, got.File)); err != nil {
		t.Fatalf("the set-aside report is not kept: %v", err)
	}
	if value, err := pending.Pending(); err != nil || value != nil {
		t.Fatalf("the report is still pending: %v %v", value, err)
	}
}

// The flag works for such a report too, once the control plane has refused it.
func TestSetAsideFlagTakesAReportTheControlPlaneRefused(t *testing.T) {
	dir := t.TempDir()
	binding := strings.Repeat("c", 64)
	store, err := reportstate.Open(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	value := reportstate.Observation{JobID: 7, Attempt: 1, Outcome: transport.JobOutcomeExecuted, Detail: []byte("owned result")}
	if err := store.Put(value); err != nil {
		t.Fatal(err)
	}
	if moved, err := reportstate.SetAsideUnopenable(dir, binding); err == nil && moved != "" {
		t.Fatalf("set aside a report that nobody refused: %q", moved)
	}
	// SetAsideUnopenable needs the lock that the open store holds.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if moved, err := reportstate.SetAsideUnopenable(dir, binding); err != nil || moved != "" {
		t.Fatalf("a report that opens and was not refused moved: %q %v", moved, err)
	}
	store, err = reportstate.Open(dir, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.NoteRefused(value, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	moved, err := reportstate.SetAsideUnopenable(dir, binding)
	if err != nil || moved == "" {
		t.Fatalf("the flag did not set the refused report aside: %q %v", moved, err)
	}
}
