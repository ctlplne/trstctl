// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

func TestProcessFDNamesBoundedAndExact(t *testing.T) {
	var batches [][]string
	for start := 0; start < 260; start += processFDBatchSize {
		var names []string
		for n := start; n < start+processFDBatchSize && n < 260; n++ {
			names = append(names, strconv.Itoa(n))
		}
		batches = append(batches, names)
	}
	calls := 0
	count, err := countProcessFDNames(t.Context(), 129, func(size int) ([]string, error) {
		if size != 128 {
			t.Fatalf("batch size = %d", size)
		}
		names := batches[calls]
		calls++
		if calls == len(batches) {
			return names, io.EOF
		}
		return names, nil
	})
	if err != nil || count != 259 || calls != 3 {
		t.Fatalf("count=%d calls=%d err=%v; want exact observer exclusion across batches", count, calls, err)
	}
}

func TestProcessFDNamesRejectIncompleteAndCanceledReads(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		err   error
	}{
		{"missing_observer", []string{"0", "1"}, io.EOF},
		{"invalid_name", []string{"0", "7", "target"}, io.EOF},
		{"noncanonical_name", []string{"0", "7", "01"}, io.EOF},
		{"read_error", []string{"0", "7"}, os.ErrPermission},
		{"oversized_batch", make([]string, 129), io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count, err := countProcessFDNames(t.Context(), 7, func(int) ([]string, error) { return tc.names, tc.err })
			if count != 0 || err == nil {
				t.Fatalf("incomplete scan returned count=%d err=%v", count, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	called := false
	cancel()
	if count, err := countProcessFDNames(ctx, 7, func(int) ([]string, error) {
		called = true
		return nil, io.EOF
	}); count != 0 || !errors.Is(err, context.Canceled) || called {
		t.Fatalf("canceled scan count=%d err=%v called=%t", count, err, called)
	}
	ctx, cancel = context.WithCancel(t.Context())
	count, err := countProcessFDNames(ctx, 7, func(int) ([]string, error) {
		cancel()
		return []string{"0", "7"}, io.EOF
	})
	if count != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation during last batch count=%d err=%v", count, err)
	}
}

func TestProcessFDSamplingDeadlineAndHealthIsolation(t *testing.T) {
	long, cancelLong := context.WithTimeout(t.Context(), time.Hour)
	defer cancelLong()
	bounded, cancel := processFDContext(long)
	defer cancel()
	deadline, ok := bounded.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second {
		t.Fatalf("sampling deadline = %v present=%t", deadline, ok)
	}
	short, cancelShort := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancelShort()
	clipped, cancelClipped := processFDContext(short)
	defer cancelClipped()
	want, _ := short.Deadline()
	if got, _ := clipped.Deadline(); got != want {
		t.Fatalf("short deadline changed: %v to %v", want, got)
	}
	server := NewServer()
	server.processFDMu.Lock()
	defer server.processFDMu.Unlock()
	for _, include := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		resp, err := server.Health(ctx, &signerpb.HealthRequest{IncludeProcessFds: include})
		cancel()
		if err != nil || resp.GetStatus() != signerpb.HealthResponse_STATUS_SERVING || resp.GetProcessFds() != nil {
			t.Fatalf("contended Health include=%t response=%v err=%v", include, resp, err)
		}
	}
}

type processFDReply struct {
	signerpb.SignerServiceClient
	response *signerpb.HealthResponse
	err      error
	request  *signerpb.HealthRequest
}

func (s *processFDReply) Health(_ context.Context, req *signerpb.HealthRequest, _ ...grpc.CallOption) (*signerpb.HealthResponse, error) {
	s.request = req
	return s.response, s.err
}

func TestProcessFDClientFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sample *signerpb.ProcessFDObservation
		status signerpb.HealthResponse_Status
		err    error
		valid  bool
	}{
		{"old_or_unavailable", nil, signerpb.HealthResponse_STATUS_SERVING, nil, false},
		{"zero", &signerpb.ProcessFDObservation{Pid: 1}, signerpb.HealthResponse_STATUS_SERVING, nil, false},
		{"no_pid", &signerpb.ProcessFDObservation{OpenFds: 3}, signerpb.HealthResponse_STATUS_SERVING, nil, false},
		{"negative_pid", &signerpb.ProcessFDObservation{Pid: -1, OpenFds: 3}, signerpb.HealthResponse_STATUS_SERVING, nil, false},
		{"overflow_count", &signerpb.ProcessFDObservation{Pid: 1, OpenFds: math.MaxUint64}, signerpb.HealthResponse_STATUS_SERVING, nil, false},
		{"draining", &signerpb.ProcessFDObservation{Pid: 1, OpenFds: 3}, signerpb.HealthResponse_STATUS_DRAINING, nil, false},
		{"rpc_error", nil, signerpb.HealthResponse_STATUS_SERVING, context.DeadlineExceeded, false},
		{"valid", &signerpb.ProcessFDObservation{Pid: 123, OpenFds: 35}, signerpb.HealthResponse_STATUS_SERVING, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &processFDReply{response: &signerpb.HealthResponse{Status: tc.status, ProcessFds: tc.sample}, err: tc.err}
			client := &Client{svc: stub}
			got, err := client.ProcessFDCount(t.Context())
			if !stub.request.GetIncludeProcessFds() || (err == nil) != tc.valid {
				t.Fatalf("request=%v got=%v err=%v valid=%t", stub.request, got, err, tc.valid)
			}
			if tc.valid && (got.PID != 123 || got.OpenFDs != 35) {
				t.Fatalf("observation changed: %+v", got)
			}
			if !tc.valid && got != (ProcessFDObservation{}) {
				t.Fatalf("failed observation retained numeric values: %+v", got)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := &Client{svc: &processFDReply{response: &signerpb.HealthResponse{
		Status: signerpb.HealthResponse_STATUS_SERVING, ProcessFds: &signerpb.ProcessFDObservation{Pid: 1, OpenFds: 3},
	}}}
	if sample, err := client.ProcessFDCount(ctx); err == nil || sample != (ProcessFDObservation{}) {
		t.Fatalf("canceled valid reply: sample=%v err=%v", sample, err)
	}
}

func TestProcessFDHealthOverUDS(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sfds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := filepath.Join(dir, "s.sock")
	served := make(chan error, 1)
	go func() {
		served <- ServeServerWithOptions(ctx, socket, NewServer(), ServeOptions{AllowInsecureDevNonLinux: runtime.GOOS != "linux"})
	}()
	client, err := DialReady(ctx, socket, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	ordinary, err := client.svc.Health(ctx, &signerpb.HealthRequest{})
	if err != nil || ordinary.GetStatus() != signerpb.HealthResponse_STATUS_SERVING || ordinary.GetProcessFds() != nil {
		t.Fatalf("ordinary Health = %v err=%v", ordinary, err)
	}
	sample, err := client.ProcessFDCount(ctx)
	if runtime.GOOS == "linux" {
		if err != nil || sample.PID != os.Getpid() || sample.OpenFDs <= 0 {
			t.Fatalf("UDS sample=%v err=%v", sample, err)
		}
	} else if err == nil || sample != (ProcessFDObservation{}) {
		t.Fatalf("unsupported host invented a count: sample=%v err=%v", sample, err)
	}
	if !client.Healthy(ctx) {
		t.Fatal("metric absence changed ordinary Health")
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UDS server did not stop")
	}
}
