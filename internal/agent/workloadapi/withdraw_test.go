// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package workloadapi_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/workloadapi"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

type withdrawableUpstream struct {
	countingUpstream
	refuse atomic.Bool
}

func (w *withdrawableUpstream) FetchWorkloadSVID(ctx context.Context, pub []byte, selectors, audience []string) (*workloadapi.SVIDSet, error) {
	if w.refuse.Load() {
		return nil, status.Error(codes.PermissionDenied, "held")
	}
	return w.countingUpstream.FetchWorkloadSVID(ctx, pub, selectors, audience)
}

// When the control plane takes an entry away, the host stops serving it at
// once: the open stream ends and no cached certificate is handed out again.
func TestWithdrawnEntryEndsStreamsAndForgetsTheKey(t *testing.T) {
	up := &withdrawableUpstream{countingUpstream: countingUpstream{life: time.Hour, t: t}}
	srv := workloadapi.New(up, nil)
	socket := shortSocketPath(t)
	serveCtx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(serveCtx, socket) }()
	defer func() { stop(); <-done }()
	conn, err := grpc.NewClient("unix:"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	client := workloadpb.NewSpiffeWorkloadAPIClient(conn)
	open := func() workloadpb.SpiffeWorkloadAPI_FetchX509SVIDClient {
		stream, err := client.FetchX509SVID(workloadCtx(t), &workloadpb.X509SVIDRequest{}, grpc.WaitForReady(true))
		if err != nil {
			t.Fatal(err)
		}
		return stream
	}
	srv.ApplyEntries("one", map[string]string{"spiffe://example.org/w": "terms-1"})
	stream := open()
	recvWithin(t, stream, 5*time.Second)

	// A change of terms renews on the same stream.
	srv.ApplyEntries("two", map[string]string{"spiffe://example.org/w": "terms-2"})
	recvWithin(t, stream, 5*time.Second)
	if up.count() != 2 {
		t.Fatalf("control plane calls = %d, want 2", up.count())
	}

	up.refuse.Store(true)
	srv.ApplyEntries("three", nil)
	ended := make(chan error, 1)
	go func() { _, err := stream.Recv(); ended <- err }()
	select {
	case err := <-ended:
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("stream ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream that carried the identity stayed open")
	}
	if _, err := open().Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("a new stream got %v, want the refusal and no cached certificate", err)
	}
	if srv.AppliedEntries() != "three" {
		t.Fatalf("applied = %q", srv.AppliedEntries())
	}
}
