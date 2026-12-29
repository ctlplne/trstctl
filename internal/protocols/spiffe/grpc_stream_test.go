// SPDX-License-Identifier: BUSL-1.1

package spiffe

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

type x509StreamProbe struct {
	grpc.ServerStream
	ctx       context.Context
	responses chan []byte
}

func (s *x509StreamProbe) Context() context.Context { return s.ctx }

func (s *x509StreamProbe) Send(resp *workloadpb.X509SVIDResponse) error {
	if len(resp.Svids) == 0 || len(resp.Svids[0].X509SvidKey) == 0 {
		return context.DeadlineExceeded
	}
	leaf := append([]byte(nil), resp.Svids[0].X509Svid...)
	select {
	case s.responses <- leaf:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func newX509StreamProbe(t *testing.T, ttl time.Duration) (*WorkloadAPIServer, *x509StreamProbe, context.CancelFunc) {
	t.Helper()
	// As the control plane does at startup: the first SVID must not include the
	// weak-key check's one-time table build in the delivery deadline below.
	crypto.WarmWeakKeyChecks()
	ctx, cancel := context.WithCancel(t.Context())
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(SecurityHeaderKey, SecurityHeaderValue))
	wl, err := New(Config{
		Issuer: testIssuer(t), TenantID: "tenant-a", TrustDomain: "example.org",
		Entries: []RegistrationEntry{{SPIFFEID: "spiffe://example.org/workload", Selectors: []string{"unix"}, X509TTL: ttl}},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	return NewWorkloadAPIServer(wl, []string{"unix"}), &x509StreamProbe{ctx: ctx, responses: make(chan []byte, 4)}, cancel
}

func TestWorkloadAPIStreamStaysOpenWithoutEarlyRemint(t *testing.T) {
	api, stream, cancel := newX509StreamProbe(t, time.Hour)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- api.FetchX509SVID(&workloadpb.X509SVIDRequest{}, stream) }()
	select {
	case <-stream.responses:
	case <-time.After(3 * time.Second):
		t.Fatal("initial SVID was not delivered")
	}
	select {
	case err := <-done:
		t.Fatalf("long-lived stream ended immediately: %v", err)
	case <-stream.responses:
		t.Fatal("long-lived SVID was reminted before expiry approached")
	case <-time.After(350 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("canceled stream returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled stream did not release")
	}
}

func TestWorkloadAPIStreamRenewsShortSVIDBeforeExpiry(t *testing.T) {
	api, stream, cancel := newX509StreamProbe(t, 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- api.FetchX509SVID(&workloadpb.X509SVIDRequest{}, stream) }()
	var first, second []byte
	select {
	case first = <-stream.responses:
	case <-time.After(3 * time.Second):
		t.Fatal("initial short SVID was not delivered")
	}
	select {
	case second = <-stream.responses:
	case err := <-done:
		t.Fatalf("stream ended before renewal: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("short SVID was not renewed before expiry")
	}
	if bytes.Equal(first, second) {
		t.Fatal("renewal repeated the old certificate")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("canceled stream returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("renewed stream did not release")
	}
}

// A certificate is renewed at half of its life, not two thirds.
func TestWorkloadAPIStreamRenewsAtHalfOfTheLifetime(t *testing.T) {
	api, stream, cancel := newX509StreamProbe(t, 6*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- api.FetchX509SVID(&workloadpb.X509SVIDRequest{}, stream) }()
	select {
	case <-stream.responses:
	case <-time.After(3 * time.Second):
		t.Fatal("initial SVID was not delivered")
	}
	start := time.Now()
	select {
	case <-stream.responses:
	case err := <-done:
		t.Fatalf("stream ended before renewal: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("SVID was not renewed")
	}
	if got := time.Since(start); got > 3500*time.Millisecond {
		t.Fatalf("a 6 second SVID was renewed after %v, want about half of its life", got)
	}
	cancel()
	<-done
}

type bundleStreamProbe struct {
	grpc.ServerStream
	ctx   context.Context
	sends chan struct{}
}

func (b *bundleStreamProbe) Context() context.Context { return b.ctx }

func (b *bundleStreamProbe) Send(*workloadpb.X509BundlesResponse) error {
	b.sends <- struct{}{}
	return nil
}

// FetchX509Bundles sends the bundle and then stays open: a stream that ends
// after one response makes a stock client reconnect once a second.
func TestWorkloadAPIBundleStreamStaysOpen(t *testing.T) {
	api, _, cancel := newX509StreamProbe(t, time.Hour)
	defer cancel()
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(SecurityHeaderKey, SecurityHeaderValue))
	ctx, stop := context.WithCancel(ctx)
	stream := &bundleStreamProbe{ctx: ctx, sends: make(chan struct{}, 4)}
	done := make(chan error, 1)
	go func() { done <- api.FetchX509Bundles(&workloadpb.X509BundlesRequest{}, stream) }()
	select {
	case <-stream.sends:
	case <-time.After(3 * time.Second):
		t.Fatal("the bundle was not delivered")
	}
	select {
	case err := <-done:
		t.Fatalf("the bundle stream ended after one response: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("canceled bundle stream returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled bundle stream did not release")
	}
}

// Stopping the server ends a stream whose client keeps it open and ignores the
// close: the stop must not wait for the client.
func TestStoppingTheWorkloadAPIEndsAStreamTheClientKeepsOpen(t *testing.T) {
	api, _, cancel := newX509StreamProbe(t, time.Hour)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- ServeWorkloadAPIListener(ctx, ln, api) }()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	callCtx := metadata.AppendToOutgoingContext(t.Context(), SecurityHeaderKey, SecurityHeaderValue)
	stream, err := workloadpb.NewSpiffeWorkloadAPIClient(conn).FetchX509SVID(callCtx, &workloadpb.X509SVIDRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("first response: %v", err)
	}

	stop()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("the server did not stop while a client held its stream open")
	}
}
