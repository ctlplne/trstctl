// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package workloadapi_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"trstctl.com/trstctl/internal/agent/workloadapi"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

// countingUpstream issues a new certificate for every call and counts them.
type countingUpstream struct {
	mu    sync.Mutex
	calls int
	life  time.Duration
	t     *testing.T
}

func (c *countingUpstream) FetchWorkloadSVID(context.Context, []byte, []string, []string) (*workloadapi.SVIDSet, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	leaf := leafValidFor(c.t, c.life)
	return &workloadapi.SVIDSet{
		X509:   []workloadapi.X509SVID{{SPIFFEID: "spiffe://example.org/w", CertChainDER: [][]byte{leaf}}},
		Bundle: [][]byte{leaf},
	}, nil
}

func (c *countingUpstream) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func leafValidFor(t *testing.T, life time.Duration) []byte {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.SelfSignedCACert(key, "test", life)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func recvWithin(t *testing.T, stream workloadpb.SpiffeWorkloadAPI_FetchX509SVIDClient, d time.Duration) *workloadpb.X509SVIDResponse {
	t.Helper()
	type result struct {
		resp *workloadpb.X509SVIDResponse
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		resp, err := stream.Recv()
		ch <- result{resp, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("recv: %v", r.err)
		}
		return r.resp
	case <-time.After(d):
		t.Fatalf("no response within %v", d)
		return nil
	}
}

// A client that reconnects in a loop, as a stock client does when a stream
// ends, is given the certificate that is still good and costs one issuance.
func TestAReconnectingClientIsGivenTheCertificateThatIsStillGood(t *testing.T) {
	up := &countingUpstream{life: time.Hour, t: t}
	client := dialWorkloadAPI(t, up)

	var first []byte
	for i := 0; i < 25; i++ {
		ctx, cancel := context.WithCancel(workloadCtx(t))
		stream, err := client.FetchX509SVID(ctx, &workloadpb.X509SVIDRequest{})
		if err != nil {
			t.Fatalf("connect %d: %v", i, err)
		}
		resp := recvWithin(t, stream, 5*time.Second)
		if first == nil {
			first = resp.Svids[0].X509Svid
		} else if string(first) != string(resp.Svids[0].X509Svid) {
			t.Fatalf("connect %d was given a different certificate", i)
		}
		cancel()
	}
	if got := up.count(); got != 1 {
		t.Fatalf("25 reconnects issued %d certificates, want 1", got)
	}
}

// The stream stays open and carries the renewed certificate at half of its
// life; a reconnect after that gets the renewed one without another issuance.
func TestTheX509StreamStaysOpenAndRenewsAtHalfOfTheLifetime(t *testing.T) {
	up := &countingUpstream{life: 6 * time.Second, t: t}
	client := dialWorkloadAPI(t, up)
	stream, err := client.FetchX509SVID(workloadCtx(t), &workloadpb.X509SVIDRequest{})
	if err != nil {
		t.Fatal(err)
	}
	first := recvWithin(t, stream, 5*time.Second)
	start := time.Now()
	second := recvWithin(t, stream, 6*time.Second)
	if elapsed := time.Since(start); elapsed > 3800*time.Millisecond {
		t.Fatalf("the renewed certificate came after %v; a 6 second certificate renews at about 3 seconds", elapsed)
	}
	if string(first.Svids[0].X509Svid) == string(second.Svids[0].X509Svid) {
		t.Fatal("the stream sent the same certificate again instead of a renewed one")
	}
	if got := up.count(); got != 2 {
		t.Fatalf("issued %d certificates, want 2", got)
	}

	again, err := client.FetchX509SVID(workloadCtx(t), &workloadpb.X509SVIDRequest{})
	if err != nil {
		t.Fatal(err)
	}
	third := recvWithin(t, again, 5*time.Second)
	if string(third.Svids[0].X509Svid) != string(second.Svids[0].X509Svid) {
		t.Fatal("a reconnect was not given the renewed certificate")
	}
	if got := up.count(); got != 2 {
		t.Fatalf("a reconnect issued another certificate (%d in all)", got)
	}
}

func TestTheBundleStreamStaysOpen(t *testing.T) {
	up := &countingUpstream{life: time.Hour, t: t}
	client := dialWorkloadAPI(t, up)
	stream, err := client.FetchX509Bundles(workloadCtx(t), &workloadpb.X509BundlesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil || len(resp.GetBundles()["example.org"]) == 0 {
		t.Fatalf("bundle = %v, %v", resp.GetBundles(), err)
	}
	errc := make(chan error, 1)
	go func() { _, err := stream.Recv(); errc <- err }()
	select {
	case err := <-errc:
		t.Fatalf("the bundle stream ended: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
}

// Stopping the agent ends a stream whose client keeps it open and ignores the
// close, within the shutdown grace.
func TestStoppingTheServerEndsAStreamTheClientKeepsOpen(t *testing.T) {
	up := &countingUpstream{life: time.Hour, t: t}
	socket := shortSocketPath(t)
	srv := workloadapi.New(up, nil)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, socket) }()
	conn, err := grpc.NewClient("unix:"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := workloadpb.NewSpiffeWorkloadAPIClient(conn)
	var stream workloadpb.SpiffeWorkloadAPI_FetchX509SVIDClient
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		stream, err = client.FetchX509SVID(workloadCtx(t), &workloadpb.X509SVIDRequest{})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	recvWithin(t, stream, 5*time.Second)

	stop()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("the server did not stop while a client held its stream open")
	}
}
