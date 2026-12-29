// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"

	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

type servingSigner struct {
	signerpb.UnimplementedSignerServiceServer
}

func (servingSigner) Health(context.Context, *signerpb.HealthRequest) (*signerpb.HealthResponse, error) {
	return &signerpb.HealthResponse{Status: signerpb.HealthResponse_STATUS_SERVING}, nil
}

// A signer that was away for a while is used again within seconds of its return. The
// connection waited longer after every refused attempt, up to two minutes, so requests and
// readiness stayed down for about a minute after a signer had come back.
func TestAReturningSignerIsUsedWithinSeconds(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "trstctl-signing-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "signer.sock")
	client, err := Dial(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// Every probe of an outage finds the socket gone. After 10 seconds the fifth refused
	// attempt was followed by a wait of 6 seconds and the sixth by one of 10.
	for away := time.Now(); time.Since(away) < 10*time.Second; time.Sleep(200 * time.Millisecond) {
		if client.Healthy(t.Context()) {
			t.Fatal("a signer that is not there answered")
		}
	}

	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	signerpb.RegisterSignerServiceServer(srv, servingSigner{})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	for back := time.Now(); !client.Healthy(t.Context()); time.Sleep(100 * time.Millisecond) {
		if waited := time.Since(back); waited > 4*time.Second {
			t.Fatalf("the signer is back for %s and is not used", waited)
		}
	}
}
