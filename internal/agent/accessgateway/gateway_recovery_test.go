// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type failingGatewayConn struct {
	net.Conn
	closed bool
}

func (*failingGatewayConn) SetDeadline(time.Time) error { panic("handler failure") }
func (c *failingGatewayConn) Close() error {
	c.closed = true
	return nil
}

func TestGatewayServeContainsHandlerFailure(t *testing.T) {
	conn := &failingGatewayConn{}
	logged := false
	g := &Gateway{cfg: Config{Logf: func(string, ...any) { logged = true }}}
	g.serve(context.Background(), conn)
	if !conn.closed || !logged {
		t.Fatalf("connection containment: closed=%v logged=%v", conn.closed, logged)
	}
}

func TestGatewayBoundsConnectionsBeforeTicketValidation(t *testing.T) {
	for _, limit := range []struct {
		name, kind        string
		global, perSource int
	}{{"global", "global", 1, 2}, {"source", "per-source", 2, 1}} {
		t.Run(limit.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			g, err := New(Config{Channel: &fakeChannel{}, Listener: listener,
				MaxPendingConnections: limit.global, MaxPendingPerSource: limit.perSource})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- g.Run(ctx) }()
			defer func() {
				cancel()
				<-done
			}()
			first, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = first.Close() }()
			deadline := time.Now().Add(time.Second)
			for len(g.pendingSlots) != 1 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if len(g.pendingSlots) != 1 {
				t.Fatal("first connection was not admitted")
			}
			second, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = second.Close() }()
			_ = second.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if _, err := second.Read(b[:]); err == nil {
				t.Fatalf("connection above %s limit remained open", limit.kind)
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatalf("connection above %s limit was not closed promptly: %v", limit.kind, err)
			}
		})
	}
}

type transientGatewayListener struct {
	net.Listener
	failed atomic.Bool
}

func (l *transientGatewayListener) Accept() (net.Conn, error) {
	if l.failed.CompareAndSwap(false, true) {
		return nil, syscall.EMFILE
	}
	return l.Listener.Accept()
}

func TestGatewayRetriesTemporaryListenerFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	flaky := &transientGatewayListener{Listener: listener}
	g, err := New(Config{Channel: &fakeChannel{}, Listener: flaky})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- g.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("HELLO\n")); err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	if n, err := conn.Read(b[:]); err != nil || n == 0 {
		t.Fatalf("gateway did not resume accepting connections: %d %v", n, err)
	}
}

func TestGatewaySpacesClaimRequests(t *testing.T) {
	g := &Gateway{claimNow: make(chan struct{}, 1)}
	g.requestClaimNow()
	select {
	case <-g.claimNow:
	default:
		t.Fatal("first claim request was not sent")
	}
	g.requestClaimNow()
	select {
	case <-g.claimNow:
		t.Fatal("second claim request bypassed the spacing window")
	default:
	}
}
