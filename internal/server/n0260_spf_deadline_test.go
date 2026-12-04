// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/spf"
)

type blockingSPFResolver struct{}

func (blockingSPFResolver) LookupTXT(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (blockingSPFResolver) LookupIPAddr(ctx context.Context, _ string) ([]net.IPAddr, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (blockingSPFResolver) LookupMX(ctx context.Context, _ string) ([]*net.MX, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// N0260: a sender zone that never answers cannot hold the reply check past the
// overall deadline; the reply gets a temporary SPF failure instead.
func TestN0260SlowSPFZoneIsCutOffByDeadline(t *testing.T) {
	old := acmeEmailReplyCheckTimeout
	acmeEmailReplyCheckTimeout = 100 * time.Millisecond
	t.Cleanup(func() { acmeEmailReplyCheckTimeout = old })
	s := &Server{acmeEmailIntake: &acmeEmailIntake{requireSPF: true, spf: spf.Checker{Resolver: blockingSPFResolver{}}}}
	msg := "From: a@corp.example\r\nSubject: ACME: tok1\r\n\r\n-----BEGIN ACME RESPONSE-----\r\nabc\r\n-----END ACME RESPONSE-----\r\n"
	done := make(chan string, 1)
	go func() {
		done <- s.acceptACMEEmailReply(context.Background(), []byte(msg), smtpEnvelope{ip: net.ParseIP("192.0.2.1"), mailFrom: "a@corp.example", helo: "mx.corp.example"})
	}()
	select {
	case got := <-done:
		if !strings.HasPrefix(got, "451 4.7.24") {
			t.Fatalf("reply = %q, want a temporary SPF failure", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SPF check ran past its deadline")
	}
}
