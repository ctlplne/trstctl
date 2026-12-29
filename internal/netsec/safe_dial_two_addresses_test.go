// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// twoAddresses answers every name with the loopback address of both families.
func twoAddresses(t *testing.T) *net.Resolver {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			q := query.Questions[0]
			answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1}}
			switch q.Type {
			case dnsmessage.TypeA:
				answer.Body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
			case dnsmessage.TypeAAAA:
				answer.Body = &dnsmessage.AAAAResource{AAAA: netip.IPv6Loopback().As16()}
			}
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions}
			if answer.Body != nil {
				reply.Answers = []dnsmessage.Resource{answer}
			}
			if packed, err := reply.Pack(); err == nil {
				_, _ = server.WriteTo(packed, from)
			}
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
	}}
}

// A name with an address that the rules refuse and one that they allow says why the
// allowed one gave no connection, and still connects when it does.
func TestARefusedAddressDoesNotHideWhyTheAllowedOneFailed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resolver := twoAddresses(t)
	only4 := SafeClientOptions{Resolver: resolver, AllowPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	conn, err := SafeDialContext(5*time.Second, only4)(t.Context(), "tcp", "ca.example.test:"+port)
	if err != nil {
		t.Fatalf("the allowed address: %v", err)
	}
	if !strings.HasPrefix(conn.RemoteAddr().String(), "127.0.0.1:") {
		t.Errorf("connected to %s", conn.RemoteAddr())
	}
	_ = conn.Close()
	_ = listener.Close()
	_, err = SafeDialContext(5*time.Second, only4)(t.Context(), "tcp", "ca.example.test:"+port)
	if errors.Is(err, ErrSSRFBlocked) || !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("a stopped service at the allowed address: %v", err)
	}
	if _, err := SafeDialContext(5*time.Second, SafeClientOptions{Resolver: resolver})(t.Context(), "tcp", "ca.example.test:"+port); !errors.Is(err, ErrSSRFBlocked) {
		t.Errorf("no allowed address: %v", err)
	}
}
