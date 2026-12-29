// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bufio"
	"context"
	"encoding/pem"
	"io"
	"net"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func cancellationGateway(t *testing.T) (net.Listener, gatewayDelivery) {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "gateway cancellation test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	hosts := []string{"127.0.0.1"}
	const id = "spiffe://trstctl.test/agent/fixture"
	cert, err := mtls.NewRenewingServerCertificate(ca, hosts, func(csr []byte) ([]byte, error) {
		return crypto.SignServerCertFromCSRWithURIs(der, key, csr, hosts, []string{id}, 10*time.Minute)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cert.Close)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	if err = tcp.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ln, err := mtls.GatewayWrapListener(tcp, cert)
	if err != nil {
		t.Fatal(err)
	}
	return ln, gatewayDelivery{Address: ln.Addr().String(), SPIFFEID: id, CAPEM: string(ca)}
}

// Cancel only after the verified TLS peer received the ticket. In the idle
// case both directions have already carried data and neither side hangs up.
func TestAccessTunnelCancellation(t *testing.T) {
	for _, mode := range []string{"idle", "pending", "ssh_probe"} {
		t.Run(mode, func(t *testing.T) {
			ln, delivery := cancellationGateway(t)
			open := func(ctx context.Context, session string, probe bool) (net.Conn, net.Conn, <-chan error) {
				t.Helper()
				client, local := net.Pipe()
				t.Cleanup(func() { _ = client.Close(); _ = local.Close() })
				done := make(chan error, 1)
				go func() {
					if probe {
						_, err := probeGatewayHostKey(ctx, delivery, session, "fixture")
						done <- err
						return
					}
					done <- tunnelToGateway(ctx, local, delivery, session, "fixture")
				}()
				server, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = server.Close() })
				for _, conn := range []net.Conn{client, server} {
					if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
						t.Fatal(err)
					}
				}
				ticket, err := bufio.NewReader(server).ReadString('\n')
				if err != nil || ticket != "TRSTCTL-GATEWAY/1 "+session+" fixture\n" {
					t.Fatal("missing ticket at the verified gateway")
				}
				return client, server, done
			}
			exchange := func(client, server net.Conn) {
				t.Helper()
				for _, pair := range [][2]net.Conn{{client, server}, {server, client}} {
					if _, err := io.WriteString(pair[0], "ok"); err != nil {
						t.Fatal(err)
					}
					var got [2]byte
					if _, err := io.ReadFull(pair[1], got[:]); err != nil || string(got[:]) != "ok" {
						t.Fatal("tunnel stopped forwarding")
					}
				}
			}
			neighbor, peer, _ := open(t.Context(), "other", false)
			if _, err := io.WriteString(peer, "OK\n"); err != nil {
				t.Fatal(err)
			}
			exchange(neighbor, peer)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, server, done := open(ctx, "canceled", mode == "ssh_probe")
			if mode == "idle" {
				if _, err := io.WriteString(server, "OK\n"); err != nil {
					t.Fatal(err)
				}
				exchange(client, server)
			}
			select {
			case <-done:
				t.Fatal("tunnel exited before cancellation")
			default:
			}
			cancel()
			select {
			case err := <-done:
				if mode == "idle" && err != nil {
					t.Fatalf("idle cancellation: %v", err)
				}
				if mode != "idle" && err == nil {
					t.Fatal("unfinished gateway handshake reported success")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("cancellation did not interrupt the open connection")
			}
			for _, conn := range []net.Conn{client, server} {
				if mode == "ssh_probe" && conn == client {
					continue
				}
				var b [1]byte
				if n, err := conn.Read(b[:]); n != 0 || err != io.EOF {
					t.Fatalf("canceled connection did not close cleanly: %v", err)
				}
			}
			exchange(neighbor, peer)
		})
	}
}
