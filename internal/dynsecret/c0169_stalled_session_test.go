// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"
)

// stallingPostgresProxy forwards a PostgreSQL session until the server has
// sent its first ReadyForQuery, so the client authenticates for real, and then
// stops forwarding in both directions while keeping the sockets open: the
// database "accepts the session and never answers".
type stallingPostgresProxy struct {
	ln      net.Listener
	target  string
	mu      sync.Mutex
	conns   []net.Conn
	stalled chan struct{}
	once    sync.Once
}

func startStallingPostgresProxy(t *testing.T, target string) *stallingPostgresProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallingPostgresProxy{ln: ln, target: target, stalled: make(chan struct{})}
	go p.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, c := range p.conns {
			_ = c.Close()
		}
	})
	return p
}

func (p *stallingPostgresProxy) serve() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		server, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = client.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, client, server)
		p.mu.Unlock()
		ready := make(chan struct{})
		// Client to server: the startup and authentication messages pass;
		// after the session is ready nothing more reaches the server.
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := client.Read(buf)
				if n > 0 {
					select {
					case <-ready:
						continue
					default:
					}
					if _, werr := server.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		// Server to client: forward whole messages up to and including the
		// first ReadyForQuery ('Z'), then forward nothing.
		go func() {
			header := make([]byte, 5)
			for {
				if _, err := io.ReadFull(server, header); err != nil {
					return
				}
				size := int(binary.BigEndian.Uint32(header[1:])) - 4
				if size < 0 || size > 1<<20 {
					return
				}
				body := make([]byte, size)
				if _, err := io.ReadFull(server, body); err != nil {
					return
				}
				if _, err := client.Write(append(append([]byte{}, header...), body...)); err != nil {
					return
				}
				if header[0] == 'Z' {
					close(ready)
					p.once.Do(func() { close(p.stalled) })
					_, _ = io.Copy(io.Discard, server)
					return
				}
			}
		}()
	}
}

// C0169: a provider database that accepts the admin session and then never
// answers. Each decoy read the leader's watcher makes runs under a bounded
// context; against a real stalled PostgreSQL session that bound must end the
// read with an error, so the watcher's monitoring-gap path fires instead of
// the read hanging forever.
func TestDecoyReadsAgainstAStalledPostgresSessionEndAtTheirDeadlineC0169(t *testing.T) {
	dsn, stop := startDynsecretPostgres(t)
	defer stop()
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	proxy := startStallingPostgresProxy(t, parsed.Host)
	parsed.Host = proxy.ln.Addr().String()
	backend, err := NewPostgresBackend(PostgresConfig{DSN: []byte(parsed.String()), Database: "postgres", Schema: "public", UsernamePrefix: "trstctl_c0169"})
	if err != nil {
		t.Fatal(err)
	}

	const bound = 2 * time.Second
	reads := map[string]func(context.Context) error{
		"session counter": func(ctx context.Context) error {
			_, _, err := backend.DecoyCounter(ctx, "trstctl_c0169_decoy")
			return err
		},
		"sessions elsewhere": func(ctx context.Context) error {
			_, err := backend.DecoyElsewhere(ctx, "trstctl_c0169_decoy")
			return err
		},
		"failed sign-ins": func(ctx context.Context) error {
			_, _, err := backend.DecoyFailedLogins(ctx, DecoyLogCursor{}, map[string]bool{"trstctl_c0169_decoy": true})
			return err
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), bound)
			defer cancel()
			done := make(chan error, 1)
			start := time.Now()
			go func() { done <- read(ctx) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("a read against a stalled session reported success")
				}
				if elapsed := time.Since(start); elapsed < bound/2 {
					t.Fatalf("the read ended after %s, before the session stalled: %v", elapsed, err)
				}
			case <-time.After(bound + 10*time.Second):
				t.Fatal("the read did not end at its deadline against a stalled session")
			}
			select {
			case <-proxy.stalled:
			default:
				t.Fatal("the session never authenticated through the proxy")
			}
		})
	}
}
