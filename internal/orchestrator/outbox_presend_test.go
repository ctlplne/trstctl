// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
)

// closedLoopbackURL is a loopback address nothing listens on: a connect-phase
// refusal that provably writes no request byte.
func closedLoopbackURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return "http://" + addr + "/"
}

func post(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// runFailures delivers one row through n failing attempts and returns the
// receiver-pending token count left on it.
func runFailures(t *testing.T, dest string, n int, h orchestrator.Handler) int {
	t.Helper()
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	ob := zeroBackoffBox(s, orchestrator.WithMaxAttempts(n+2))
	id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "k", Payload: []byte(`{}`)})
	scope := orchestrator.DestinationScope{IncludePrefixes: []string{dest}}
	for i := 0; i < n; i++ {
		claimed, err := ob.DispatchOneScoped(t.Context(), h, scope)
		if err != nil || !claimed {
			t.Fatalf("attempt %d: claimed=%v err=%v", i+1, claimed, err)
		}
	}
	_, pending := callBoundedRow(t, s, id)
	return pending
}

// D: N failures that provably happened before any request byte leave zero
// tokens; N genuinely ambiguous failures leave N.
func TestOutboxPreSendFailuresLeaveNoTokenButAmbiguousOnesDo(t *testing.T) {
	const n = 3
	dead := closedLoopbackURL(t)

	t.Run("connection refused releases", func(t *testing.T) {
		got := runFailures(t, "presend.refused", n, orchestrator.HandlerFunc(func(ctx context.Context, _ orchestrator.Message) error {
			return post(ctx, &http.Client{}, dead)
		}))
		if got != 0 {
			t.Fatalf("connect refusal left %d tokens, want 0", got)
		}
	})
	t.Run("egress policy refusal releases", func(t *testing.T) {
		got := runFailures(t, "presend.ssrf", n, orchestrator.HandlerFunc(func(ctx context.Context, _ orchestrator.Message) error {
			err := post(ctx, netsec.SafeClient(0), dead)
			if err == nil || !errors.Is(err, netsec.ErrSSRFBlocked) {
				t.Errorf("expected an SSRF refusal, got %v", err)
			}
			return err
		}))
		if got != 0 {
			t.Fatalf("SSRF refusal left %d tokens, want 0", got)
		}
	})
	t.Run("reset after the request was written keeps every token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close() // the request arrived; the reply never does
		}))
		defer srv.Close()
		got := runFailures(t, "presend.reset", n, orchestrator.HandlerFunc(func(ctx context.Context, _ orchestrator.Message) error {
			return post(ctx, &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}, srv.URL)
		}))
		if got != n {
			t.Fatalf("ambiguous failures left %d tokens, want %d", got, n)
		}
	})
	t.Run("a handler that never used net/http keeps its token", func(t *testing.T) {
		got := runFailures(t, "presend.opaque", n, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
			return errors.New("opaque remote failure")
		}))
		if got != n {
			t.Fatalf("opaque failures left %d tokens, want %d", got, n)
		}
	})
	t.Run("an error status keeps the token outside notifications", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
		defer srv.Close()
		got := runFailures(t, "presend.status", n, orchestrator.HandlerFunc(func(ctx context.Context, _ orchestrator.Message) error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			return errors.New("receiver returned 500")
		}))
		if got != n {
			t.Fatalf("error replies left %d tokens, want %d (strict destinations stay uncertain)", got, n)
		}
	})
}

// B: a typed receiver-replied outcome settles the marker and the row keeps its
// normal retry policy.
func TestOutboxReceiverRepliedSettlesMarkerAndKeepsRetryPolicy(t *testing.T) {
	const n = 3
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	ob := zeroBackoffBox(s, orchestrator.WithMaxAttempts(n))
	const dest = "notification.replied"
	id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "k", Payload: []byte(`{}`)})
	scope := orchestrator.DestinationScope{IncludePrefixes: []string{dest}}
	h := orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
		return orchestrator.ReceiverReplied(errors.New("receiver answered 500"))
	})
	for i := 0; i < n; i++ {
		if claimed, err := ob.DispatchOneScoped(t.Context(), h, scope); err != nil || !claimed {
			t.Fatalf("attempt %d: claimed=%v err=%v", i+1, claimed, err)
		}
		if i < n-1 {
			if status, pending := callBoundedRow(t, s, id); status != "pending" || pending != 0 {
				t.Fatalf("after attempt %d: status=%s pending=%d, want pending/0", i+1, status, pending)
			}
		}
	}
	if status, pending := callBoundedRow(t, s, id); status != "failed" || pending != 0 {
		t.Fatalf("status=%s pending=%d, want failed/0 (normal retry budget still applies)", status, pending)
	}
}
