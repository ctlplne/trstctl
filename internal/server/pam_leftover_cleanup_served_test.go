// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
)

// pamTCPProxy stands between the control plane and a target database. Cut
// ends every open connection and refuses new ones, as a network that breaks
// does; Heal lets connections through again.
type pamTCPProxy struct {
	listener net.Listener
	target   string
	cut      atomic.Bool
	mu       sync.Mutex
	open     map[net.Conn]struct{}
}

func startPAMTCPProxy(t *testing.T, target string) *pamTCPProxy {
	t.Helper()
	var listener net.Listener
	for port := 61500; port < 61550 && listener == nil; port++ {
		if l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			listener = l
		}
	}
	if listener == nil {
		t.Skip("no free port in the test range")
	}
	p := &pamTCPProxy{listener: listener, target: target, open: map[net.Conn]struct{}{}}
	t.Cleanup(func() { _ = listener.Close(); p.Cut() })
	go p.accept()
	return p
}

func (p *pamTCPProxy) accept() {
	for {
		client, err := p.listener.Accept()
		if err != nil {
			return
		}
		if p.cut.Load() {
			_ = client.Close()
			continue
		}
		upstream, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = client.Close()
			continue
		}
		p.mu.Lock()
		p.open[client], p.open[upstream] = struct{}{}, struct{}{}
		p.mu.Unlock()
		go func() { _, _ = io.Copy(upstream, client); _ = upstream.Close(); _ = client.Close() }()
		go func() { _, _ = io.Copy(client, upstream); _ = upstream.Close(); _ = client.Close() }()
	}
}

func (p *pamTCPProxy) Cut() {
	p.cut.Store(true)
	p.mu.Lock()
	defer p.mu.Unlock()
	for conn := range p.open {
		_ = conn.Close()
	}
	p.open = map[net.Conn]struct{}{}
}

func (p *pamTCPProxy) Heal() { p.cut.Store(false) }

func (p *pamTCPProxy) Port() string { return strconv.Itoa(p.listener.Addr().(*net.TCPAddr).Port) }

// A lease that fails after the target created its login, with the connection
// broken before the control plane could take the login away, leaves nothing
// behind once the target answers again, and the session's record says where
// that stands at each step.
func TestServedPAMFailedLeaseLeavesNoLoginAtTheTarget(t *testing.T) {
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	direct, err := url.Parse(pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	proxy := startPAMTCPProxy(t, direct.Host)
	viaProxy := *direct
	viaProxy.Host = "localhost:" + proxy.Port()
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		wirePAMPostgresProvider(d, pamPostgresAdminFileRef(t, viaProxy.String()), time.Minute)
		d.PAM = PAMConfig{
			Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}},
			PostgresTargets: []PAMPostgresTarget{{
				TenantID: servedTestTenant, ID: "pg-leftover", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"},
			}},
		}
	})
	ctx := context.Background()
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "pam-leftover-requester", "access:write", "access:read")
	reviewerOne := seedScopedTokenSubject(t, h.store, h.tenant, "pam-leftover-reviewer-one", "access:approve")
	reviewerTwo := seedScopedTokenSubject(t, h.store, h.tenant, "pam-leftover-reviewer-two", "access:approve")
	req := map[string]any{
		"target_type": "postgres", "target_id": "pg-leftover", "role": "readonly", "reason": "leftover test",
		"method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30,
	}
	pamRaceApprove(t, h, requester, reviewerOne, reviewerTwo, "leftover", req)
	body := []byte(mustJSON(t, req))

	target, err := pgx.Connect(ctx, pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close(ctx) }()
	// Hold the target's database row: the login is created and committed, and the
	// grants that follow wait here, so the break comes between the two.
	hold, err := target.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(ctx, `SELECT 1 FROM pg_database WHERE datname = 'postgres' FOR UPDATE`); err != nil {
		t.Fatalf("hold the target's database row: %v", err)
	}
	type answer struct {
		status int
		text   string
	}
	answered := make(chan answer, 1)
	go func() {
		status, text := pamRacePost(h, requester, "leftover-try-1", body)
		answered <- answer{status, text}
	}()
	// One attempt ends the job, so the failure is terminal at once.
	worker := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1), orchestrator.WithBackoff(func(int) time.Duration { return 0 }))
	dispatch := func(prefix string) int {
		t.Helper()
		n, err := worker.DispatchScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{prefix}})
		if err != nil {
			t.Fatalf("dispatch %s: %v", prefix, err)
		}
		return n
	}
	// The issue row exists once the request has been accepted.
	dispatched := make(chan struct{})
	go func() {
		defer close(dispatched)
		for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if dispatch("dynsecret.issue") > 0 {
				return
			}
		}
	}()
	pamWaitFor(t, 30*time.Second, "the login at the target", func() bool { return pamTargetRoleCount(t, pgDSN) == 1 })
	proxy.Cut()
	if _, err := target.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'GRANT CONNECT ON DATABASE%'`); err != nil {
		t.Fatal(err)
	}
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	<-dispatched
	got := <-answered
	if got.status == http.StatusCreated {
		t.Fatalf("a session opened although the lease failed: %s", got.text)
	}
	if n := pamTargetRoleCount(t, pgDSN); n != 1 {
		t.Fatalf("the failed try left %d logins at the target, want the one the break left", n)
	}
	status, text := secretsReq(t, h, http.MethodGet, "/api/v1/access/session-requests/"+req["approval_request_id"].(string), requester, nil)
	if status != http.StatusOK || !strings.Contains(string(text), `"status":"approved"`) {
		t.Fatalf("the approval is not given back: %d %s", status, text)
	}

	// The target still does not answer: the removal waits and says so, once.
	for i := 0; i < 2; i++ {
		dispatch("dynsecret.cleanup")
		makeCleanupDue(t, h)
	}
	if n := pamTargetRoleCount(t, pgDSN); n != 1 {
		t.Fatalf("a login was removed through a network that is down: %d", n)
	}
	if got := pamCleanupStatuses(t, h); strings.Join(got, ",") != "waiting" {
		t.Fatalf("the session's record shows %v while the target is down, want one waiting entry", got)
	}

	// The target answers again: the login goes and the record says so.
	proxy.Heal()
	dispatch("dynsecret.cleanup")
	if n := pamTargetRoleCount(t, pgDSN); n != 0 {
		t.Fatalf("the login is still at the target after it answered: %d", n)
	}
	if got := pamCleanupStatuses(t, h); strings.Join(got, ",") != "waiting,removed" {
		t.Fatalf("the session's record shows %v, want waiting then removed", got)
	}
}

func pamWaitFor(t *testing.T, limit time.Duration, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// makeCleanupDue lets a removal that waits for the target run again now.
func makeCleanupDue(t *testing.T, h *servedHarness) {
	t.Helper()
	if _, err := h.store.SystemPool().Exec(context.Background(),
		`UPDATE outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND destination = 'dynsecret.cleanup' AND status <> 'delivered'`, h.tenant); err != nil {
		t.Fatal(err)
	}
}

// pamCleanupStatuses lists, in order, what the record says about the login a
// failed try left at the target.
func pamCleanupStatuses(t *testing.T, h *servedHarness) []string {
	t.Helper()
	var out []string
	if err := h.log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.TenantID == h.tenant && e.Type == "pam.session.target_cleanup" {
			var payload struct {
				Status string `json:"status"`
			}
			if err := json.Unmarshal(e.Data, &payload); err != nil {
				return err
			}
			out = append(out, payload.Status)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}
