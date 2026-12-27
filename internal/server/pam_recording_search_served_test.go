// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// TestServedRecordingsAreInvestigableWithoutSearch: without the licensed
// search attached, searching is refused with the sentence that says so, and an
// auditor still reads, verifies and exports each recording.
func TestServedRecordingsAreInvestigableWithoutSearch(t *testing.T) {
	f := startGatewayFixture(t, gatewayFixtureOptions{})
	h := f.h
	// A fake access key ID, built so no scanner reads the source as one.
	const needle, secret = "needle-a275-search", "AKIA" + "ABCDEFGHIJKLMNOP"
	await := func(id string) {
		t.Helper()
		_, _ = secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/sessions/"+id+"/revoke", f.requester, "a275-search-revoke-"+id, map[string]any{"reason": "A275 search proof"})
		a201Await(t, "the session's recording is sealed", func() bool {
			work, cancel := context.WithTimeout(f.ctx, 20*time.Second)
			defer cancel()
			_ = h.srv.Drain(work)
			status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/access/sessions/"+id+"/recording", f.auditor, nil)
			return status == http.StatusOK && strings.Contains(string(body), `"status":"sealed"`)
		})
	}

	pgSession := f.open("a275-search-pg", map[string]any{"target_type": "postgres", "target_id": "pg-gw", "role": "readonly", "ttl_seconds": 60})
	local, stop := f.postgresTunnel(pgSession)
	conn, err := pgconn.Connect(f.ctx, "postgres://client@"+local+"/postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(f.ctx, "SELECT '"+needle+"-sql' AS marker, '"+secret+"' AS key").ReadAll(); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close(context.Background())
	stop()
	await(pgSession.ID)

	sshSession := f.open("a275-search-ssh", map[string]any{"target_type": "ssh", "target_id": "ssh-gw", "role": "user", "ssh_principal": "alice", "ttl_seconds": 60})
	command, stopSSH := f.sshTunnel(sshSession)
	if out, err := command("echo", needle+"-ssh").CombinedOutput(); err != nil || !strings.Contains(string(out), needle+"-ssh") {
		t.Fatalf("ssh echo: %v %s", err, out)
	}
	stopSSH()
	await(sshSession.ID)

	status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/access/recordings/search?q="+needle, f.auditor, nil)
	if status != http.StatusForbidden || !strings.Contains(string(body), api.PAMRecordingSearchUnlicensed) {
		t.Fatalf("search without a license = %d %s", status, body)
	}
	for _, id := range []string{pgSession.ID, sshSession.ID} {
		for _, path := range []string{"", "/frames", "/verify", "/export"} {
			status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/access/sessions/"+id+"/recording"+path, f.auditor, nil)
			if status != http.StatusOK || strings.Contains(string(body), secret) {
				t.Fatalf("%s/recording%s = %d %s", id, path, status, body)
			}
		}
	}
}

// The search route is refused without recordings:read before anything about the
// license is said, and with it a build without the search says why.
func TestServedRecordingSearchNeedsRecordingsRead(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const path = "/api/v1/access/recordings/search?q=needle"
	outsider := seedScopedToken(t, h.store, h.tenant, "audit:read", "access:read")
	if status, body := secretsReq(t, h, http.MethodGet, path, outsider, nil); status != http.StatusForbidden ||
		!strings.Contains(string(body), "recordings:read") || strings.Contains(string(body), api.PAMRecordingSearchUnlicensed) {
		t.Fatalf("search without recordings:read = %d %s", status, body)
	}
	reader := seedScopedToken(t, h.store, h.tenant, "recordings:read")
	if status, body := secretsReq(t, h, http.MethodGet, path, reader, nil); status != http.StatusForbidden ||
		!strings.Contains(string(body), api.PAMRecordingSearchUnlicensed) {
		t.Fatalf("search without a license = %d %s", status, body)
	}
}
