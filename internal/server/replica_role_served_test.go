// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// An operator who asks any replica how the system is learns which one runs the
// scheduled work, before and after that one stops.
func TestServedSystemStatusNamesTheLeadingReplica(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "access:read")
	read := func() *api.SystemReplica {
		t.Helper()
		status, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/platform/system", token, "", nil)
		var readout api.SystemReadout
		if status != http.StatusOK || json.Unmarshal(body, &readout) != nil {
			t.Fatalf("system status = %d %s", status, body)
		}
		return readout.Replica
	}
	if replica := read(); replica != nil {
		t.Fatalf("a control plane without background workers claims a role: %+v", replica)
	}
	awaitLeader := func(want func(*api.SystemReplica) bool) *api.SystemReplica {
		t.Helper()
		var replica *api.SystemReplica
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if replica = read(); replica != nil && want(replica) {
				return replica
			}
		}
		t.Fatalf("replica = %+v", replica)
		return nil
	}

	// Another replica of this deployment leads.
	other, err := h.store.TryBecomeLeader(t.Context(), "node-a:8443")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Addr = "127.0.0.1:18443"
	cfg.HA.LeaderCampaignInterval = "50ms"
	stop, _, err := startBackgroundRuntime(t.Context(), cfg, h.srv, h.store, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	following := awaitLeader(func(r *api.SystemReplica) bool { return r.Leader != "" })
	if following.Leads || !following.LeaderElection || following.Leader != "node-a:8443" || following.LeaderSince == nil ||
		following.Name != replicaName(cfg.Server.Addr) || following.Name == following.Leader {
		t.Fatalf("a follower reads as %+v", following)
	}

	other.Release()
	leading := awaitLeader(func(r *api.SystemReplica) bool { return r.Leads })
	if leading.Leader != leading.Name || leading.Name != following.Name || leading.LeaderSince == nil {
		t.Fatalf("after the leader stopped this one reads as %+v", leading)
	}
}
