// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// TestC0504GatewayPoolEditChangesTargetApprovalDigest: a pool replaces the
// target's configured gateway, so the approval digest must change when the
// pool does (an approval then no longer matches the session that would start).
func TestC0504GatewayPoolEditChangesTargetApprovalDigest(t *testing.T) {
	if testing.Short() {
		t.Skip("starts PostgreSQL")
	}
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	adminDSNRef := pamPostgresAdminFileRef(t, pgDSN)
	h := newRoleHarnessNamedWithEventOptions(t, "c0504-gw-one", []string{mtls.AgentRoleGateway}, []string{relay.KindAccessGatewaySession}, nil, func(d *Deps) {
		wirePAMPostgresProvider(d, adminDSNRef, time.Minute)
		d.PAM = PAMConfig{Enabled: true, DefaultTTL: time.Minute, MaxTTL: 3 * time.Minute, ExpiryInterval: time.Minute,
			Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	ctx := context.Background()
	primary := agentRowID(h.tenant, h.agent)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: primary, Version: "c0504", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "c0504-operator", "access:read", "access:targets.write", "agents:relay.grant")
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", operator, "c0504-target", map[string]any{
		"id": "orders-pg", "target_type": "postgres", "provider_id": "pam-pg-provider", "allowed_roles": []string{"readonly"},
		"gateway_agent_id": primary, "gateway_address": "127.0.0.1:47201"}); status != http.StatusCreated {
		t.Fatalf("register target = %d %s", status, body)
	}
	req := api.PAMSessionRequest{TargetType: "postgres", TargetID: "orders-pg"}
	before, err := h.srv.pam.targetDigest(ctx, h.tenant, req)
	if err != nil {
		t.Fatal(err)
	}
	pool := func(key string, revision int, address string) {
		t.Helper()
		if status, body := secretsReqKey(t, h.servedHarness, http.MethodPut, "/api/v1/access/gateway-pools/site-a", operator, key, map[string]any{"revision": revision,
			"members": []map[string]any{{"agent_id": primary, "address": address}}}); status != http.StatusOK {
			t.Fatalf("save pool = %d %s", status, body)
		}
	}
	// Choosing which gateways serve sessions is the authority that grants the
	// gateway role: access:targets.write alone may not change a pool.
	targetsOnly := seedScopedTokenSubject(t, h.store, h.tenant, "c0504-targets-only", "access:read", "access:targets.write")
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPut, "/api/v1/access/gateway-pools/site-a", targetsOnly, "c0504-pool-no-grant", map[string]any{"revision": 0,
		"members": []map[string]any{{"agent_id": primary, "address": "127.0.0.1:47201"}}}); status != http.StatusForbidden {
		t.Fatalf("pool save without agents:relay.grant = %d %s, want 403", status, body)
	}
	pool("c0504-pool-1", 0, "127.0.0.1:47201")
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodDelete, "/api/v1/access/gateway-pools/site-a?revision=1", targetsOnly, "c0504-pool-delete-no-grant", nil); status != http.StatusForbidden {
		t.Fatalf("pool delete without agents:relay.grant = %d %s, want 403", status, body)
	}
	withPool, err := h.srv.pam.targetDigest(ctx, h.tenant, req)
	if err != nil {
		t.Fatal(err)
	}
	if withPool == before {
		t.Fatal("creating a gateway pool left the target approval digest unchanged")
	}
	pool("c0504-pool-2", 1, "127.0.0.1:47202")
	edited, err := h.srv.pam.targetDigest(ctx, h.tenant, req)
	if err != nil {
		t.Fatal(err)
	}
	if edited == withPool {
		t.Fatal("editing the pool left the target approval digest unchanged")
	}
}
