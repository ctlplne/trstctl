// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A session through a gateway that nothing would record is refused with the
// setting that is missing. Where the deployment chose that recording is
// optional it opens, and the approval, the session and the recording's answer
// say that it is not recorded and why.
func TestServedUnrecordedGatewaySessionIsRefusedOrSaysSo(t *testing.T) {
	if testing.Short() {
		t.Skip("container acceptance test")
	}
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	adminDSNRef := pamPostgresAdminFileRef(t, pgDSN)
	const gap = "audit.archive_object_store is off, so the object store keeps no recordings"
	for _, optional := range []bool{false, true} {
		t.Run(map[bool]string{false: "required", true: "optional"}[optional], func(t *testing.T) {
			h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleGateway}, []string{relay.KindAccessGatewaySession}, func(d *Deps) {
				wirePAMPostgresProvider(d, adminDSNRef, time.Minute)
				d.PAM = PAMConfig{
					Enabled: true, DefaultTTL: 30 * time.Second, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}},
					GatewayRecordingOptional: optional, RecordingGap: gap,
					PostgresTargets: []PAMPostgresTarget{{TenantID: servedTestTenant, ID: "pg-gw", ProviderID: "pam-pg-provider",
						AllowedRoles: []string{"readonly"}, GatewayAgentID: agentRowID(servedTestTenant, "role-agent"), GatewayAddress: "127.0.0.1:1"}},
				}
			})
			startServedExternalCADispatcher(t, h.servedHarness)
			// The gateway's first heartbeat registers it, as a running agent's does.
			if _, err := h.client.Heartbeat(context.Background(), &transport.HeartbeatRequest{AgentID: h.agent, Version: "a255", Status: "active"}); err != nil {
				t.Fatal(err)
			}
			requester := seedScopedTokenSubject(t, h.store, h.tenant, "pam-requester", "access:read", "access:write", "recordings:read")
			one := seedScopedTokenSubject(t, h.store, h.tenant, "pam-reviewer-one", "access:approve")
			two := seedScopedTokenSubject(t, h.store, h.tenant, "pam-reviewer-two", "access:approve")
			ask := map[string]any{"target_type": "postgres", "target_id": "pg-gw", "role": "readonly", "reason": "recording proof",
				"method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30}
			if !optional {
				ask["request_id"] = uuid.NewString()
				status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/session-requests", requester, "unrecorded-refused", ask)
				for _, want := range []string{"recording is required", gap, "pam.gateway_recording"} {
					if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), want) {
						t.Fatalf("unrecorded request = %d %s, want %q", status, body, want)
					}
				}
				return
			}
			servedPAMApproveOpen(t, h.servedHarness, requester, one, two, "unrecorded-open", ask)
			status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/approval-requests?status=approved", one, nil)
			if status != http.StatusOK || !strings.Contains(string(body), "this session will not be recorded: "+gap) {
				t.Fatalf("approval does not say that the session is unrecorded: %d %s", status, body)
			}
			issued := servedPAMOpen(t, h.servedHarness, requester, "unrecorded-open", ask)
			for _, path := range []string{"/api/v1/access/sessions/" + issued.ID, "/api/v1/access/sessions"} {
				if status, body = secretsReq(t, h.servedHarness, http.MethodGet, path, requester, nil); status != http.StatusOK ||
					!strings.Contains(string(body), `"unrecorded_reason":"`+gap) {
					t.Fatalf("%s does not say that the session is unrecorded: %d %s", path, status, body)
				}
			}
			status, body = secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/access/sessions/"+issued.ID+"/recording", requester, nil)
			if status != http.StatusNotFound || !strings.Contains(string(body), "this session was not recorded: "+gap) || strings.Contains(string(body), "broker is not enabled") {
				t.Fatalf("recording of an unrecorded session = %d %s", status, body)
			}
		})
	}
}
