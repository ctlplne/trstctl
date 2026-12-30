// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A close can finish its retirement while a host cleanup still owns the
// destination. Repeating close after the signed report may finish only
// the originally authorized removal, never a new retirement.
func TestServedCloseIdentitiesRetryAfterPurge(t *testing.T) {
	for _, change := range []string{"unchanged", "another site", "another revision", "another owner", "no original permission"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			h := newRoleHarness(t, []string{mtls.AgentRoleHost}, "connector.deploy", relay.KindEndpointPurge)
			admin := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:issue", "connectors:write", "connectors:read")
			limited := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:issue")
			if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test-1.0", Status: "active"}); err != nil {
				t.Fatal(err)
			}
			f := seedPurgeFixture(t, ctx, h, admin, agentRowID(h.tenant, h.agent))
			// Bind the site and project the issuance and deployment already
			// represented by the fixture's certificate and host receipt.
			target, err := h.store.GetDeploymentTarget(ctx, h.tenant, f.targetID)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := h.srv.orch.BindIdentityDeploymentTarget(ctx, h.tenant, f.identityID, target)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.srv.orch.TransitionAfterCompletedSideEffect(ctx, h.tenant, f.identityID, orchestrator.StateIssued, "fixture issuance", "ca.issue"); err != nil {
				t.Fatal(err)
			}
			if err := h.srv.orch.TransitionAfterCompletedSideEffect(ctx, h.tenant, f.identityID, orchestrator.StateDeployed, "fixture host receipt", "connector.deploy"); err != nil {
				t.Fatal(err)
			}
			path := "/api/v1/connectors/targets/" + f.targetID
			checkTarget := func(want int) {
				t.Helper()
				status, _ := secretsReq(t, h.servedHarness, http.MethodGet, path, admin, nil)
				if status != want {
					t.Fatalf("GET target HTTP %d, want %d", status, want)
				}
			}
			status, body := secretsReq(t, h.servedHarness, http.MethodGet, path+"/purge/preview", admin, nil)
			var plan map[string]any
			if status != http.StatusOK || json.Unmarshal(body, &plan) != nil || plan["ready"] != true || plan["identity_id"] != f.identityID {
				t.Fatalf("purge plan HTTP %d", status)
			}
			request := map[string]any{"reason": "retiring a site"}
			for _, field := range []string{"target_revision", "identity_id", "expected_fingerprint", "required_agent_id", "preview_fingerprint"} {
				request[field] = plan[field]
			}
			status, body = secretsReqKey(t, h.servedHarness, http.MethodPost, path+"/purge", admin, "queue-host-purge", request)
			var receipt struct {
				ID int64 `json:"outbox_id"`
			}
			if status != http.StatusAccepted || json.Unmarshal(body, &receipt) != nil || receipt.ID == 0 {
				t.Fatalf("queue purge HTTP %d", status)
			}

			closer := admin
			if change == "no original permission" {
				closer = limited
			}
			const key = "close-during-purge"
			status, _, answer := closeSitesAs(t, h.servedHarness, closer, key, false, f.identityID)
			if status != http.StatusOK || answer.Items[0].State != "retired" || answer.Items[0].Result != "closed" {
				t.Fatalf("close HTTP %d: %+v", status, answer)
			}
			if change != "no original permission" && !strings.Contains(answer.Items[0].Detail, "Repeat the command") {
				t.Fatalf("expected a retry after pending cleanup: %+v", answer)
			}
			checkTarget(http.StatusOK)
			before, err := h.store.IdentityTransitions(ctx, h.tenant, f.identityID)
			if err != nil || len(before) != 4 || before[2].ToState != "revoked" || before[3].ToState != "retired" {
				t.Fatalf("close history length %d, err %v", len(before), err)
			}
			if change == "unchanged" {
				status, _, again := closeSitesAs(t, h.servedHarness, admin, key, false, f.identityID)
				if status != http.StatusOK || !strings.Contains(again.Items[0].Detail, "Repeat the command") {
					t.Errorf("while purge pending, retry lost the outstanding work: HTTP %d %+v", status, again)
				}
				checkTarget(http.StatusOK)
			}

			// The enrolled test agent must still be able to claim that exact job.
			claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointPurge}, Limit: 1, LeaseSeconds: 60})
			if err != nil || len(claimed.Jobs) != 1 || claimed.Jobs[0].JobID != receipt.ID {
				t.Fatalf("purge claim after close: %v", err)
			}
			job := claimed.Jobs[0]
			var intent relay.PurgeIntent
			if json.Unmarshal(job.Payload, &intent) != nil || intent.TargetID != f.targetID || intent.IdentityID != f.identityID || intent.ExpectedFingerprint != f.fingerprint {
				t.Fatal("purge intent changed")
			}
			report := relay.PurgeReport{TargetID: intent.TargetID, TargetRevision: intent.TargetRevision, IdentityID: intent.IdentityID, ExpectedFingerprint: intent.ExpectedFingerprint, Connector: intent.Connector,
				State: relay.PurgeRemoved, ObservedFingerprint: intent.ExpectedFingerprint, RemovedFiles: []string{"/etc/nginx/a49.key", "/etc/nginx/a49.crt"}, LedgerWiped: true, Listener: relay.PurgeListenerStopped}
			encoded, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			res, err := h.client.ReportJobResult(ctx, signedJobReport(t, h.identity, job.JobID, job.Attempt, transport.JobOutcomeExecuted, string(encoded), report.Digest()))
			if err != nil || !res.Accepted {
				t.Fatalf("purge report: %v", err)
			}
			if got, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, rawOutboxID(t, h.tenant, receipt.ID)); err != nil || got.Status != "purged" {
				t.Fatalf("purge receipt %q, err %v", got.Status, err)
			}
			switch change {
			case "another site":
				_, err = h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "replacement.example.test", OwnerID: identity.OwnerID, Attributes: identity.Attributes})
			case "another owner":
				owner, createErr := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "second-owner", "other@example.test")
				if createErr != nil {
					t.Fatal(createErr)
				}
				_, err = h.srv.orch.AssignOwnership(ctx, h.tenant, owner.ID, []string{"identity/" + f.identityID}, "ownership transferred", "test operator")
			case "another revision":
				target.Name = "repurposed"
				target, err = h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, target)
				if target.RevisionID == intent.TargetRevision {
					t.Fatal("target did not change revision")
				}
			case "unchanged":
				const neighbor = "22222222-2222-4222-8222-222222222345"
				registerServedTenantID(t, h.servedHarness, neighbor, "other close tenant")
				foreign := seedScopedToken(t, h.store, neighbor, "identities:read", "identities:write", "certs:issue", "connectors:write")
				if code, _, _ := closeSitesAs(t, h.servedHarness, foreign, "foreign-retry", false, f.identityID); code != http.StatusNotFound {
					t.Errorf("registered foreign tenant retry HTTP %d, want 404", code)
				}
				code, raw, _ := closeSitesAs(t, h.servedHarness, limited, "limited-retry", false, f.identityID)
				if code != http.StatusOK || bytes.Contains(raw, []byte("a49-nginx")) {
					t.Fatalf("unprivileged retry HTTP %d or exposed target name", code)
				}
				checkTarget(http.StatusOK)
			}
			if err != nil {
				t.Fatal(err)
			}
			status, _, preview := closeSitesAs(t, h.servedHarness, admin, "preview-after-cleanup", true, f.identityID)
			if status != http.StatusOK || !preview.Preview {
				t.Fatalf("preview HTTP %d", status)
			}
			checkTarget(http.StatusOK)
			if change == "unchanged" {
				if preview.Items[0].Result != "would_close" || len(preview.Items[0].Steps) != 1 || !strings.Contains(preview.Items[0].Steps[0], "a49-nginx") {
					t.Errorf("preview should offer only destination removal: %+v", preview)
				}
				code, first, got := closeSitesAs(t, h.servedHarness, admin, key, false, f.identityID)
				if code != http.StatusOK || got.Items[0].Result != "closed" || got.Items[0].Detail != "" {
					t.Errorf("retry after confirmed purge HTTP %d: %+v", code, got)
				}
				checkTarget(http.StatusNotFound)
				code, replay, _ := closeSitesAs(t, h.servedHarness, admin, key, false, f.identityID)
				if code != http.StatusOK || !bytes.Equal(first, replay) {
					t.Fatal("successful close was not replayed")
				}
			} else {
				status, _, answer = closeSitesAs(t, h.servedHarness, admin, "retry-with-change", false, f.identityID)
				if status != http.StatusOK || answer.Items[0].Result != "already_closed" || preview.Items[0].Result != "already_closed" {
					t.Fatalf("unrelated destination offered or removed: %+v %+v", preview, answer)
				}
				checkTarget(http.StatusOK)
			}
			after, err := h.store.IdentityTransitions(ctx, h.tenant, f.identityID)
			if err != nil || len(after) != len(before) || after[3].Seq != before[3].Seq {
				t.Fatalf("close retry changed lifecycle history: %v", err)
			}
		})
	}
}
