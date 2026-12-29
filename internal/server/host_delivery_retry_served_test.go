// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Keep the old leaf in memory while the host writes a new one. Repair only
// the listener's reload behavior. The operator must never handle either key.
func TestServedRetryStaleHostDelivery(t *testing.T) {
	t.Run("retained key", func(t *testing.T) { exerciseStaleHostDelivery(t, staleHostScenario{}) })
	t.Run("reconfigured before claim", func(t *testing.T) { exerciseStaleHostDelivery(t, staleHostScenario{changeTarget: true}) })
	t.Run("scheduled renewal", func(t *testing.T) { exerciseStaleHostDelivery(t, staleHostScenario{renew: true}) })
}

type staleHostScenario struct {
	changeTarget bool
	renew        bool
}

func exerciseStaleHostDelivery(t *testing.T, scenario staleHostScenario) {
	changeTarget := scenario.changeTarget
	ctx := t.Context()
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "retry", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	const name = "orders.served.test"
	root := t.TempDir()
	certPath, keyPath := filepath.Join(root, "listener.crt"), filepath.Join(root, "listener.key")
	oldCert, oldKey := issueHostPair(t, h, name)
	defer secret.Wipe(oldKey)
	if err := os.WriteFile(certPath, oldCert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := mtls.ServerCertFromFiles(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	server.SetReloadCheckInterval(time.Hour)
	web := &http.Server{ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- server.ServeHTTPS(web, listener) }()
	t.Cleanup(func() {
		_ = web.Close()
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	served := func() string {
		t.Helper()
		r, err := tlsprobe.Probe(ctx, listener.Addr().String(), tlsprobe.WithServerName(name), tlsprobe.WithTimeout(5*time.Second))
		if err != nil || len(r.PeerCertificates) == 0 {
			t.Fatalf("TLS readback: %v", err)
		}
		info, err := certinfo.Inspect(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.PeerCertificates[0]}))
		if err != nil {
			t.Fatal(err)
		}
		return info.SHA256Fingerprint
	}
	old := served()
	cfg, err := json.Marshal(map[string]string{"executor": "agent", "cert_path": certPath, "key_path": keyPath, "required_agent_id": agentRowID(h.tenant, h.agent), "verify_address": listener.Addr().String(), "verify_server_name": name})
	if err != nil {
		t.Fatal(err)
	}
	target, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, store.DeploymentTarget{Name: "orders-backend-3", Type: "nginx", Config: cfg, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "workload", "Orders", "")
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.srv.orch.BindIdentityDeploymentTarget(ctx, h.tenant, ident.ID, target); err != nil {
		t.Fatal(err)
	}
	if err = h.srv.orch.TransitionWithIdempotency(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "issue", "host-first"); err != nil {
		t.Fatal(err)
	}
	if err = h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := agentrelay.NewHostRollbackStore(filepath.Join(root, "state"), h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	profile := connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{{LogicalName: "nginx", Command: regularHostCommand(t, "/usr/bin/true"), Timeout: 5 * time.Second}}}
	pass := func(want string) string {
		t.Helper()
		ch := &servedHostRelayChannel{client: h.client, identity: h.identity}
		if _, err := agentrelay.RunOnceWithSelfUpgradeAndHostRollback(ctx, ch, http.DefaultClient, profile, nil, nil, state, 1, 60); err != nil {
			t.Fatal(err)
		}
		if ch.lastOutcome != want || !ch.lastAccepted || ch.lastCredentialFingerprint == "" {
			t.Fatalf("host result %q accepted=%v detail=%q report=%v sign=%v", ch.lastOutcome, ch.lastAccepted, ch.lastDetail, ch.lastReportErr, ch.lastSignErr)
		}
		return ch.lastCredentialFingerprint
	}
	// Let the host install one good leaf before breaking the reload. Move only
	// the scheduler's due-date input. Key generation and TLS use the real clock.
	wantCount := 1
	var due time.Time
	if scenario.renew {
		wantCount++
		server.SetReloadCheckInterval(time.Millisecond)
		old = pass(transport.JobOutcomeVerified)
		server.SetReloadCheckInterval(time.Hour)
		if served() != old {
			t.Fatal("initial deployment did not reach the listener")
		}
		cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, old)
		if err != nil || cert.NotAfter == nil {
			t.Fatalf("initial certificate: %v", err)
		}
		h.srv.lifecycleRenewBefore = 24 * time.Hour
		due = cert.NotAfter.Add(-12 * time.Hour)
		if n, err := h.srv.runLifecycleOnceAt(ctx, due); err != nil || n != 1 {
			t.Fatalf("schedule the renewal: queued=%d err=%v", n, err)
		}
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	fingerprint := pass(transport.JobOutcomeVerifyFailed)
	rotation := func(want string) store.RotationRun {
		t.Helper()
		rows, err := h.store.ListRotationRunsPage(ctx, h.tenant, ident.ID, store.ZeroUUID, 3)
		if err != nil || len(rows) != 1 {
			t.Fatalf("expected one scheduled renewal: runs=%d err=%v", len(rows), err)
		}
		row := rows[0]
		if row.Status != want || row.CompletedAt == nil || row.PredecessorFingerprint != old || row.SuccessorFingerprint != fingerprint || (want == "succeeded") != (row.Error == "") {
			t.Fatalf("renewal state %s, want %s with the same certificate pair and matching completion evidence", row.Status, want)
		}
		return row
	}
	var failed store.RotationRun
	if scenario.renew {
		failed = rotation("failed")
		if got, err := h.store.GetIdentity(ctx, h.tenant, ident.ID); err != nil || got.Status != "renewal_failed" {
			t.Fatalf("after failed renewal: %s %v", got.Status, err)
		}
	}
	if served() != old || fingerprint == old {
		t.Fatal("the listener must still serve its predecessor")
	}
	read := func() store.ConnectorDeliveryReceipt {
		t.Helper()
		r, ok, err := h.store.LatestIdentityDeploymentReceipt(ctx, h.tenant, ident.ID)
		if !ok || err != nil || r.OutboxID == nil || r.Fingerprint != fingerprint || r.BoundTargetID != target.ID {
			t.Fatalf("missing bound receipt: found=%v err=%v", ok, err)
		}
		return r
	}
	r := read()
	if r.Reason != "agent_delivered_verification_failed" || r.Attempts != 1 {
		t.Fatalf("attempt %d reason %s", r.Attempts, r.Reason)
	}
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "delivery-responder", "connectors:read", "connectors:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "read-only", "connectors:read")
	path := "/api/v1/connectors/deliveries/" + r.ID
	retry := func(token, key string, body map[string]any, want int) []byte {
		t.Helper()
		code, raw := secretsReqKey(t, h.servedHarness, http.MethodPost, path+"/retry", token, key, body)
		if code != want {
			t.Fatalf("retry %s returned %d, expected %d: %.420s", key, code, want, raw)
		}
		return raw
	}
	code, raw := secretsReq(t, h.servedHarness, http.MethodGet, path, tok, nil)
	var details struct {
		Retry map[string]any `json:"retry"`
	}
	if code != 200 || json.Unmarshal(raw, &details) != nil || details.Retry["target_id"] != target.ID || details.Retry["fingerprint"] != fingerprint || details.Retry["identity_id"] != ident.ID || details.Retry["attempt"] != float64(1) {
		t.Fatalf("a signed failure must offer the exact retry, HTTP %d reason=%s retry=%v", code, r.Reason, details.Retry != nil)
	}
	body := details.Retry
	proof, err := h.store.ListConnectorDeliveryReceiptsMatchingPage(ctx, h.tenant, ident.ID, r.IdempotencyKey+":verified", store.ZeroUUID, 2)
	if err != nil || len(proof) != 1 || proof[0].Status != "verify_failed" || proof[0].Fingerprint != fingerprint {
		t.Fatalf("expected a separate failed check: %d %v", len(proof), err)
	}
	checkPath := "/api/v1/connectors/deliveries/" + proof[0].ID
	checkCode, checkBody := secretsReq(t, h.servedHarness, http.MethodGet, checkPath, tok, nil)
	var check struct {
		Retry store.HostDeliveryRetry `json:"retry"`
	}
	if checkCode != http.StatusOK || json.Unmarshal(checkBody, &check) != nil || check.Retry.Fingerprint != fingerprint || check.Retry.TargetID != target.ID || check.Retry.Attempt != 1 {
		t.Fatal("the failed listener check did not lead to the same job")
	}
	if changeTarget {
		path = checkPath
	}
	retry(reader, "read-only", body, http.StatusForbidden)
	for k, v := range map[string]any{"target_id": ident.ID, "identity_id": target.ID, "fingerprint": old, "attempt": 2, "target_revision": ident.ID} {
		saved := body[k]
		body[k] = v
		retry(tok, "changed-"+k, body, http.StatusConflict)
		body[k] = saved
	}
	first := retry(tok, "repair", body, http.StatusAccepted)
	if !bytes.Equal(first, retry(tok, "repair", body, http.StatusAccepted)) {
		t.Fatal("repeat changed the acknowledgement")
	}
	retry(tok, "already-pending", body, http.StatusConflict)
	if scenario.renew {
		if n, err := h.srv.runLifecycleOnceAt(ctx, due.Add(time.Minute)); err != nil || n != 0 {
			t.Fatalf("overlapping renewal: queued=%d err=%v", n, err)
		}
		if got := rotation("failed"); got.ID != failed.ID || got.LatestEventSequence != failed.LatestEventSequence {
			t.Fatal("queueing retry rewrote the failed run")
		}
	}
	if pending := read(); pending.Reason != r.Reason || pending.Attempts != 1 || served() != old {
		t.Fatal("queueing lost the failed check")
	}
	code, raw = secretsReq(t, h.servedHarness, http.MethodGet, checkPath, tok, nil)
	var queued struct {
		Pending bool                     `json:"retry_pending"`
		Retry   *store.HostDeliveryRetry `json:"retry"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &queued) != nil || !queued.Pending || queued.Retry != nil {
		t.Fatal("the other receipt must see the pending retry without a second retry offer")
	}
	var requests int
	if err := h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == h.tenant && e.Type == orchestrator.EventHostDeliveryRetryRequested {
			requests++
			if e.Actor == nil || e.Actor.Subject != "delivery-responder" {
				t.Error("retry audit lost the authenticated operator")
			}
			if !bytes.Contains(e.Data, []byte(fingerprint)) || !bytes.Contains(e.Data, []byte(target.ID)) || !bytes.Contains(e.Data, []byte(ident.ID)) {
				t.Error("retry audit lost its binding")
			}
		}
		return nil
	}); err != nil || requests != 1 {
		t.Fatalf("retry audit requests=%d err=%v", requests, err)
	}
	if changeTarget {
		target.Name = "reconfigured"
		if _, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, target); err != nil {
			t.Fatal(err)
		}
		ch := &servedHostRelayChannel{client: h.client, identity: h.identity}
		jobs, err := ch.ClaimJobs(ctx, []string{agentJobKindEndpointRenew}, 1, 60)
		if err != nil || len(jobs) != 0 || served() != old {
			t.Fatalf("changed target claimed stale retry: jobs=%d err=%v", len(jobs), err)
		}
		retry(tok, "changed-after-queue", body, http.StatusConflict)
		return
	}
	server.SetReloadCheckInterval(time.Millisecond)
	if pass(transport.JobOutcomeVerified) != fingerprint || served() != fingerprint {
		t.Fatal("retry did not serve the exact certificate")
	}
	// The newest fact after recovery is the signed listener observation.
	// Check both it and the original delivery row that owns the host job.
	verified, found, err := h.store.LatestIdentityDeploymentReceipt(ctx, h.tenant, ident.ID)
	if err != nil || !found || verified.ID != proof[0].ID || verified.Status != "verified" || verified.Attempts != 2 || verified.Fingerprint != fingerprint || verified.BoundTargetID != target.ID {
		t.Fatalf("the listener check did not recover: %s, err=%v", verified.Status, err)
	}
	repaired, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, *r.OutboxID)
	if err != nil || repaired.OutboxID == nil || repaired.Fingerprint != fingerprint || repaired.BoundTargetID != target.ID {
		t.Fatalf("missing repaired delivery: %v", err)
	}
	if *repaired.OutboxID != *r.OutboxID || repaired.Attempts != 2 || repaired.ID != r.ID || repaired.Reason != "agent_delivered_and_verified" {
		t.Fatal("recovery must belong to the same job and receipt")
	}
	retry(tok, "already-repaired", body, http.StatusConflict)
	if got, err := h.store.GetIdentity(ctx, h.tenant, ident.ID); err != nil || got.Status != "deployed" {
		t.Fatalf("after retry: %s %v", got.Status, err)
	}
	if scenario.renew {
		if got := rotation("succeeded"); got.ID != failed.ID || got.LatestEventSequence <= failed.LatestEventSequence {
			t.Fatal("retry did not settle the original renewal with newer evidence")
		}
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		var jobs, certs int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination='endpoint.renew'),
 (SELECT count(*) FROM certificates WHERE tenant_id=$1 AND issuance_idempotency_key LIKE 'agentcsr:%')`, h.tenant).Scan(&jobs, &certs); err != nil {
			return err
		}
		if jobs != wantCount || certs != wantCount {
			t.Errorf("jobs=%d certificates=%d", jobs, certs)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
