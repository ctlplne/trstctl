// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// After going back, the certificate that the site serves is the current one of the inventory
// and the one that was taken back is not, so the site can be moved a second time.
func TestServedASiteThatWasTakenBackCanMoveAgain(t *testing.T) {
	for _, way := range []string{"move taken back, moved again", "failed install taken back, moved again",
		"one destination rolled back, moved again", "one destination rolled back, delivered again", "restore not yet settled, moved again"} {
		t.Run(way, func(t *testing.T) { runWayBack(t, way) })
	}
}

// Every way back from a move leaves the site renewed: a move to another authority, a way
// back, and then the renewal that falls due is issued by the authority of before. The
// replacement is not renewed, and revoking it leaves the original's certificate alone.
func TestServedEveryWayBackKeepsTheSiteRenewed(t *testing.T) {
	for _, way := range []string{"move taken back", "one destination rolled back", "failed install taken back", "failed install left alone",
		"listener check failed",
		"move taken back after a late confirmation"} {
		t.Run(way, func(t *testing.T) { runWayBack(t, way) })
	}
}

func runWayBack(t *testing.T, way string) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew, "connector.rollback"}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "back-operator", "identities:read", "identities:write", "certs:issue", "certs:read", "certs:write",
		"certs:revoke", "connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read",
		"discovery:read", "lifecycle:read", "lifecycle:write", "issuers:read", "issuers:write", "secrets:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "back-reviewer", "approvals:review", "certs:issue", "certs:read", "issuers:read", "issuers:write")
	seq := 0
	call := func(method, path string, input any, want int, out any) {
		t.Helper()
		seq++
		status, body := secretsReqKey(t, h.servedHarness, method, path, operator, "way-back-"+strconv.Itoa(seq), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	dispatch := func() {
		t.Helper()
		for {
			dispatched, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler,
				orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue", "ca.renew", "revocation.publish"}})
			if err != nil {
				t.Fatalf("dispatch: %v", err)
			}
			if !dispatched {
				return
			}
		}
	}
	// host plays the enrolled host for one installation and returns what it was given.
	host := func(outcome string) string {
		t.Helper()
		dispatch()
		claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 300})
		if err != nil || len(claimed.Jobs) != 1 {
			t.Fatalf("claimed %+v host jobs, want 1: %v", claimed, err)
		}
		job := claimed.Jobs[0]
		var intent RelayDeployIntent
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			t.Fatal(err)
		}
		key, err := crypto.GenerateHostSubjectKey(intent.VerifyServerName, []string{intent.VerifyServerName})
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
		if err != nil {
			t.Fatal(err)
		}
		detail, digest := simulatedHostVerification(t, h, job, signed.Fingerprint, outcome)
		identity := h.identity.Identity()
		var record custody.Record
		fingerprint := ""
		// A host that installed it reports its key, also when the listener check then failed.
		if outcome != transport.JobOutcomeFailed {
			record = custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageFile, Exportable: custody.Exportable, GeneratedBy: identity.CommonName()}
			fingerprint = signed.Fingerprint
		}
		report, err := transport.SignedReportWithCustody(identity, identity.TenantID(), identity.CommonName(), job.JobID, job.Attempt,
			outcome, detail, digest, fingerprint, record, time.Now().UTC().Unix())
		if err != nil {
			t.Fatal(err)
		}
		if result, err := h.client.ReportJobResult(ctx, report); err != nil || !result.Accepted {
			t.Fatalf("report: %+v %v", result, err)
		}
		return signed.Fingerprint
	}
	restore := func() {
		t.Helper()
		claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.rollback"}, Limit: 1, LeaseSeconds: 300})
		if err != nil || len(claimed.Jobs) != 1 {
			t.Fatalf("claimed %+v restores, want 1: %v", claimed, err)
		}
		identity := h.identity.Identity()
		report, err := transport.SignedReport(identity, identity.TenantID(), identity.CommonName(), claimed.Jobs[0].JobID, claimed.Jobs[0].Attempt,
			transport.JobOutcomeExecuted, "", "", time.Now().UTC().Unix())
		if err != nil {
			t.Fatal(err)
		}
		if result, err := h.client.ReportJobResult(ctx, report); err != nil || !result.Accepted {
			t.Fatalf("report restore: %+v %v", result, err)
		}
	}

	spec := map[string]any{"common_name": "way back root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"back.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h.servedHarness, operator, "create_root", "", spec, 1, "back-root-ceremony")
	approveCACeremony(t, h.servedHarness, reviewer, ceremony.ID, 1, "back-root-approve")
	root := createRootCA(t, h.servedHarness, operator, ceremony.ID, spec, "back-root-create")

	var owner, target struct {
		ID string `json:"id"`
	}
	const name = "pay.back.test"
	call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "web platform"}, http.StatusCreated, &owner)
	call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": name, "connector": "nginx", "enabled": true,
		"config": map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": agentID, "profile": "default",
			"cert_path": "/etc/nginx/pay.crt", "key_path": "/etc/nginx/pay.key", "verify_address": "127.0.0.1:1443", "verify_server_name": name}},
		http.StatusCreated, &target)
	request := map[string]any{"owner_id": owner.ID, "identity_name": name, "target_id": target.ID,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "first issuance"}
	var preview struct {
		Fingerprint string `json:"request_fingerprint"`
	}
	call(http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", request, http.StatusOK, &preview)
	request["preview_fingerprint"] = preview.Fingerprint
	call(http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", request, http.StatusCreated, nil)
	outcome := transport.JobOutcomeVerified
	if way == "move taken back after a late confirmation" {
		// The listener did not answer with the new certificate at first and did later.
		outcome = transport.JobOutcomeVerifyFailed
	}
	first := host(outcome)
	if outcome == transport.JobOutcomeVerifyFailed {
		identities, err := h.store.ListIdentities(ctx, h.tenant)
		if err != nil || len(identities) != 1 {
			t.Fatalf("identities: %+v %v", identities, err)
		}
		if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{IdentityID: &identities[0].ID,
			Destination: "connector.deploy", Connector: "nginx", Target: name, Fingerprint: first,
			Status: "verified", IdempotencyKey: "way-back-confirmed-later"}); err != nil {
			t.Fatal(err)
		}
		if identity, err := h.store.GetIdentity(ctx, h.tenant, identities[0].ID); err != nil {
			t.Fatal(err)
		} else if identity.Status != string(orchestrator.StateDeployed) {
			if err := h.srv.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateDeployed, "the listener serves it"); err != nil {
				t.Fatal(err)
			}
		}
		// Nothing is left to deliver: the host installed the certificate already.
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE outbox SET status = 'delivered', delivered_at = now()
				WHERE tenant_id = $1 AND destination = 'connector.deploy' AND status = 'pending'`, h.tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	original, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, first)
	if err != nil {
		t.Fatal(err)
	}

	move := map[string]any{"issuer": original.Issuer, "to_issuer": map[string]any{"source": "private", "id": root.ID},
		"owner_id": owner.ID, "reason": "the contract ends"}
	var reviewed struct {
		Digest  string `json:"digest"`
		Movable int    `json:"movable"`
	}
	call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", move, http.StatusOK, &reviewed)
	if reviewed.Movable != 1 {
		t.Fatalf("movable %d", reviewed.Movable)
	}
	move["preview_digest"] = reviewed.Digest
	type view struct {
		ID      string `json:"id"`
		WayBack string `json:"way_back"`
		Sites   []struct {
			State       string `json:"state"`
			IdentityID  string `json:"identity_id"`
			CanRollback bool   `json:"can_rollback"`
			Unused      *struct {
				IdentityID string `json:"identity_id"`
				Serial     string `json:"serial"`
			} `json:"unused_certificate"`
		} `json:"sites"`
	}
	var moved view
	call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", move, http.StatusCreated, &moved)
	way, again := strings.CutSuffix(way, ", moved again")
	way, redelivered := strings.CutSuffix(way, ", delivered again")
	second := ""
	installed := way == "restore not yet settled" || way == "move taken back" || way == "one destination rolled back" || way == "move taken back after a late confirmation"
	if installed {
		second = host(transport.JobOutcomeVerified)
	} else if way == "listener check failed" {
		host(transport.JobOutcomeVerifyFailed)
	} else {
		host(transport.JobOutcomeFailed)
	}
	call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/"+moved.ID, nil, http.StatusOK, &moved)
	replacement := moved.Sites[0].IdentityID
	var source struct {
		ID string `json:"id"`
	}
	identities, err := h.store.ListIdentities(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, identity := range identities {
		if identity.ID != replacement {
			source.ID = identity.ID
		}
	}

	if way == "restore not yet settled" {
		// The receipt of the restore is recorded and the program stops before it records what
		// that changed. The next sweep does it, once.
		d, err := h.srv.issuanceDispatch()
		if err != nil {
			t.Fatal(err)
		}
		if err := d.recordConnectorDelivery(ctx, h.tenant, connectorDeliveryEvidence{IdentityID: &replacement, Destination: "connector.rollback",
			Connector: "nginx", Target: name, Fingerprint: first, IdempotencyKey: "way-back-unsettled", Attempts: 1}, "rolled_back", "rolled_back"); err != nil {
			t.Fatal(err)
		}
		recorded := eventCount(t, h.log, h.tenant, projections.EventCertificateInServiceAgain)
		if got, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, second); err != nil || got.Status != "active" || recorded != 0 {
			t.Fatalf("before the sweep: %+v, %d events, %v", got, recorded, err)
		}
		for range 2 {
			if _, err := h.srv.runLifecycleOnceAt(ctx, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
		}
		if got := eventCount(t, h.log, h.tenant, projections.EventCertificateInServiceAgain); got != 1 {
			t.Fatalf("the sweep recorded what the restore changed %d times", got)
		}
	}

	switch way {
	case "move taken back", "move taken back after a late confirmation", "failed install taken back":
		if !moved.Sites[0].CanRollback {
			t.Fatalf("the site cannot be taken back: %+v", moved.Sites[0])
		}
		var back view
		call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+moved.ID+"/rollback", map[string]any{"reason": "a client does not trust it"}, http.StatusOK, &back)
		if way != "failed install taken back" {
			restore()
		}
		call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/"+moved.ID, nil, http.StatusOK, &back)
		if back.Sites[0].State != "rolled_back" || back.WayBack == "" {
			t.Fatalf("after going back: %+v", back)
		}
		if installed && (back.Sites[0].Unused == nil || back.Sites[0].Unused.IdentityID != replacement) {
			t.Fatalf("the certificate from the new authority is not offered for revocation: %+v", back.Sites[0])
		}
	case "one destination rolled back":
		call(http.MethodPost, "/api/v1/connectors/targets/"+target.ID+"/rollback",
			map[string]any{"identity_id": replacement, "reason": "a client does not trust it"}, http.StatusOK, nil)
		restore()
	}

	status := func(fingerprint string) string {
		t.Helper()
		certificate, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return certificate.Status
	}
	if redelivered {
		// The same certificate is installed again and confirmed, so it is the current one again.
		if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{IdentityID: &replacement,
			Destination: "connector.deploy", Connector: "nginx", Target: name, Fingerprint: second,
			Status: "verified", IdempotencyKey: "way-back-installed-again"}); err != nil {
			t.Fatal(err)
		}
		if status(second) != "active" || status(first) != "superseded" {
			t.Fatalf("after installing it again: %s, and the certificate of before %s", status(second), status(first))
		}
		return
	}
	if again {
		// A rebuild from the log gives the inventory that the live path wrote.
		sameAfterRebuild(t, h.srv, h.store, h.log, h.tenant)
		// The receipt is in the log and the record of what it restored is not, as after a stop
		// between the two: the next pass writes it, once.
		recorded := eventCount(t, h.log, h.tenant, projections.EventCertificateInServiceAgain)
		if err := h.srv.orch.RecordRestoredByRollback(ctx, h.tenant, replacement, name, first); err != nil {
			t.Fatal(err)
		}
		if got := eventCount(t, h.log, h.tenant, projections.EventCertificateInServiceAgain); got != recorded {
			t.Fatalf("recording it again appended %d more events", got-recorded)
		}
		var takenBack string
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT fingerprint FROM certificates WHERE tenant_id = $1 AND fingerprint <> $2 AND $2 <> ''
				AND subject <> issuer AND issuer <> $3 ORDER BY created_at DESC LIMIT 1`, h.tenant, first, original.Issuer).Scan(&takenBack)
		}); err != nil {
			t.Fatal(err)
		}
		if status(first) != "active" || status(takenBack) != "superseded" {
			t.Fatalf("after going back the served certificate is %s and the one taken back is %s", status(first), status(takenBack))
		}
		var left struct {
			Certificates []struct {
				IdentityID string `json:"identity_id"`
			} `json:"certificates"`
		}
		call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/"+moved.ID+"/leftovers", nil, http.StatusOK, &left)
		if way != "one destination rolled back" && way != "restore not yet settled" && (len(left.Certificates) != 1 || left.Certificates[0].IdentityID != replacement) {
			t.Fatalf("what is left of the move: %+v", left)
		}
		delete(move, "preview_digest")
		var second struct {
			Digest  string `json:"digest"`
			Movable int    `json:"movable"`
			Items   []struct {
				Reason string `json:"reason"`
			} `json:"items"`
		}
		call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", move, http.StatusOK, &second)
		if second.Movable != 1 {
			t.Fatalf("the site cannot move again: %+v", second)
		}
		move["preview_digest"] = second.Digest
		var secondMove view
		call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", move, http.StatusCreated, &secondMove)
		if secondMove.ID == moved.ID {
			t.Fatal("the second move continued the one that was taken back")
		}
		fingerprint := host(transport.JobOutcomeVerified)
		call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/"+secondMove.ID, nil, http.StatusOK, &secondMove)
		if secondMove.Sites[0].State != "served" || status(fingerprint) != "active" {
			t.Fatalf("the second move: %+v new=%s", secondMove.Sites, status(fingerprint))
		}
		return
	}

	due := original.NotAfter.Add(-30 * time.Minute)
	var plan struct {
		Items []struct {
			IdentityID string `json:"identity_id"`
			Source     string `json:"renewal_source"`
		} `json:"items"`
	}
	planned := func() string {
		t.Helper()
		call(http.MethodGet, "/api/v1/lifecycle/automation-plan", nil, http.StatusOK, &plan)
		for _, item := range plan.Items {
			if item.IdentityID == source.ID {
				return item.Source
			}
		}
		return ""
	}
	if way == "one destination rolled back" {
		if queued, err := h.srv.runLifecycleOnceAt(ctx, due); err != nil || queued != 0 {
			t.Fatalf("a rolled back destination holds renewal: queued=%d err=%v", queued, err)
		}
		if got := planned(); got != "paused_by_operator_rollback" {
			t.Fatalf("the plan says %q for the held site: %+v", got, plan.Items)
		}
		call(http.MethodPost, "/api/v1/identities/"+source.ID+"/renewal/resume", map[string]any{"target_id": target.ID}, http.StatusOK, nil)
	}
	if queued, err := h.srv.runLifecycleOnceAt(ctx, due); err != nil || queued != 1 {
		t.Fatalf("the site is not renewed after going back: queued=%d err=%v plan=%q", queued, err, planned())
	}
	renewed := host(transport.JobOutcomeVerified)
	certificate, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, renewed)
	if err != nil || certificate.Issuer != original.Issuer {
		t.Fatalf("renewed by %q, want the authority of before %q: %v", certificate.Issuer, original.Issuer, err)
	}
	if got, err := h.store.GetIdentity(ctx, h.tenant, source.ID); err != nil || got.Status != "deployed" {
		t.Fatalf("original after renewal: %+v %v", got, err)
	}

	// Revoking the replacement revokes its own certificates and no certificate of the site.
	call(http.MethodPost, "/api/v1/identities/"+replacement+"/transitions", map[string]any{"to": "revoked", "reason": "keyCompromise"}, http.StatusOK, nil)
	dispatch()
	for _, fingerprint := range []string{first, renewed} {
		certificate, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, fingerprint)
		if err != nil || certificate.Status == "revoked" || strings.TrimSpace(certificate.RevocationReason) != "" {
			t.Fatalf("revoking the replacement revoked a certificate of the original: %+v %v", certificate, err)
		}
	}
}
