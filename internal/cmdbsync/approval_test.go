// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// Exercise the public routes with real token subjects and the server's approval
// store. The worker talks only to a loopback ServiceNow stand-in.
func TestServedCMDBSyncApprovalAndStop(t *testing.T) {
	for _, tc := range []struct {
		name             string
		siteWideApproval bool
	}{
		{"approval_required_only_for_this_operation", false},
		{"site_wide_two_reviewers", true},
	} {
		t.Run(tc.name, func(t *testing.T) { exerciseCMDBApproval(t, tc.siteWideApproval) })
	}
}

func exerciseCMDBApproval(t *testing.T, siteWideApproval bool) {
	t.Helper()
	w := newWorld(t)
	key, err := kek.LoadOrCreate(filepath.Join(t.TempDir(), "deployment.kek"))
	w.must(err)
	t.Cleanup(key.Destroy)
	wrappers, err := tenantseal.NewLocalWrapperRegistry(nil)
	w.must(err)
	w.s.Crypto, err = tenantseal.NewAccess(w.st, key, wrappers)
	w.must(err)
	first := w.certificate("bound.example.test", nil)
	sn := startStandIn(t, "127.0.0.1:0")
	required := 0 // Use the installation's default when only this operation needs a reviewer.
	if siteWideApproval {
		required = 2
	}
	srv, err := server.Build(t.Context(), server.Deps{
		Store: w.st, Log: w.log, RequireApproval: siteWideApproval, RequiredApprovals: required, EnablePolicyGate: true,
		APIOptions: []api.Option{api.WithCMDBSync(w.s)},
	})
	w.must(err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)

	token := func(tenant, subject, role, scope string) []byte {
		t.Helper()
		_, err := w.orch.UpsertTenantMember(w.ctx, tenant, store.TenantMember{Subject: subject, Roles: []string{role}})
		w.must(err)
		until := time.Now().UTC().Add(time.Hour)
		actor := events.ContextWithActor(t.Context(), events.Actor{Subject: subject})
		_, material, err := w.orch.CreateAPIToken(actor, tenant, subject, []string{scope}, &until)
		w.must(err)
		t.Cleanup(func() { secret.Wipe(material) })
		return material
	}
	requester := token(w.tenant, "alice", "admin", "*")
	observer := token(w.tenant, "observer", "auditor", "connectors:read")
	other := uuid.NewString()
	w.must(w.orch.RegisterTenant(w.ctx, other, "Another", "register-other"))
	outsider := token(other, "alice", "admin", "*")

	exposesCredential := func(raw []byte) bool {
		return bytes.Contains(raw, []byte("stand-in-pass")) || bytes.Contains(raw, []byte("replacement-pass"))
	}
	claim := func(key, want string) {
		t.Helper()
		var status, binding string
		var result []byte
		var released bool
		w.must(w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(w.ctx, `SELECT status, request_binding, result,
				lease_holder IS NULL AND lease_expires_at IS NULL
				FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`,
				w.tenant, key).Scan(&status, &binding, &result, &released)
		}))
		defer secret.Wipe(result)
		if status != want || len(binding) != 64 || exposesCredential([]byte(binding)) || exposesCredential(result) {
			t.Fatalf("unexpected or sensitive idempotency record for %s", key)
		}
		if want == "bound" && (!released || len(result) != 0) {
			t.Fatal("pending review retained a lease or cached the denial")
		}
	}
	send := func(as []byte, method, path, idempotency string, body any, want int) []byte {
		t.Helper()
		var raw []byte
		if body != nil {
			var err error
			raw, err = json.Marshal(body)
			w.must(err)
			defer secret.Wipe(raw)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, ts.URL+path, bytes.NewReader(raw))
		w.must(err)
		req.Header.Set("Authorization", "Bearer "+secrettext.String(as))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idempotency)
		resp, err := ts.Client().Do(req)
		w.must(err)
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		w.must(err)
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, resp.StatusCode, want)
		}
		if exposesCredential(data) {
			t.Fatal("a response disclosed the write credential")
		}
		return data
	}
	post := func(as []byte, path, key string, body any, want int) []byte {
		t.Helper()
		return send(as, http.MethodPost, path, key, body, want)
	}
	conflict := func(method, path, key string, body any) {
		t.Helper()
		data := send(requester, method, path, key, body, http.StatusConflict)
		if !bytes.Contains(data, []byte("Idempotency-Key")) {
			t.Fatalf("expected an idempotency conflict for %s %s", method, path)
		}
	}
	const base = "/api/v1/cmdb-sync/instances"
	var configured Instance
	payload := struct {
		Settings
		Credential json.RawMessage `json:"credential"`
	}{Settings: w.settings(sn, "test"), Credential: json.RawMessage(`"stand-in-pass"`)}
	created := post(requester, base, "cmdb-request", payload, http.StatusCreated)
	if !bytes.Equal(created, post(requester, base, "cmdb-request", payload, http.StatusCreated)) {
		t.Fatal("create replay did not return the same result")
	}
	changed := payload
	changed.Credential = json.RawMessage(`"replacement-pass"`)
	conflict(http.MethodPost, base, "cmdb-request", changed)
	post(requester, base, "cmdb-request", nil, http.StatusBadRequest)
	claim("cmdb-request", "completed")
	w.must(json.Unmarshal(created, &configured))
	if configured.State != StateDraft || configured.ID == "" {
		t.Fatal("new instance must start as a draft")
	}
	instance := base + "/" + configured.ID
	for _, tc := range []struct {
		path, key     string
		body, changed any
	}{
		{instance, "cmdb-update", payload, changed},
		{instance + "/credential", "cmdb-secret", map[string]any{"credential": payload.Credential}, map[string]any{"credential": changed.Credential}},
	} {
		once := send(requester, http.MethodPut, tc.path, tc.key, tc.body, http.StatusOK)
		if !bytes.Equal(once, send(requester, http.MethodPut, tc.path, tc.key, tc.body, http.StatusOK)) {
			t.Fatal("update replay did not return the same result")
		}
		conflict(http.MethodPut, tc.path, tc.key, tc.changed)
		claim(tc.key, "completed")
	}
	reason := map[string]string{"reason": "Keep the approved table in sync with certificate inventory"}
	post(observer, instance+"/enable", "deny-access", reason, http.StatusForbidden)
	post(outsider, instance+"/enable", "deny-other-tenant", reason, http.StatusNotFound)
	post(requester, instance+"/enable", "missing-preview", reason, http.StatusConflict)
	post(requester, instance+"/preview", "cmdb-preview", nil, http.StatusOK)
	pending := regexp.MustCompile(`request_id=([0-9a-f-]+) intent_digest=(sha256:[0-9a-f]+)`)
	if !siteWideApproval {
		none := post(requester, instance+"/enable", "no-reviewer", reason, http.StatusForbidden)
		if pending.Match(none) || !bytes.Contains(none, []byte("different reviewer")) {
			t.Fatal("without a reviewer the response must say who can approve the export")
		}
		_, err := w.orch.SetSingleOperator(w.ctx, w.tenant, true, "alice")
		w.must(err)
		// Check the decision itself too. The other reviewer could have
		// left the tenant after an earlier request had been created.
		standing := func(kind, action string) bool {
			t.Helper()
			var allowed bool
			w.must(w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
				var err error
				allowed, err = w.st.RequestSingleOperatorStandingTx(w.ctx, tx, "alice", store.OperationApprovalRequest{
					TenantID: w.tenant, ResourceKind: kind, Action: action, ResourceID: configured.ID,
				})
				return err
			}))
			return allowed
		}
		if !standing("member_role", "assign") || standing("cmdb_sync_instance", "enable") {
			t.Fatal("only the ServiceNow export must still require another reviewer here")
		}
		denied := post(requester, instance+"/enable", "no-independent-reviewer", reason, http.StatusForbidden)
		if pending.Match(denied) || w.instance(configured.ID).State != StateDraft {
			t.Fatal("the sole operator could decide their own export")
		}
	}
	reviewer := token(w.tenant, "bob", "admin", "*")
	var additional []byte
	if siteWideApproval {
		additional = token(w.tenant, "carol", "admin", "*")
	}
	// Incorrect input can be corrected on the same key. A pending approval
	// already has an effect and must reserve the key without caching a denial.
	post(requester, instance+"/enable", "cmdb-enable", map[string]string{}, http.StatusBadRequest)
	request := post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusForbidden)
	claim("cmdb-enable", "bound")
	if !bytes.Equal(pending.Find(request), pending.Find(post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusForbidden))) {
		t.Fatal("the exact retry does not refer to the same pending approval")
	}
	changedReason := map[string]string{"reason": "Replace the reason already under review"}
	conflict(http.MethodPost, instance+"/enable", "cmdb-enable", changedReason)
	details := pending.FindSubmatch(request)
	if details == nil {
		t.Fatal("no pending approval in response")
	}
	approval := "/api/v1/approval-requests/" + string(details[1]) + "/approvals"
	vote := map[string]string{"intent_digest": string(details[2]), "reason": "Checked the exact instance, table and field mapping"}
	post(requester, approval, "self", vote, http.StatusForbidden)
	w.run()
	if sn.written() != 0 || w.instance(configured.ID).State != StateDraft {
		t.Fatal("the requester alone enabled writes")
	}

	post(reviewer, approval, "second-person", vote, http.StatusOK)
	if siteWideApproval {
		post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusForbidden)
		if w.instance(configured.ID).State != StateDraft || sn.written() != 0 {
			t.Fatal("one reviewer overrode the site's two-reviewer policy")
		}
		post(additional, approval, "additional-reviewer", vote, http.StatusOK)
	} else {
		// A different replica is editing the same instance. The approved request
		// must wait for the edit to finish, without spending the approval.
		w.must(w.st.WithRecordEditLock(w.ctx, w.tenant, "cmdb-sync:"+configured.ID, func(context.Context) error {
			post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusConflict)
			return nil
		}))
		if w.instance(configured.ID).State != StateDraft || sn.written() != 0 {
			t.Fatal("writes began during a concurrent edit")
		}
	}
	claim("cmdb-enable", "bound")
	enabled := post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusOK)
	claim("cmdb-enable", "completed")
	if !bytes.Equal(enabled, post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusOK)) {
		t.Fatal("enable replay did not return the same result")
	}
	conflict(http.MethodPost, instance+"/enable", "cmdb-enable", changedReason)
	w.run()
	w.run()
	if w.instance(configured.ID).State != StateEnabled || sn.written() != 1 || only(t, sn)["fingerprint"] != first.Fingerprint {
		t.Fatal("the approved change must reach the instance exactly once, including retries")
	}

	// Reusing the keep command for the opposite decision cannot change ownership.
	sn.edit(only(t, sn)["sys_id"], "state", "retired")
	w.ahead += 2 * time.Hour
	w.run()
	items := w.items(configured.ID)
	if len(items) != 1 || items[0].Status != StatusConflict {
		t.Fatal("expected a field conflict")
	}
	decide := instance + "/items/" + items[0].ItemID + "/decide"
	decision := Decision{Field: "state", Decision: DecideKeep, Reason: "Keep local ownership"}
	kept := post(requester, decide, "cmdb-decide", decision, http.StatusOK)
	if !bytes.Equal(kept, post(requester, decide, "cmdb-decide", decision, http.StatusOK)) {
		t.Fatal("decision replay did not return the same result")
	}
	decision.Decision = DecideOverwrite
	conflict(http.MethodPost, decide, "cmdb-decide", decision)
	if w.items(configured.ID)[0].Kept["state"] != "retired" || sn.written() != 1 {
		t.Fatal("conflicting retry changed an approved field or wrote to ServiceNow")
	}

	// A stop after scheduling takes effect before delivery. The earlier approval
	// cannot be spent again to send the pending certificate.
	w.certificate("bound.example.test", &first)
	w.must(w.s.ScheduleDue(w.ctx))
	if passes := pendingCMDBPasses(w); len(passes) != 1 || passes[configured.ID] == "" {
		t.Fatal("missing pending renewal pass")
	}
	post(requester, instance+"/disable", "stop", nil, http.StatusOK)
	if !bytes.Equal(enabled, post(requester, instance+"/enable", "cmdb-enable", reason, http.StatusOK)) {
		t.Fatal("a stale retry lost the original receipt")
	}
	w.run()
	if w.instance(configured.ID).State != StateOff || sn.written() != 1 || only(t, sn)["fingerprint"] != first.Fingerprint {
		t.Fatal("queued pass ignored the stop")
	}
	post(requester, instance+"/preview", "cmdb-preview-again", nil, http.StatusOK)
	blocked := post(requester, instance+"/enable", "cmdb-enable-fresh", reason, http.StatusForbidden)
	fresh := pending.FindSubmatch(blocked)
	if fresh == nil || bytes.Equal(fresh[1], details[1]) {
		t.Fatal("missing fresh approval after disable")
	}
	w.run()
	if sn.written() != 1 || w.instance(configured.ID).State == StateEnabled {
		t.Fatal("previous approval reactivated writes")
	}
	w.must(w.log.Replay(w.ctx, 0, func(event events.Event) error {
		if exposesCredential(event.Data) {
			return errors.New("credential present in recorded event")
		}
		return nil
	}))
}

// A vote covers exactly the scope the reviewer saw and the period since
// the last stop. Even a new preview cannot extend that vote.
func TestCMDBApprovalRejectsChangedScopeAndNewStop(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	id := w.configure(sn, w.settings(sn, "reviewed")).ID
	_, err := w.s.Disable(w.ctx, w.tenant, id)
	w.must(err)
	preview := func() Instance {
		t.Helper()
		_, err := w.s.Preview(w.ctx, w.tenant, id)
		w.must(err)
		i, _, err := w.s.ReadyToEnable(w.ctx, w.tenant, id)
		w.must(err)
		return i
	}
	refused := func(old Instance) {
		t.Helper()
		_, err := w.s.EnableApproved(w.ctx, w.tenant, old)
		var conflict refusal
		if !errors.As(err, &conflict) || conflict.status != http.StatusConflict || w.instance(id).State != StateOff {
			t.Fatalf("stale approval must leave the instance off with a conflict, got %v", err)
		}
	}
	before := preview()
	edited := before.Settings
	edited.Scope.IncludeImported = true
	_, err = w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: edited}, false, true)
	w.must(err)
	current := preview()
	refused(before)
	w.approveWrites(id)
	_, err = w.s.EnableApproved(w.ctx, w.tenant, current)
	w.must(err)
	_, err = w.s.Disable(w.ctx, w.tenant, id)
	w.must(err)
	preview()
	refused(current)
	w.run()
	if sn.written() != 0 {
		t.Fatal("a stale decision reached the remote instance")
	}
}
