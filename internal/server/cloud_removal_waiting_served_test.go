// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
)

// A removal that waits, because the account refuses it, can run days later. It
// leaves in place what was not there when it was reviewed: a value that somebody
// else wrote since, a copy that trstctl delivered again, and a value that it can
// no longer read.
func TestServedWaitingRemovalLeavesWhatCameLater(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{}, mayRead: true}
	var mayDelete, readRefused atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("X-Amz-Target")
		if strings.HasSuffix(action, ".DeleteSecret") && !mayDelete.Load() ||
			strings.HasSuffix(action, ".GetSecretValue") && readRefused.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"AccessDeniedException","Message":"not authorized to perform this action"}`) // #nosec G101 -- a made-up refusal of this test (CWE-798)
			return
		}
		account.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)})
	due := func() {
		t.Helper()
		driveSecretOutbox(t, h.servedHarness)
	}
	remove := func(name string) {
		t.Helper()
		var plan struct {
			Action     string `json:"action"`
			PlanDigest string `json:"plan_digest"`
		}
		raw := h.request(http.MethodPost, "/api/v1/cloud-footprint/removals/preview", "", map[string]any{"target": "aws", "name": name}, http.StatusOK)
		if err := json.Unmarshal(raw, &plan); err != nil || plan.Action != "delete" {
			t.Fatalf("preview of %s = %s", name, raw)
		}
		h.request(http.MethodPost, "/api/v1/cloud-footprint/removals", "remove-"+name, map[string]any{"target": "aws", "name": name, "plan_digest": plan.PlanDigest}, http.StatusAccepted)
		due()
	}
	ended := func(name, why string) {
		t.Helper()
		var state, reason string
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT state, error FROM secret_scoped_sync_deletes
			WHERE tenant_id = $1 AND remote_key = $2`, h.tenant, name).Scan(&state, &reason); err != nil {
			t.Fatal(err)
		}
		if state != "failed" || !strings.Contains(reason, why) {
			t.Errorf("removal of %s = %s %q, want ended with %q", name, state, reason, why)
		}
		rows, err := h.store.SystemPool().Query(t.Context(), `SELECT convert_from(payload, 'UTF8') FROM outbox
			WHERE tenant_id = $1 AND destination = 'notification.secret_sync'`, h.tenant)
		if err != nil {
			t.Fatal(err)
		}
		notices, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || !strings.Contains(strings.Join(notices, " "), "removal of "+name) {
			t.Errorf("nobody was told that the removal of %s ended: %v %v", name, notices, err)
		}
		if !h.hasEvent(t, "secret.scoped_sync.delete_failed") {
			t.Error("the history does not say that the removal ended")
		}
	}
	for _, name := range []string{"shop/db", "shop/api", "shop/web", "shop/done"} {
		h.request(http.MethodPost, "/api/v1/secrets/store", "value-"+name, map[string]any{"name": name, "value": "v-" + name}, http.StatusCreated)
		h.request(http.MethodPost, "/api/v1/secrets/syncs", "sync-"+name, map[string]any{"name": name, "target": "aws", "remote_key": name}, http.StatusOK)
		h.drain()
		if account.get(name) == nil {
			t.Fatalf("%s was not delivered", name)
		}
	}

	remove("shop/db")
	// Neither the history nor the queue holds the plain digest of the value: a short
	// secret could be guessed from it.
	plain := crypto.SHA256Hex([]byte("v-shop/db"))
	var leaked int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND position($2 in convert_from(payload, 'UTF8')) > 0`,
		h.tenant, plain).Scan(&leaked); err != nil || leaked != 0 {
		t.Errorf("%d queued commands hold the plain digest of the value: %v", leaked, err)
	}
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if bytes.Contains(e.Data, []byte(plain)) {
			t.Errorf("%s holds the plain digest of the value", e.Type)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	account.set("shop/db", map[string]string{"SecretString": "set by the team"}) // #nosec G101 -- a made-up value of this test (CWE-798)
	mayDelete.Store(true)
	due()
	if account.get("shop/db") == nil {
		t.Error("the waiting removal deleted the value that somebody else wrote since its preview")
	}
	ended("shop/db", "no longer the one the preview saw")

	mayDelete.Store(false)
	remove("shop/api")
	h.request(http.MethodPut, "/api/v1/secrets/store/shop/api", "rotate", map[string]any{"value": "second-value"}, http.StatusOK)
	h.request(http.MethodPost, "/api/v1/secrets/syncs", "sync-again", map[string]any{"name": "shop/api", "target": "aws", "remote_key": "shop/api"}, http.StatusOK)
	due()
	mayDelete.Store(true)
	due()
	if account.get("shop/api") == nil {
		t.Error("the waiting removal deleted the copy that trstctl delivered after it was asked for")
	}
	ended("shop/api", "delivered this key again")

	mayDelete.Store(false)
	remove("shop/web")
	readRefused.Store(true)
	mayDelete.Store(true)
	due()
	readRefused.Store(false)
	if account.get("shop/web") == nil {
		t.Error("the waiting removal deleted a value that it could not read")
	}
	ended("shop/web", "does not allow reading")

	// What is as it was reviewed is still removed once the right is there.
	mayDelete.Store(false)
	remove("shop/done")
	mayDelete.Store(true)
	due()
	if account.get("shop/done") != nil {
		t.Error("an unchanged copy was not removed after the right was granted")
	}
}
