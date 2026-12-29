// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
)

// The leader is killed while it issues a certificate. It leaves the request leased and its
// idempotency claim open, which held up every request of the tenant for 52 seconds and that
// one for two minutes. A new leader goes on with it at once, and it still gets one certificate.
func TestServedANewLeaderGoesOnWithAnInterruptedIssuance(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue")
	owner := servedCreateID(t, h, token, "takeover-owner", "/api/v1/owners", map[string]any{"kind": "service", "name": "takeover-owner"})
	request := func(name string) string {
		t.Helper()
		id := servedCreateID(t, h, token, "identity-"+name, "/api/v1/identities", map[string]any{
			"kind": "x509_certificate", "name": name + ".example.test", "owner_id": owner,
		})
		if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, "issue-"+name,
			map[string]any{"to": "issued"}); status != http.StatusOK {
			t.Fatalf("request %s: %d %s", name, status, body)
		}
		return id
	}
	request("interrupted")
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			WITH held AS (
			  UPDATE outbox SET status = 'processing', attempts = 1, worker_id = 'killed', lease_until = now() + interval '30 seconds'
			   WHERE tenant_id = $1 AND destination = 'ca.issue' RETURNING idempotency_key)
			INSERT INTO idempotency_keys (tenant_id, key, status, request_binding)
			SELECT $1, 'issue:' || idempotency_key, 'pending', '' FROM held`, h.tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	request("next")

	h.srv.takeOverInterruptedWork(ctx)
	began := time.Now()
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	// Waiting for the old claim alone would take 20 seconds, its lease 30.
	if took := time.Since(began); took > 15*time.Second {
		t.Fatalf("the new leader went on after %s", took)
	}
	for _, name := range []string{"interrupted", "next"} {
		var certificates int
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM certificates WHERE tenant_id = $1 AND $2 = ANY(sans)`,
				h.tenant, name+".example.test").Scan(&certificates)
		}); err != nil {
			t.Fatal(err)
		}
		if certificates != 1 {
			t.Fatalf("%s has %d certificates, want 1", name, certificates)
		}
	}
}
