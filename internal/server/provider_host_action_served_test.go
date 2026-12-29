// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// A token that a provider's host makes in a customer that its own people hold needs a reason, ends
// within the limit, and is seen there: in the history, on Home and as a notice to administrators.
func TestProviderHostTokenIsSeenByTheCustomer(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "Held customer")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO provider_tenants(tenant_id,slug,name,status,created_at,updated_at)
			VALUES($1,'held','Held','active',now(),now())`, h.tenant); err != nil {
			return err
		}
		return h.store.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: h.tenant, Subject: "alice@customer.test",
			Email: "alice@customer.test", Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	reader := seedServedAPIToken(t, ctx, h.store, h.tenant, "reader", []string{"access:read"})
	command := func(reason string) bootstrapTokenCommand {
		ends := time.Now().Add(90 * 24 * time.Hour)
		return bootstrapTokenCommand{TokenCreateOptions: TokenCreateOptions{TenantID: h.tenant, Subject: "pia@msp.example",
			Scopes: []string{"certs:read"}, Reason: reason, HostUser: "pia", HostName: "msp-host"}, expiresAt: &ends}
	}
	if _, err := mintBootstrapToken(ctx, h.store, h.srv.orch, command(""), false); err == nil || !strings.Contains(err.Error(), "--reason") {
		t.Fatalf("a token was made without a reason: %v", err)
	}
	raw, err := mintBootstrapToken(ctx, h.store, h.srv.orch, command("renew the web certificate"), false)
	if err != nil {
		t.Fatal(err)
	}
	secret.Wipe(raw)
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/tenant/provider-permissions", reader, nil)
	for _, want := range []string{`"action":"token_create"`, `"by":"pia@msp-host"`, `"reason":"renew the web certificate"`, `"certs:read"`, `"expires_at"`} {
		if status != http.StatusOK || !strings.Contains(string(body), want) {
			t.Fatalf("the customer does not see %s: %d %s", want, status, body)
		}
	}
	var payload string
	var ends time.Time
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT convert_from(payload,'UTF8') FROM outbox WHERE tenant_id=$1 AND idempotency_key LIKE 'provider:host-action:%'`, h.tenant).Scan(&payload); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE tenant_id=$1 AND subject='pia@msp.example'`, h.tenant).Scan(&ends)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, "alice@customer.test") || !strings.Contains(payload, "renew the web certificate") {
		t.Fatalf("the notice to the administrators = %s", payload)
	}
	if ends.After(time.Now().Add(25 * time.Hour)) {
		t.Fatalf("the token ends %v, more than a day away", ends)
	}
}
