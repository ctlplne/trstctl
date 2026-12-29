// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/hostadmin"
	"trstctl.com/trstctl/internal/projections"
)

// A passphrase reset made on the host of a customer that its own people hold ends in their
// history, on their Home page and as a notice to them.
func TestHostPassphraseResetInAHeldCustomerTellsTheCustomer(t *testing.T) {
	lab, tenant := claimedLab(t)
	ctx := t.Context()
	if _, err := lab.h.store.SystemPool().Exec(ctx, `INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at)
		VALUES ($1, 'acme', 'Acme', 'active', now(), now())`, tenant); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.TLS.InternalStateFile = filepath.Join(t.TempDir(), "server.pem")
	reset := hostadmin.Request{Operation: hostadmin.LocalReset, Username: claimUser, HostUser: "ops", HostName: "msp-host",
		IdempotencyKey: uuid.NewString()}
	if _, link, err := lab.h.srv.runHostCommand(ctx, cfg, reset); err == nil || len(link) != 0 || !strings.Contains(err.Error(), "Add --reason") {
		t.Fatalf("a reset without a reason = %v", err)
	}
	reset.Reason, reset.IdempotencyKey = "locked out after holiday", uuid.NewString()
	_, link, err := lab.h.srv.runHostCommand(ctx, cfg, reset)
	defer secret.Wipe(link)
	if err != nil || len(link) == 0 {
		t.Fatalf("reset with a reason: %v", err)
	}

	var history []string
	if err := lab.h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == tenant && e.Type == projections.EventProviderHostAction && e.Actor != nil {
			history = append(history, e.Actor.Subject+" "+string(e.Data))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || !strings.HasPrefix(history[0], "ops@msp-host (provider) ") || !strings.Contains(history[0], "locked out after holiday") {
		t.Fatalf("history = %q", history)
	}
	token := seedAPITokenWithScopes(t, lab.h.store, tenant, []string{"*"})
	status, home := lab.get(t, "/api/v1/tenant/provider-permissions", token)
	if status != http.StatusOK || !strings.Contains(string(home), `"local_signin_reset"`) || !strings.Contains(string(home), "locked out after holiday") {
		t.Fatalf("the customer's Home reads %d %s", status, home)
	}
	var notices int
	if err := lab.h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1
		AND idempotency_key LIKE 'provider:host-action:%'
		AND convert_from(payload, 'UTF8') LIKE '%passphrase reset link%'`, tenant).Scan(&notices); err != nil {
		t.Fatal(err)
	}
	if notices != 1 {
		t.Fatalf("notices to the customer = %d", notices)
	}
}

// The running control plane says why it refuses a host token there, and does not call the
// outcome unknown.
func TestHostTokenInAHeldCustomerWithoutAReasonSaysWhy(t *testing.T) {
	lab, tenant := claimedLab(t)
	if _, err := lab.h.store.SystemPool().Exec(t.Context(), `INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at)
		VALUES ($1, 'acme', 'Acme', 'active', now(), now())`, tenant); err != nil {
		t.Fatal(err)
	}
	_, raw, err := lab.h.srv.runHostCommand(t.Context(), config.Default(), hostadmin.Request{Operation: hostadmin.TokenCreate,
		TenantID: tenant, TenantName: "existing", Subject: "ops", IdempotencyKey: uuid.NewString()})
	defer secret.Wipe(raw)
	if err == nil || len(raw) != 0 || !strings.Contains(err.Error(), "Add --reason") {
		t.Fatalf("a token without a reason = %v", err)
	}
}
