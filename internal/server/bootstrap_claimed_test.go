// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/tenantnames"
)

// A Compose operator who claimed the stack in the browser names no workspace: the direct
// command reads the one the first administrator claimed. Before a claim it is the one that the
// first start registered, so a first token needs no browser. The command registers nothing.
func TestClaimedWorkspaceIsTheInstallationsOwn(t *testing.T) {
	unclaimed := newClaimLab(t)
	before := unclaimed.eventTypes(t)["tenant.registered"]
	first, count, err := unclaimed.h.store.SoleTenantID(t.Context())
	if err != nil || count != 1 {
		t.Fatalf("a new installation has %d workspaces: %v", count, err)
	}
	if got, err := resolveClaimedWorkspace(t.Context(), unclaimed.h.log, unclaimed.h.store); err != nil || got != first {
		t.Fatalf("unclaimed installation = %q %v, want the workspace of its first start, %q", got, err, first)
	}
	if after := unclaimed.eventTypes(t)["tenant.registered"]; after != before {
		t.Fatalf("naming the workspace registered %d more", after-before)
	}
	// A second workspace beside it would leave the built-in CA without names for either.
	err = admitHostTenant(t.Context(), unclaimed.h.store, tenantnames.Book{}, false)
	if !errors.Is(err, api.ErrUnassignedTenantNames) || !strings.Contains(err.Error(), "use --claimed instead of --tenant") {
		t.Fatalf("a second workspace on a new installation = %v, want it refused with the way to the first", err)
	}
	for name, admitted := range map[string]error{
		"with the operator's word":  admitHostTenant(t.Context(), unclaimed.h.store, tenantnames.Book{}, true),
		"with names for a customer": admitHostTenant(t.Context(), unclaimed.h.store, tenantnames.Book{File: tenantnames.Grants{first: {"example.test"}}}, false),
	} {
		if admitted != nil {
			t.Errorf("a second workspace %s = %v", name, admitted)
		}
	}
	// Two workspaces and no claim: nothing says which one is meant.
	if err := unclaimed.h.srv.orch.RegisterTenant(t.Context(), uuid.NewString(), "second", uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveClaimedWorkspace(t.Context(), unclaimed.h.log, unclaimed.h.store); !errors.Is(err, errNoClaimedWorkspace) {
		t.Fatalf("two unclaimed workspaces = %v, want an error", err)
	}

	claimed, tenant := claimedLab(t)
	got, err := resolveClaimedWorkspace(t.Context(), claimed.h.log, claimed.h.store)
	if err != nil || got != tenant {
		t.Fatalf("claimed install = %q %v, want %q", got, err, tenant)
	}
	if err := admitHostTenant(t.Context(), claimed.h.store, tenantnames.Book{}, false); err != nil {
		t.Fatalf("a second workspace beside a claimed one without certificates = %v", err)
	}
}

// The direct claimed path never starts a bundled database and never takes a
// workspace name alongside --claimed.
func TestClaimedTokenCreateNeedsExternalPostgreSQLAndNoTenant(t *testing.T) {
	cfg := config.Default()
	cfg.Postgres = config.Postgres{Mode: config.PostgresBundled}
	if _, _, err := RunClaimedTokenCreate(context.Background(), cfg, TokenCreateOptions{}); err == nil || !strings.Contains(err.Error(), "postgres.mode external") {
		t.Fatalf("bundled claimed token = %v", err)
	}
	cfg.Postgres = config.Postgres{Mode: config.PostgresExternal, DSN: "postgres://unused.invalid/none"}
	if _, _, err := RunClaimedTokenCreate(context.Background(), cfg, TokenCreateOptions{TenantID: "11111111-1111-4111-8111-111111111111"}); err == nil || !strings.Contains(err.Error(), "cannot specify a tenant") {
		t.Fatalf("claimed token with a tenant = %v", err)
	}
}
