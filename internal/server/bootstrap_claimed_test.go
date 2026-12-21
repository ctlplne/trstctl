// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A Compose operator who claimed the stack in the browser names no workspace:
// the direct command reads the one the first administrator claimed. Before a
// claim there is nothing to name, and the command registers nothing.
func TestClaimedWorkspaceResolvesOnlyAnExistingClaim(t *testing.T) {
	unclaimed := newClaimLab(t)
	before := unclaimed.eventTypes(t)["tenant.registered"]
	if _, err := resolveClaimedWorkspace(t.Context(), unclaimed.h.log, unclaimed.h.store); err == nil || !strings.Contains(err.Error(), "no unique claimed workspace") {
		t.Fatalf("unclaimed install = %v, want no unique claimed workspace", err)
	}
	if after := unclaimed.eventTypes(t)["tenant.registered"]; after != before {
		t.Fatalf("resolving a claim registered %d workspaces", after-before)
	}
	claimed, tenant := claimedLab(t)
	got, err := resolveClaimedWorkspace(t.Context(), claimed.h.log, claimed.h.store)
	if err != nil || got != tenant {
		t.Fatalf("claimed install = %q %v, want %q", got, err, tenant)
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
