// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// C0193: a locally minted token takes the deployment's API token lifetime
// limit unless a shorter lifetime is named; a longer one is refused, and only
// an operator who set the limit to unlimited gets a token with no expiry.
func TestC0193BootstrapTokenExpiryFollowsTheLifetimeLimit(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cfg := &config.Config{}
	at, err := bootstrapTokenExpiry(cfg, 0, now)
	if err != nil || at == nil || !at.Equal(now.Add(config.DefaultAPITokenMaxLifetime)) {
		t.Fatalf("default expiry = %v err=%v, want the default limit", at, err)
	}
	at, err = bootstrapTokenExpiry(cfg, 24*time.Hour, now)
	if err != nil || at == nil || !at.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("named expiry = %v err=%v, want 24h", at, err)
	}
	if _, err := bootstrapTokenExpiry(cfg, config.DefaultAPITokenMaxLifetime+time.Second, now); err == nil || !strings.Contains(err.Error(), "max_lifetime") {
		t.Fatalf("a lifetime past the limit = %v, want a refusal", err)
	}
	if _, err := bootstrapTokenExpiry(cfg, -time.Second, now); err == nil {
		t.Fatal("a negative lifetime was accepted")
	}
	cfg.Auth.APITokens.MaxLifetime = "0"
	if at, err := bootstrapTokenExpiry(cfg, 0, now); err != nil || at != nil {
		t.Fatalf("unlimited deployment default = %v err=%v, want no expiry", at, err)
	}
	if at, err := bootstrapTokenExpiry(cfg, 400*24*time.Hour, now); err != nil || at == nil {
		t.Fatalf("unlimited deployment named lifetime = %v err=%v", at, err)
	}
}
