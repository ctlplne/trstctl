// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A full restore into a fresh database with TRSTCTL_LICENSE_FILE set failed
// with "installation id is required": restore runs before the startup step
// that resolves the installation ID. Without a restored identity there is no
// licensed state to rebuild, so recovery continues unlicensed.
func TestFullRestoreRecoveryDoesNotNeedTheInstallationIDYet(t *testing.T) {
	ctx := context.Background()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	licensePath := filepath.Join(t.TempDir(), "license.json")
	if err := os.WriteFile(licensePath, []byte(`{"v":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.License.File = licensePath
	called := false
	factory := func(_ context.Context, _ *config.Config, lic *license.Manager, _ *store.Store, _ *events.Log) ([]projections.Option, error) {
		called = true
		if lic == nil || lic.Tier() != license.TierCommunity {
			t.Fatalf("recovery license = %#v, want Community until the next start", lic)
		}
		return nil, nil
	}
	if _, err := recoveryProjectionOptions(ctx, cfg, st, log, testAuditSigningKey(t), []EditionProjectionOptionsFactory{factory}); err != nil {
		t.Fatalf("recovery with a license file and no installation identity yet: %v", err)
	}
	if !called || cfg.License.InstallID != "" {
		t.Fatalf("factory called=%v; the caller's configuration changed: %+v", called, cfg.License)
	}
}
