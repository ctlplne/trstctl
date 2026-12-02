// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

func TestRecoveryHistoryBoundKeepsFiniteCutAndDetectsMissingSource(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.Append(ctx, events.Event{
		Type: "tenant.registered", TenantID: "11111111-1111-1111-1111-111111111111",
		Data: []byte(`{"name":"fixture"}`),
	}); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"external issuer", "key origin derivation", "managed CA"} {
		if through, err := recoveryHistoryBound(ctx, log, label, 1, 0); err != nil || through != 0 {
			t.Fatalf("%s: current source ahead of finite cut = %d, %v; want cut zero", label, through, err)
		}
		if through, err := recoveryHistoryBound(ctx, log, label, 1, 1); err != nil || through != 1 {
			t.Fatalf("%s: aligned source = %d, %v; want one", label, through, err)
		}
		if _, err := recoveryHistoryBound(ctx, log, label, 2, 0); err == nil || !strings.Contains(err.Error(), "beyond history head") {
			t.Fatalf("%s: missing source event = %v; want integrity failure", label, err)
		}
	}
}
