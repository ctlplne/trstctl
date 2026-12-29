// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

// Each retention run lists the tenants in the log. A later run reads only what
// was appended since; a history that became shorter is read again.
func TestRetentionTenantListReadsOnlyNewEvents(t *testing.T) {
	ctx := t.Context()
	const a = "a1000000-0000-4000-8000-000000000001"
	const b = "b2000000-0000-4000-8000-000000000002"
	const c = "c3000000-0000-4000-8000-000000000003"
	open := func(tenants ...string) *events.Log {
		t.Helper()
		log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = log.Close() })
		for _, tenant := range tenants {
			if _, err := log.Append(ctx, events.Event{TenantID: tenant, Type: "audit.other", Data: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
		}
		return log
	}
	worker := &RetentionWorker{log: open(a, b, a, b, a)}
	list := func(want []string, reads uint64) {
		t.Helper()
		before := worker.log.SourceEnvelopesRead()
		got, err := worker.liveTenants(ctx)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("tenants = %v, %v; want %v", got, err, want)
		}
		if read := worker.log.SourceEnvelopesRead() - before; read != reads {
			t.Fatalf("listing %v read %d events, want %d", want, read, reads)
		}
	}
	list([]string{a, b}, 5)
	list([]string{a, b}, 0)
	if _, err := worker.log.Append(ctx, events.Event{TenantID: c, Type: "audit.other", Data: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	list([]string{a, b, c}, 1)
	// A restore to an earlier, shorter history.
	worker.log = open(c, c)
	list([]string{c}, 2)
}
