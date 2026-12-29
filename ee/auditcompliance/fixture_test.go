// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The Provider plane's tables are here too: its projection starts over with the read model.
var auditDatabases = serving.Databases{ExtraMigrations: []fs.FS{provider.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(auditDatabases.Run(m)) }

func newAuditTestStore(t *testing.T) *store.Store {
	t.Helper()
	return auditDatabases.Open(t)
}

func auditAnchorSource(t *testing.T) (*store.Store, *events.Log, *orchestrator.Orchestrator) {
	t.Helper()
	st := newAuditTestStore(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).Open(t)
	return st, log, orchestrator.NewOrchestrator(log, st, nil)
}

const tenantA = "11111111-1111-1111-1111-111111111111"

func tenantRegistered(name string) []byte {
	b, _ := json.Marshal(struct {
		Name string `json:"name"`
	}{name})
	return b
}
func ownerCreated(id, name string) []byte {
	b, _ := json.Marshal(projections.OwnerCreated{ID: id, Kind: "Service", Name: name})
	return b
}
func ownerCount(t *testing.T, st *store.Store, tenantID string) int {
	t.Helper()
	ctx := context.Background()
	var count int
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM owners WHERE tenant_id=$1", tenantID).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	return count
}
