// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"io/fs"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var databases = serving.Databases{ExtraMigrations: []fs.FS{MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(databases.Run(m)) }

func newStore(t *testing.T) (*store.Store, *events.Log) {
	t.Helper()
	st := databases.Open(t)
	nats := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}
	log, _ := serving.NewLocalSource(t, st, nats).Open(t, projections.WithEventProjection(NewProjection(st)))
	return st, log
}
