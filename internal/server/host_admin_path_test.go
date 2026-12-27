// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A service with the bundled database and an external event log listens for
// host commands too; otherwise "token create" cannot reach it.
func TestHostCommandSocketFollowsTheLocalDatastore(t *testing.T) {
	dir := t.TempDir()
	database, eventStore := filepath.Join(dir, "postgres"), filepath.Join(dir, "nats")
	for _, path := range []string{database, eventStore} {
		mustMkdirPrivate(t, path)
	}
	for _, c := range []struct {
		name, postgres, nats string
		listens              bool
	}{
		{"bundled", config.PostgresBundled, config.NATSEmbedded, true},
		{"bundled database, external events", config.PostgresBundled, config.NATSExternal, true},
		{"both external", config.PostgresExternal, config.NATSExternal, false},
	} {
		cfg := &config.Config{Postgres: config.Postgres{Mode: c.postgres, DataDir: database}, NATS: config.NATS{Mode: c.nats, StoreDir: eventStore}}
		path, err := hostAdminPath(cfg)
		if err != nil || (path != "") != c.listens {
			t.Fatalf("%s: socket %q %v, want listening=%t", c.name, path, err, c.listens)
		}
	}
}

func mustMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}
