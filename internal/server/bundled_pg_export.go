// SPDX-License-Identifier: BUSL-1.1

package server

import "trstctl.com/trstctl/internal/config"

// StartPinnedBundledPostgres starts the bundled PostgreSQL the product ships:
// the archive is authenticated against the committed per-platform SHA-256
// before anything is extracted or run, and the database listens on a private
// Unix socket with peer authentication. Developer tools use it so they never
// trust an unpinned download. It returns the socket DSN and a stop function.
func StartPinnedBundledPostgres(dataDir string, port int) (dsn string, stop func() error, err error) {
	return startBundledPostgres(config.Postgres{Mode: config.PostgresBundled, DataDir: dataDir, Port: port})
}
