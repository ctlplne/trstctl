// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package cmdbsync keeps the certificate records in ServiceNow's configuration
// database up to date after a renewal, a revocation, a retirement or a rollback.
//
// An administrator opts one ServiceNow instance in, with a write credential of
// its own, a scope and an owner for every field. The package then compares the
// certificates that trstctl holds now with what it last wrote and read back, and
// writes the difference. It never writes from an old event: a late or repeated
// event changes nothing, because only the present state is ever written.
//
// The scheduled reading of owners and the explicit export of one certificate
// stay free and keep their own credentials; neither grants a write here.
package cmdbsync

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/http"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/store"
)

func init() {
	// Replay restores the settings. Only the backup carries the sealed write credentials.
	backup.RegisterStateTables("cmdb_sync_credentials")
	// Register the columns that erasing a person must reach.
	store.RegisterPersonColumns(
		[]string{"cmdb_sync_instances.enabled_by"},
		[]string{"cmdb_sync_items.record"})
}

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

// ErrNotFound is an instance or item that the tenant does not have.
var ErrNotFound = errors.New("cmdbsync: not found")

// refusal is a failure in words that a person can act on.
type refusal struct {
	sentence string
	status   int
}

func (r refusal) Error() string { return r.sentence }

func refuse(format string, args ...any) error {
	return refuseAs(http.StatusBadRequest, format, args...)
}

func refuseAs(status int, format string, args ...any) error {
	return refusal{sentence: fmt.Sprintf(format, args...), status: status}
}
