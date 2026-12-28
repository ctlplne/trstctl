// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package policyfleet brings one set of rules to several installations.
//
// One installation, the center, keeps releases: a named change set that one
// person made and another approved. It offers a release to the installations of
// its estate register, stage by stage. An installation takes part only for the
// kinds of settings that its administrators named, fetches the offer itself,
// checks the signature against the center key that it pinned, previews the change
// and applies it through its own change sets, with the rights of the person who
// applies. The center can do nothing in an installation beyond offering.
package policyfleet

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
	// The access keys that a site holds are in no event, so a backup carries them.
	backup.RegisterStateTables("policyfleet_credentials")
	// Every person and every free text of a record is kept apart from the record,
	// so that erasing somebody replaces what names them and keeps the record.
	store.RegisterPersonColumns(nil, []string{"policyfleet_mentions.value"})
}

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

// ErrNotFound is a release, site, rollout, center or exemption that the tenant does not have.
var ErrNotFound = errors.New("policyfleet: not found")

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
