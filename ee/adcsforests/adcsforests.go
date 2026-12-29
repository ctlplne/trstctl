// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package adcsforests migrates the certificates of several Active Directory
// forests to the issuers that the operator chooses, forest by forest.
//
// Each forest is read by a relay inside it: its trusts, and the unexpired
// certificates of its authorities with their templates and requesting accounts.
// Waves of groups are approved by each group's approver and moved with the
// ordinary moves between authorities, so installation, the check at the
// listener, retry and rollback are those of the free product. Nothing here
// changes a directory or a trust.
package adcsforests

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func init() {
	// Accounts that asked for certificates, and the people who plan, approve and
	// start moves, are people.
	store.RegisterPersonColumns(
		[]string{"adcs_forest_certs.requester", "adcs_programs.created_by", "adcs_groups.decided_by", "adcs_groups.started_by",
			"adcs_exceptions.accepted_by", "adcs_retirements.retired_by"},
		[]string{"adcs_forest_certs.common_name", "adcs_groups.reason", "adcs_exceptions.reason", "adcs_programs.plan", "adcs_groups.moves",
			"adcs_forests.name", "adcs_programs.name", "adcs_groups.detail", "adcs_retirements.criteria"})
}

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

var idSpace = uuid.MustParse("7c1d6f0a-2b95-4c1e-9a44-0d5f8e3b61a2")

// Outbox queues a relay's job in the transaction that records why.
type Outbox interface {
	EnqueueIfAbsent(context.Context, pgx.Tx, orchestrator.Entry) (bool, error)
}

// Signer signs evidence with the audit evidence key.
type Signer interface {
	SignArtifact(string, []byte) (string, error)
}

// Service is the feature.
type Service struct {
	Store  *store.Store
	Log    *events.Log
	Outbox Outbox
	Signer Signer
	Logger *slog.Logger
	// Mode is the license mode of the feature.
	Mode func() license.Mode
	// Claimable are the job kinds that the agent channel hands out.
	Claimable []string
	Now       func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

type refusal struct {
	status   int
	sentence string
}

func (r refusal) Error() string { return r.sentence }

func refuse(sentence string) error { return refusal{http.StatusConflict, sentence} }

func invalid(sentence string) error { return refusal{http.StatusBadRequest, sentence} }

func forbid(sentence string) error { return refusal{http.StatusForbidden, sentence} }

// ErrNotFound is a forest or program that the tenant does not have.
var ErrNotFound = errors.New("adcsforests: not found")

func (s *Service) writable() error {
	if s.Mode != nil && s.Mode() != license.ModeEnabled {
		return forbid("The Enterprise license has ended. You can read, export, finish and take back what exists; renew the license to start something new.")
	}
	return nil
}

// apiError turns a failure into the answer a person reads.
func apiError(err error) error {
	var said refusal
	switch {
	case errors.As(err, &said):
		return api.ErrStatus(said.status, said.sentence)
	case errors.Is(err, ErrNotFound):
		return api.ErrStatus(http.StatusNotFound, "There is no such forest, program or group.")
	}
	return err
}
