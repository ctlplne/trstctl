// SPDX-License-Identifier: BUSL-1.1

package decommission

import (
	decapi "trstctl.com/trstctl/internal/decommission/api"
	"trstctl.com/trstctl/internal/decommission/reprotect"
	"trstctl.com/trstctl/internal/decommission/retirement"
	decstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
)

// RuntimeConfig wires the VDEC control-plane runtime from the core composition
// root. It deliberately accepts only feature-neutral core substrates.
type RuntimeConfig struct {
	Store *corestore.Store
	Log   *events.Log
}

// Runtime is the production VDEC control-plane assembly. The outbox factory and
// the API options factory are mounted by the Core family attach seam. Mounting
// only the outbox factory was AUD-2/AUD-3:
// the handler had no producer and the retirement checklist had no source, so a
// licensed deployment logged "attached" and could neither start re-protection
// nor answer the checklist.
type Runtime struct {
	Store                     *decstore.Repo
	ReprotectionOutboxFactory editionseam.LicensedOutboxFactory
	RetirementOutboxFactory   editionseam.LicensedOutboxFactory
	RetirementProjection      *retirement.Projection
	DependencyProjection      *decstore.DependencyProjection
	ProjectionOptions         []projections.Option
	// APIOptionsFactory serves the H4 surface: the retirement checklist source
	// behind core's GET route, re-protection production, and the irreversible
	// command producer whose outbox receiver alone reaches the signer.
	APIOptionsFactory editionseam.LicensedAPIOptionsFactory
}

// NewRuntime builds the VDEC runtime over the PostgreSQL-backed store seam. A nil
// store is allowed for attach-only tests and remains fail-closed at delivery time.
func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	repo := decstore.New(cfg.Store)
	retirementProjection := retirement.NewProjection(cfg.Store, orchestrator.NewOutbox(cfg.Store))
	dependencyProjection := decstore.NewDependencyProjection(cfg.Store)
	if cfg.Log != nil {
		dependencyProjection.WithEventLookup(cfg.Log)
	}
	return &Runtime{
		Store:                     repo,
		ReprotectionOutboxFactory: reprotect.NewLicensedOutboxFactory(reprotect.WithStore(repo)),
		RetirementOutboxFactory:   retirement.NewOutboxFactory(retirementProjection),
		RetirementProjection:      retirementProjection,
		DependencyProjection:      dependencyProjection,
		ProjectionOptions: []projections.Option{
			projections.WithEventProjection(dependencyProjection),
			projections.WithEventProjection(retirementProjection),
		},
		APIOptionsFactory: decapi.NewAPIOptionsFactory(retirementProjection),
	}, nil
}
