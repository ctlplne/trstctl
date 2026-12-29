// SPDX-License-Identifier: BUSL-1.1

//go:build trstctl_core

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"

	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// eeLocalCommand is the core-only twin: the core build has no EE subcommands.
func eeLocalCommand(context.Context, []string, func(string) string, io.Writer, io.Writer) (bool, error) {
	return false, nil
}

// attachEE is the core-only no-op twin. The trstctl_core build links this file
// instead of ee_attach.go, proving core stands alone with zero ee/ packages.
func attachEE(_ context.Context, cfg *config.Config, log *slog.Logger, _ *license.Manager, deps *server.Deps) error {
	if cfg != nil && cfg.Federation.Enabled {
		return errors.New("federation.enabled needs the Enterprise build and a license with the ha_support feature; this is the community build: set federation.enabled=false")
	}
	if cfg != nil && len(cfg.Provider.BillingSync.Targets) > 0 {
		log.Warn("provider.billing_sync needs a Provider license, and this program has no Provider services: nothing is sent to these systems")
	}
	return requireTenantAuthAttachment(cfg, deps)
}

// eeCheckSettings is the core-only twin: there are no paid settings to check.
func eeCheckSettings(*config.Config) error { return nil }

func attachEEProjectionOptions(
	ctx context.Context,
	_ *config.Config,
	_ *license.Manager,
	st *store.Store,
	log *events.Log,
) ([]projections.Option, error) {
	if err := agidstore.BackfillLegacyRootAnchorEvents(ctx, st, log, nil); err != nil {
		return nil, err
	}
	return agentRootRecoveryProjectionOptions(st), nil
}

// eeMigrationSources is the core-only twin: no paid tables.
func eeMigrationSources() []fs.FS { return nil }
