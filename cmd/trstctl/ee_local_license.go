// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/license"
	corestore "trstctl.com/trstctl/internal/store"
)

// localCommandLicense loads the license a local (database-direct) subcommand
// is gated on. It is a variable only so a test can supply a license without a
// database; production always uses loadLocalCommandLicense.
var localCommandLicense = loadLocalCommandLicense

// loadLocalCommandLicense resolves the license for a local command without a
// running control plane. The installation ID lives in PostgreSQL, so it reads
// it there (read-only: it never mints an ID or moves the clock floor, which
// belong to the served control plane and `trstctl license install-id`) and
// binds the configured license file to it exactly as the served path does.
// Every failure is an error, so the caller fails closed: no database, no
// recorded installation ID, an unreadable or untrusted license file, or a
// license naming a different installation all refuse the command.
func loadLocalCommandLicense(ctx context.Context, cfg *config.Config) (*license.Manager, error) {
	if cfg.License.File == "" {
		return license.Community(), nil // no license file configured: nothing is entitled
	}
	st, err := corestore.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return nil, fmt.Errorf("open database to read the installation id: %w", err)
	}
	defer st.Close()
	identity, err := st.InstallationIdentity(ctx)
	if err != nil {
		return nil, errors.Join(err, errors.New("start the control plane once, or run `trstctl license install-id`, so the installation has an ID the license can name"))
	}
	lic, err := license.LoadForDeployment(cfg.License.File, license.TrustedKeys(), license.DeploymentIdentity{
		ID:          identity.InstallID,
		Environment: license.Environment(cfg.License.Environment),
	})
	if err != nil {
		return nil, err
	}
	// Honor the recorded clock floor so a rolled-back clock cannot revive an
	// expired license here.
	lic.SetClockFloor(identity.ClockFloor)
	return lic.WithInstallID(identity.InstallID), nil
}
