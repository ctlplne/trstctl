// SPDX-License-Identifier: BUSL-1.1

// Package serving opens integration-test logs with tenant custody and
// pre-append projection checks. LocalSource also installs history rewrite
// coordination and protected projection receipts.
package serving

import (
	"context"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// Open binds a real JetStream log to a migrated database. Callers retain
// the deployment key across restarts and close the log before the database.
func Open(ctx context.Context, cfg config.NATS, st *store.Store, deployment *seal.LocalKEK) (*events.Log, error) {
	registry, err := tenantseal.NewLocalWrapperRegistry(nil)
	if err != nil {
		return nil, err
	}
	access, err := tenantseal.NewAccess(st, deployment, registry)
	if err != nil {
		return nil, err
	}
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		return nil, err
	}
	return events.Open(ctx, cfg, events.WithRequiredAppendAdmission(), server.CustodyValidatedEventIngressOption(st, access))
}
