// SPDX-License-Identifier: BUSL-1.1

// Package serving opens integration-test logs with the same tenant custody
// and pre-append projection checks as the live evaluation stack.
package serving

import (
	"context"
	"time"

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
	return open(ctx, cfg, st, deployment)
}

// OpenForLiveMeasurements also indexes event IDs in the background and reports
// broker append latency. Both paths install the same required custody admission.
func OpenForLiveMeasurements(ctx context.Context, cfg config.NATS, st *store.Store, deployment *seal.LocalKEK, observe func(time.Duration)) (*events.Log, error) {
	return open(ctx, cfg, st, deployment, events.WithBackgroundEventIDIndexer(), events.WithAppendObserver(observe))
}

func open(ctx context.Context, cfg config.NATS, st *store.Store, deployment *seal.LocalKEK, options ...events.OpenOption) (*events.Log, error) {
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
	options = append(options, events.WithRequiredAppendAdmission(), server.CustodyValidatedEventIngressOption(st, access))
	return events.Open(ctx, cfg, options...)
}
