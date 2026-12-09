// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// openServedTestSource uses the binary's source constructor for a test that
// assembles its own Server. Build replaces the bootstrap projector with the
// assembled one during catch-up. Cleanup also covers a failed Build.
func openServedTestSource(t *testing.T, st *store.Store) Deps {
	t.Helper()
	cfg := eventProtectionRuntimeConfigFixture(t)
	key := testAuditSigningKey(t)
	log, protection, err := openConfiguredEventSourceFixture(t, cfg, st, key, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = protection.Close() })
	t.Cleanup(func() { _ = log.Close() })
	options := append(protection.projectionOptions(), projections.WithCanonicalEventSource(log))
	protection.attachAdmissionProjector(projections.New(st, options...))
	return Deps{Store: st, Log: log, AuditSigningKey: key, eventProtection: protection}
}
