// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/lifecycle"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A certificate whose warning cannot be queued must not cost the certificates after it their
// warnings, and a warning that was queued before is not queued, and not reported, again.
func TestOneWarningThatCannotBeQueuedDoesNotStopTheOthers(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	m, svc, log := newLifecycleManagerWithLog(t, s, lifecycle.Config{RenewBefore: time.Hour, AlertBefore: 7 * 24 * time.Hour, TTL: 90 * 24 * time.Hour})
	bad := seedInventoryCertEventSourced(t, s, svc, log, tenantA, "bad.acme.test", 24*time.Hour)
	again := seedInventoryCertEventSourced(t, s, svc, log, tenantA, "again.acme.test", 48*time.Hour)
	good := seedInventoryCertEventSourced(t, s, svc, log, tenantA, "good.acme.test", 72*time.Hour)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for id, destination := range map[string]string{bad.ID: "webhook.elsewhere", again.ID: notify.DestinationExpiry} {
			if _, err := orchestrator.NewOutbox(s).Enqueue(ctx, tx, orchestrator.Entry{TenantID: tenantA, Destination: destination,
				IdempotencyKey: "expiry:" + id, Payload: []byte(`{}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	n, err := m.AlertExpiring(ctx, tenantA)
	if n != 1 || err == nil || !strings.Contains(err.Error(), "certificate "+bad.ID) ||
		strings.Contains(err.Error(), again.ID) || strings.Contains(err.Error(), good.ID) {
		t.Fatalf("warnings = %d, report = %v", n, err)
	}
	for id, want := range map[string]bool{bad.ID: false, again.ID: true, good.ID: true} {
		cert, err := s.GetCertificate(ctx, tenantA, id)
		if err != nil || (cert.AlertedAt != nil) != want {
			t.Fatalf("certificate %s warned about: %v, want %v (%v)", cert.Subject, cert.AlertedAt != nil, want, err)
		}
	}
}
