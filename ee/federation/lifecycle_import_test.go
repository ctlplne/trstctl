// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// lifecycleExtension stands for the licensed projections that keep state per
// organization: with one attached, an organization's creation commits with them.
type lifecycleExtension struct{ applied []string }

func (*lifecycleExtension) Name() string                              { return "lifecycle-extension" }
func (*lifecycleExtension) Reset(context.Context) error               { return nil }
func (*lifecycleExtension) Apply(context.Context, events.Event) error { return nil }
func (*lifecycleExtension) ResetTx(context.Context, pgx.Tx) error     { return nil }
func (*lifecycleExtension) ProjectsTenantLifecycle()                  {}
func (l *lifecycleExtension) ApplyTx(_ context.Context, _ pgx.Tx, e events.Event) error {
	l.applied = append(l.applied, e.Type)
	return nil
}
func (*lifecycleExtension) ReplayTenantLifecycleTx(context.Context, pgx.Tx, events.Event) error {
	return nil
}

func TestFederationImportsAnOrganizationBesideLicensedProjections(t *testing.T) {
	ctx := context.Background()
	targetStore := newIsolatedFederationTestStore(t, "fed_life_dst")
	sourceLog := openHistoricalFederationLog(t)
	targetLog := openHistoricalFederationLog(t)
	source, err := sourceLog.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: federationTenantA,
		Data: mustJSON(t, map[string]string{"name": "default"})})
	if err != nil {
		t.Fatal(err)
	}
	extension := &lifecycleExtension{}
	projector := projections.New(targetStore, projections.WithCanonicalEventSource(targetLog), projections.WithEventProjection(extension))
	worker, err := New(ctx, targetLog, projector, NewCheckpoints(targetStore), Config{Enabled: true, ClusterID: "west",
		Peers: []Peer{{ID: "east", SourceLog: sourceLog}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatalf("import the first event of an installation: %v", err)
	}
	tenant, err := targetStore.GetTenant(ctx, federationTenantA)
	if err != nil || tenant.Name != "default" {
		t.Fatalf("imported organization = %+v %v", tenant, err)
	}
	if len(extension.applied) != 1 {
		t.Fatalf("the extension saw %v", extension.applied)
	}
	if behind, _ := worker.Behind(); behind != 0 {
		t.Fatalf("behind = %d after a full pass", behind)
	}
	// Boot recovery here must not queue the source cluster's external work.
	reconciled, err := targetStore.OutboxReconciliationCheckpoint(ctx)
	if err != nil || reconciled < source.Sequence {
		t.Fatalf("outbox reconciliation checkpoint = %d %v", reconciled, err)
	}
}
