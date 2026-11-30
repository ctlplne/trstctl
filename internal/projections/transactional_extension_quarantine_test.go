// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type extensionDataValidation struct {
	rejectTenant string
	rejectCode   string
}

func (*extensionDataValidation) Name() string                          { return "data-validation" }
func (*extensionDataValidation) Reset(context.Context) error           { return nil }
func (*extensionDataValidation) ResetTx(context.Context, pgx.Tx) error { return nil }
func (p *extensionDataValidation) Apply(_ context.Context, e events.Event) error {
	if e.Type == projections.EventOwnerCreated && e.TenantID == p.rejectTenant {
		code := p.rejectCode
		if code == "" {
			code = "23514"
		}
		return &pgconn.PgError{Code: code}
	}
	return nil
}
func (p *extensionDataValidation) ApplyTx(ctx context.Context, _ pgx.Tx, e events.Event) error {
	return p.Apply(ctx, e)
}

type outOfBandValidation struct{ rejectTenant string }

func (*outOfBandValidation) Name() string                { return "out-of-band-validation" }
func (*outOfBandValidation) Reset(context.Context) error { return nil }
func (p *outOfBandValidation) Apply(_ context.Context, e events.Event) error {
	if e.Type == projections.EventOwnerCreated && e.TenantID == p.rejectTenant {
		return &pgconn.PgError{Code: "23514"}
	}
	return nil
}

type tenantConflictValidation struct {
	rejectTenant string
	classified   bool
}

func (*tenantConflictValidation) Name() string                          { return "tenant-conflict-validation" }
func (*tenantConflictValidation) Reset(context.Context) error           { return nil }
func (*tenantConflictValidation) ResetTx(context.Context, pgx.Tx) error { return nil }
func (p *tenantConflictValidation) Apply(_ context.Context, e events.Event) error {
	if e.Type == projections.EventOwnerCreated && e.TenantID == p.rejectTenant {
		if p.classified {
			return fmt.Errorf("%w: %w", projections.ErrTenantProjectionData, store.ErrIdempotencyConflict)
		}
		return store.ErrIdempotencyConflict
	}
	return nil
}
func (p *tenantConflictValidation) ApplyTx(ctx context.Context, _ pgx.Tx, e events.Event) error {
	return p.Apply(ctx, e)
}

func TestAtomicRebuildConfinesTenantIdentityConflict(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	for _, tenant := range []struct{ id, name, owner string }{
		{tenantA, "A", "00000000-0000-0000-0000-00000000c0a1"},
		{tenantB, "B", "00000000-0000-0000-0000-00000000c0b1"},
	} {
		mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenant.id,
			Data: tenantRegistered(tenant.name)})
		mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenant.id,
			Data: ownerCreated(tenant.owner, tenant.name+" owner")})
	}
	p := projections.New(st, projections.WithEventProjection(&tenantConflictValidation{rejectTenant: tenantA, classified: true}))
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatalf("rebuild stopped after tenant identity conflict: %v", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || !quarantined {
		t.Fatalf("conflicting tenant quarantine=%t, err=%v", quarantined, err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantB); err != nil || quarantined {
		t.Fatalf("healthy tenant quarantine=%t, err=%v", quarantined, err)
	}
	if got := ownerCount(t, st, tenantB); got != 1 {
		t.Errorf("healthy tenant owner count = %d, want 1", got)
	}
}

func TestAtomicRebuildKeepsAmbiguousIdentityConflictVisible(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA,
		Data: tenantRegistered("A")})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		Data: ownerCreated("00000000-0000-0000-0000-00000000c0a2", "A owner")})
	p := projections.New(st, projections.WithEventProjection(&tenantConflictValidation{rejectTenant: tenantA}))
	if err := p.Rebuild(ctx, log); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("unclassified conflict was not returned: %v", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || quarantined {
		t.Fatalf("unclassified conflict quarantine=%t, err=%v", quarantined, err)
	}
}

func TestAtomicRebuildConfinesTransactionalExtensionDataFailure(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	for _, tenant := range []struct{ id, name, owner string }{
		{tenantA, "A", "00000000-0000-0000-0000-00000000b0a1"},
		{tenantB, "B", "00000000-0000-0000-0000-00000000b0b1"},
	} {
		mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenant.id,
			Data: tenantRegistered(tenant.name)})
		mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenant.id,
			Data: ownerCreated(tenant.owner, tenant.name+" owner")})
	}
	p := projections.New(st, projections.WithEventProjection(&extensionDataValidation{rejectTenant: tenantA}))
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatalf("rebuild stopped after one tenant's extension data rejection: %v", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || !quarantined {
		t.Fatalf("rejected tenant quarantine=%t, err=%v", quarantined, err)
	}
	if got := ownerCount(t, st, tenantA); got != 0 {
		t.Errorf("rejected tenant owner count = %d, want 0", got)
	}
	if got := ownerCount(t, st, tenantB); got != 1 {
		t.Errorf("healthy tenant owner count = %d, want 1", got)
	}
}

func TestAtomicRebuildKeepsOutOfBandExtensionFailureVisible(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA,
		Data: tenantRegistered("A")})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		Data: ownerCreated("00000000-0000-0000-0000-00000000b0a2", "A owner")})
	p := projections.New(st, projections.WithEventProjection(&outOfBandValidation{rejectTenant: tenantA}))
	var dataErr *pgconn.PgError
	if err := p.Rebuild(ctx, log); !errors.As(err, &dataErr) {
		t.Fatalf("out-of-band extension failure = %v, want visible data error", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || quarantined {
		t.Fatalf("out-of-band extension quarantine=%t, err=%v", quarantined, err)
	}
}

func TestAtomicRebuildKeepsUnclassifiedExtensionFailureVisible(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA,
		Data: tenantRegistered("A")})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		Data: ownerCreated("00000000-0000-0000-0000-00000000b0a3", "A owner")})
	p := projections.New(st, projections.WithEventProjection(&extensionDataValidation{
		rejectTenant: tenantA, rejectCode: "XX000",
	}))
	var dataErr *pgconn.PgError
	if err := p.Rebuild(ctx, log); !errors.As(err, &dataErr) {
		t.Fatalf("unclassified extension failure = %v, want visible database error", err)
	}
	if quarantined, err := st.ProjectionTenantQuarantined(ctx, tenantA); err != nil || quarantined {
		t.Fatalf("unclassified extension quarantine=%t, err=%v", quarantined, err)
	}
}
