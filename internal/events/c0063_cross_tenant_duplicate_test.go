// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The log deduplicates on the event ID alone. An append whose ID is already
// retained for another tenant is refused; it never returns that tenant's event
// as the caller's own. A same-tenant retry still returns the retained event
// (C0063).
func TestDuplicateEventIDFromAnotherTenantIsRefusedC0063(t *testing.T) {
	log, err := Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		WithAppendAdmission(func(ctx context.Context, _ Event, publish func(context.Context) (Event, error)) (Event, error) {
			return publish(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	const (
		tenantA = "49900000-0000-4000-8000-0000000000a1"
		tenantB = "49900000-0000-4000-8000-0000000000b2"
	)
	base := Event{ID: "c0063-shared-id", Type: "owner.created", TenantID: tenantA, Data: []byte(`{"name":"first tenant"}`)}
	first, err := log.Append(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	other := base
	other.TenantID = tenantB
	other.Data = []byte(`{"name":"second tenant"}`)
	got, err := log.Append(t.Context(), other)
	if !errors.Is(err, ErrConflictingEventIdentity) {
		t.Fatalf("cross-tenant duplicate = (%+v, %v), want ErrConflictingEventIdentity", got, err)
	}
	if got.TenantID != "" || len(got.Data) != 0 {
		t.Fatalf("refused append returned another tenant's event: %+v", got)
	}
	retry, err := log.Append(t.Context(), base)
	if err != nil || retry.Sequence != first.Sequence || retry.TenantID != tenantA {
		t.Fatalf("same-tenant retry = (%+v, %v), want sequence %d", retry, err, first.Sequence)
	}
}
