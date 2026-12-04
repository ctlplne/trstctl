// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// TestM0066OlderTrustSourceEventDoesNotRestoreSupersededKeys: the tail
// re-applies events the request already projected. Re-applying the upsert
// after the rotation must leave the rotated keys in the read model.
func TestM0066OlderTrustSourceEventDoesNotRestoreSupersededKeys(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	projector := projections.New(st)
	appendAndApply := func(eventType string, payload any) events.Event {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := log.Append(ctx, events.Event{Type: eventType, TenantID: tenantA, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		if err := projector.Apply(ctx, ev); err != nil {
			t.Fatalf("apply %s: %v", eventType, err)
		}
		return ev
	}
	appendAndApply(projections.EventTenantRegistered, map[string]string{"name": "trust replay tenant"})
	id := uuid.NewString()
	upserted := appendAndApply(projections.EventWorkloadAttesterTrustSourceUpserted, projections.WorkloadAttesterTrustSourceUpserted{
		ID: id, Name: "m0066 trust", Method: "k8s_sat", Issuer: "https://old.example.test", Audience: "trstctl",
		JWKS: json.RawMessage(`{"keys":[{"kid":"old"}]}`), Enabled: true, RotationVersion: 1,
	})
	appendAndApply(projections.EventWorkloadAttesterTrustSourceRotated, projections.WorkloadAttesterTrustSourceRotated{
		ID: id, Issuer: "https://new.example.test", Audience: "trstctl",
		JWKS: json.RawMessage(`{"keys":[{"kid":"new"}]}`), RotationVersion: 2,
	})
	if err := projector.Apply(ctx, upserted); err != nil {
		t.Fatalf("replay of the older upsert: %v", err)
	}
	source, err := st.GetWorkloadAttesterTrustSourceByName(ctx, tenantA, "m0066 trust")
	if err != nil {
		t.Fatal(err)
	}
	if source.Issuer != "https://new.example.test" || !strings.Contains(string(source.JWKS), `"new"`) {
		t.Fatalf("a replayed older event restored superseded trust: issuer %q jwks %s", source.Issuer, source.JWKS)
	}
}

// TestM0066ReplayedUpsertAfterDeleteDoesNotReinsertSource: a delete with no
// completed command row leaves only the tombstone to stop an older replayed
// upsert from bringing the source back.
func TestM0066ReplayedUpsertAfterDeleteDoesNotReinsertSource(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	projector := projections.New(st)
	appendAndApply := func(eventType string, payload any) events.Event {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := log.Append(ctx, events.Event{Type: eventType, TenantID: tenantA, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		if err := projector.Apply(ctx, ev); err != nil {
			t.Fatalf("apply %s: %v", eventType, err)
		}
		return ev
	}
	appendAndApply(projections.EventTenantRegistered, map[string]string{"name": "trust delete replay tenant"})
	id := uuid.NewString()
	upserted := appendAndApply(projections.EventWorkloadAttesterTrustSourceUpserted, projections.WorkloadAttesterTrustSourceUpserted{
		ID: id, Name: "m0066 deleted trust", Method: "k8s_sat", Issuer: "https://old.example.test", Audience: "trstctl",
		JWKS: json.RawMessage(`{"keys":[{"kid":"old"}]}`), Enabled: true, RotationVersion: 1,
	})
	appendAndApply(projections.EventWorkloadAttesterTrustSourceDeleted, projections.WorkloadAttesterTrustSourceDeleted{ID: id})
	if err := projector.Apply(ctx, upserted); err != nil {
		t.Fatalf("replay of the older upsert: %v", err)
	}
	if _, err := st.GetWorkloadAttesterTrustSourceByName(ctx, tenantA, "m0066 deleted trust"); !errors.Is(err, store.ErrWorkloadAttesterTrustSourceNotFound) {
		t.Fatalf("a replayed older upsert re-inserted a deleted source: err=%v", err)
	}
}
