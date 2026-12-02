// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

type secretSyncFixtureKey struct {
	*seal.LocalKEK
	access tenantseal.Access
}

func newSecretSyncFixtureKey(t *testing.T, st *store.Store, fill byte) *secretSyncFixtureKey {
	t.Helper()
	kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kek.Destroy)
	core, err := newRunTenantCustodyCore(config.Default(), st, kek, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &secretSyncFixtureKey{LocalKEK: kek, access: core.access}
}

// secretSyncFixtureAdmission authenticates each queued fixture value with the
// exact tenant and command fields before the test event log accepts it.
func secretSyncFixtureAdmission(kek seal.KeyWrapper, access tenantseal.Access) events.OpenOption {
	return events.WithAppendAdmission(func(ctx context.Context, event events.Event,
		publish func(context.Context) (events.Event, error),
	) (events.Event, error) {
		if !events.SealedBearingEvent(event) {
			return publish(ctx)
		}
		if event.Type != projections.EventSecretSyncQueued || event.TenantID == "" {
			return events.Event{}, errors.New("secret-sync fixture requires a supported sealed event")
		}
		var command projections.SecretSyncQueued
		if err := json.Unmarshal(event.Data, &command); err != nil {
			return events.Event{}, errors.New("secret-sync fixture command is invalid")
		}
		if command.ID == "" || command.Target == "" || command.RemoteKey == "" || len(command.Sealed) == 0 {
			return events.Event{}, errors.New("secret-sync fixture command is incomplete")
		}
		aad := secretSyncAAD(event.TenantID, command.Target, command.ID, command.RemoteKey)
		if access != nil {
			verified, err := tenantseal.VerifyRewrapPair(ctx, access, event.TenantID, command.Sealed, command.Sealed, aad)
			if err != nil || !verified {
				return events.Event{}, errors.New("secret-sync fixture value authentication failed")
			}
			return publish(ctx)
		}
		plaintext, err := seal.Open(kek, command.Sealed, aad)
		if err != nil {
			return events.Event{}, errors.New("secret-sync fixture value authentication failed")
		}
		for i := range plaintext {
			plaintext[i] = 0
		}
		runtime.KeepAlive(plaintext)
		return publish(ctx)
	})
}

func TestSecretSyncFixtureAdmissionAuthenticatesQueuedValue(t *testing.T) {
	ctx := t.Context()
	kek, err := seal.NewLocalKEK(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kek.Destroy)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")},
		secretSyncFixtureAdmission(kek, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const tenant = "11111111-1111-4111-8111-111111111111"
	command := projections.SecretSyncQueued{ID: "fixture-job", Target: "ci", RemoteKey: "TOKEN"}
	command.Sealed, err = seal.Seal(kek, []byte("fixture value"), secretSyncAAD(tenant, command.Target, command.ID, command.RemoteKey))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{ID: "fixture-queued", Type: projections.EventSecretSyncQueued,
		TenantID: tenant, SchemaVersion: projections.SecretSyncEventSchemaVersion, Data: data}); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{ID: "fixture-other-tenant", Type: projections.EventSecretSyncQueued,
		TenantID: "22222222-2222-4222-8222-222222222222", SchemaVersion: projections.SecretSyncEventSchemaVersion, Data: data}); err == nil {
		t.Fatal("fixture admitted a queued value under another tenant")
	}
	if head, err := log.LastSequence(ctx); err != nil || head != 1 {
		t.Fatalf("fixture log head = %d, %v; want only the validated command", head, err)
	}
}
