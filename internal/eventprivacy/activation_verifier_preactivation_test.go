// SPDX-License-Identifier: BUSL-1.1

package eventprivacy_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/store"
)

type erasedPreappendCustody struct{ *eventprotect.FileAuthority }

func (erasedPreappendCustody) DestructionReceipt(context.Context, eventprotect.KeyRef) (string, bool, error) {
	return "fixture", true, nil
}

func TestPreappendActivationRequiresExactRequestAndCurrentCustody(t *testing.T) {
	base := t.TempDir()
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(base, "events")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	registration := appendSource(t, log, "preappend-registration", "tenant.registered", time.Now().UTC(), struct {
		Name string `json:"name"`
	}{"fixture"})
	request, err := eventprivacy.NewRequested(sourceTenant, registration.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	requested := appendSource(t, log, eventprivacy.RequestedEventID(request), eventprivacy.EventRequested, time.Now().UTC(), request)
	keys, err := eventprotect.NewFileAuthority(eventprotect.FileAuthorityConfig{
		Directory: filepath.Join(base, "independent-keys"), BackupRoots: []string{filepath.Join(base, "events")}, Locker: &sourceFixtureLocker{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	ref := eventprotect.KeyRef{TenantID: sourceTenant, ID: request.KeyID}
	if err := keys.Provision(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	creation, err := keys.CreationEvidence(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	activation := eventprivacy.Activated{
		RegistrationIdentity: registration.ID, OperationID: request.OperationID,
		KeyID: request.KeyID, RetentionNanos: request.RetentionNanos,
		RequestedEventID: requested.ID, RequestedSequence: requested.Sequence,
		RequestedAt: requested.Time, Creation: creation,
	}
	candidate := func(body eventprivacy.Activated, sequence uint64) events.Event {
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{ID: request.KeyID, TenantID: sourceTenant, Type: eventprivacy.EventActivated,
			SchemaVersion: 1, Sequence: sequence, Time: creation.CreatedAt, Data: wire}
	}
	verifier := eventprivacy.ActivationVerifier{Policy: eventprivacy.SourcePolicy{Log: log}, Custody: keys}
	var visited int
	check := func(event events.Event, want bool) {
		t.Helper()
		visited = 0
		err := verifier.WithVerifiedPreappendActivation(t.Context(), event, func(_ context.Context, command store.EventKeyPreparationCommand) error {
			visited++
			if command.Ref.ID != request.KeyID {
				t.Fatalf("settled wrong key: %q", command.Ref.ID)
			}
			return nil
		})
		if want && (err != nil || visited != 1) {
			t.Fatalf("current activation not verified: visits=%d err=%v", visited, err)
		}
		if !want && (err == nil || visited != 0) {
			t.Fatalf("invalid activation reached settlement: visits=%d err=%v", visited, err)
		}
	}
	check(candidate(activation, requested.Sequence+1), true)
	check(candidate(activation, requested.Sequence+2), false)
	wrongParent := activation
	wrongParent.RequestedSequence++
	check(candidate(wrongParent, requested.Sequence+1), false)
	wrongCustody := activation
	wrongCustody.Creation.Probe = append([]byte(nil), activation.Creation.Probe...)
	wrongCustody.Creation.Probe[0] ^= 1
	check(candidate(wrongCustody, requested.Sequence+1), false)
	verifier.Custody = erasedPreappendCustody{keys}
	check(candidate(activation, requested.Sequence+1), false)
	verifier.Custody = keys
	toAppend := candidate(activation, requested.Sequence+1)
	toAppend.Sequence = 0
	if _, err := log.Append(t.Context(), toAppend); err != nil {
		t.Fatal(err)
	}
	check(candidate(activation, requested.Sequence+2), false)
	if verifier.WithVerifiedPreappendActivation(t.Context(), candidate(activation, requested.Sequence+2), nil) == nil {
		t.Fatal("missing settlement callback accepted")
	}
}
