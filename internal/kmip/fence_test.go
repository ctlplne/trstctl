// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"context"
	"errors"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/tenantseal"
)

// fencedKMIPFixture opens an event log whose append admission runs before for
// each event, just ahead of the publish: the point after a writer observed the
// stream head and before the broker checks it.
func fencedKMIPFixture(t *testing.T, before func(log *events.Log, e events.Event)) (*events.Log, seal.KeyWrapper) {
	t.Helper()
	_, wrapper := kmipReplicaFixture(t)
	var log *events.Log
	access := tenantseal.Access(legacyKMIPFixtureAccess{wrapper: wrapper})
	opened, err := events.Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true},
		events.WithRequiredAppendAdmission(), events.WithAppendAdmission(func(ctx context.Context, event events.Event,
			publish func(context.Context) (events.Event, error),
		) (events.Event, error) {
			if err := server.ValidateSealedIngressCandidate(ctx, access, event); err != nil {
				return events.Event{}, err
			}
			if before != nil {
				before(log, event)
			}
			return publish(ctx)
		}))
	if err != nil {
		t.Fatal(err)
	}
	log = opened
	t.Cleanup(func() { _ = log.Close() })
	return log, wrapper
}

func countKMIPEvents(t *testing.T, log *events.Log, tenant, eventType string) int {
	t.Helper()
	n := 0
	if err := log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID == tenant && e.Type == eventType {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// C0429: an event from another tenant that lands between a KMIP write's
// catch-up and its publish no longer fails the write. The write replays the
// new events, sees none of them touch this tenant's KMIP state, and appends at
// the new head.
func TestKMIPWriteSurvivesUnrelatedAppendBetweenCatchUpAndPublish(t *testing.T) {
	ctx := t.Context()
	const tenant = "kmip-fence-unrelated"
	var once sync.Once
	armed := false
	log, wrapper := fencedKMIPFixture(t, func(log *events.Log, e events.Event) {
		if armed && e.TenantID == tenant && e.Type == kmipStateRevokedEventType {
			once.Do(func() {
				if _, err := log.Append(ctx, events.Event{TenantID: "kmip-fence-other-tenant", Type: "fixture.note", Data: []byte("{}")}); err != nil {
					t.Errorf("unrelated append: %v", err)
				}
			})
		}
	})
	s, err := NewDurable(ctx, tenant, certAuth{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client := []byte("good-client")
	id, err := s.Create(ctx, client, "AES")
	if err != nil {
		t.Fatal(err)
	}
	armed = true
	if err := s.Revoke(ctx, client, id); err != nil {
		t.Fatalf("revoke after an unrelated shared append: %v", err)
	}
	if got := countKMIPEvents(t, log, tenant, kmipStateRevokedEventType); got != 1 {
		t.Fatalf("revoked events = %d, want 1", got)
	}
	// A later write still works: nothing latched.
	if _, err := s.Create(ctx, client, "AES"); err != nil {
		t.Fatalf("create after the retried write: %v", err)
	}
}

// C0429: the retry must not lose the lost-update protection. If another
// replica changed this tenant's KMIP state while the write was in flight, the
// write's decision is stale and it fails instead of overwriting.
func TestKMIPWriteRefusesAStaleDecisionAfterAReplicaChangedTheObject(t *testing.T) {
	ctx := t.Context()
	const tenant = "kmip-fence-replica"
	client := []byte("good-client")
	var once sync.Once
	var other *Server
	var otherErr error
	var otherID string
	log, wrapper := fencedKMIPFixture(t, func(log *events.Log, e events.Event) {
		if other != nil && e.TenantID == tenant && e.Type == kmipStateRevokedEventType {
			once.Do(func() { otherErr = other.Destroy(ctx, client, otherID) })
		}
	})
	first, err := NewDurable(ctx, tenant, certAuth{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewDurable(ctx, tenant, certAuth{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	id, err := first.Create(ctx, client, "AES")
	if err != nil {
		t.Fatal(err)
	}
	other, otherID = second, id
	err = first.Revoke(ctx, client, id)
	if otherErr != nil {
		t.Fatalf("the other replica's destroy: %v", otherErr)
	}
	if !errors.Is(err, events.ErrAppendPositionChanged) {
		t.Fatalf("revoke over a replica's destroy = %v; want a stale-decision refusal", err)
	}
	if got := countKMIPEvents(t, log, tenant, kmipStateRevokedEventType); got != 0 {
		t.Fatalf("a stale revoke reached the log (%d events)", got)
	}
}

// C0429: a key pair whose public half could not be recorded and whose destroy
// event is still unwritten does not latch the tenant's server closed. The next
// catch-up writes the destroy event.
func TestKMIPPendingKeyPairCompensationDoesNotLatchTheServer(t *testing.T) {
	ctx := t.Context()
	const tenant = "kmip-fence-orphan"
	log, wrapper := kmipReplicaFixture(t)
	s, err := NewDurable(ctx, tenant, certAuth{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client := []byte("good-client")
	privateID, _, err := s.CreateKeyPair(ctx, client, KeyPairSpec{Algorithm: "ECDSA", Length: 256})
	if err != nil {
		t.Fatal(err)
	}
	// The state the failure path leaves behind.
	s.mu.Lock()
	s.objects[privateID].State = StateDestroyed
	s.orphans = append(s.orphans, orphanedKeyHalf{id: privateID, version: 1})
	s.mu.Unlock()
	if _, err := s.Locate(ctx, client, "AES"); err != nil {
		t.Fatalf("operation with a pending compensation: %v", err)
	}
	if got := countKMIPEvents(t, log, tenant, kmipStateDestroyedEventType); got != 1 {
		t.Fatalf("destroyed events = %d, want the pending compensation written once", got)
	}
	s.mu.Lock()
	pending := len(s.orphans)
	s.mu.Unlock()
	if pending != 0 {
		t.Fatalf("%d compensations still pending", pending)
	}
	fresh, err := NewDurable(ctx, tenant, certAuth{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, err := fresh.GetKey(ctx, client, privateID); err == nil {
		t.Fatal("a replica still serves the private half whose pair was never completed")
	}
}
