// SPDX-License-Identifier: BUSL-1.1
package backup_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
)

// CR-045: event-key lifetime and nested sealed-field validation need a finite
// read-only source from the HMAC-verified artifact before target NATS mutation.
func TestVerifiedHistoryReaderUsesArtifactWithoutTargetLogCR045(t *testing.T) {
	key := []byte("fixture-history-reader-integrity-key")
	artifact := makeBackup(t, key)
	called := false
	var escaped *backup.VerifiedHistoryReader
	err := backup.WithVerifiedHistoryReader(t.Context(), bytes.NewReader(artifact), key,
		func(reader *backup.VerifiedHistoryReader) error {
			called = true
			escaped = reader
			return reader.WithHistoryRead(t.Context(), func(ctx context.Context) error {
				head, err := reader.LastSequence(ctx)
				if err != nil || head != 3 {
					t.Fatalf("verified artifact cut=%d err=%v", head, err)
				}
				var first events.Event
				if err := reader.ReplayTypesThrough(ctx, 1, head, []string{"owner.created"}, func(event events.Event) error {
					first = event
					return nil
				}); err != nil {
					return err
				}
				if first.ID == "" || first.Sequence != 1 || string(first.Data) != `{"name":"payments"}` {
					t.Fatalf("artifact reader first event=%+v", first)
				}
				meta, found, err := reader.TenantMetadataByID(ctx, drTenant, first.ID)
				if err != nil || !found || meta.Sequence != 1 || meta.Type != first.Type {
					t.Fatalf("artifact metadata=%+v found=%t err=%v", meta, found, err)
				}
				event, found, err := reader.EventAtSequence(ctx, 1)
				if err != nil || !found || event.ID != first.ID {
					t.Fatalf("artifact sequence event=%+v found=%t err=%v", event, found, err)
				}
				return reader.ReplayTenantMetadataTypesThrough(ctx, drTenant, 1, head,
					[]string{"owner.created"}, func(meta events.EnvelopeMetadata) error {
						if meta.ID != first.ID || meta.Sequence != first.Sequence {
							t.Fatalf("tenant artifact metadata=%+v", meta)
						}
						return nil
					})
			})
		})
	if err != nil || !called {
		t.Fatalf("verified artifact reader called=%t err=%v", called, err)
	}
	if _, err := escaped.LastSequence(t.Context()); err == nil {
		t.Fatal("verified artifact reader remained usable after private spool cleanup")
	}
	called = false
	if err := backup.WithVerifiedHistoryReader(t.Context(), bytes.NewReader(artifact),
		[]byte("wrong-history-reader-integrity-key"),
		func(*backup.VerifiedHistoryReader) error { called = true; return nil }); err == nil || called {
		t.Fatalf("wrong-key artifact reached reader callback=%t err=%v", called, err)
	}
}

var historyDB serving.Databases

func TestMain(m *testing.M) { os.Exit(historyDB.Run(m)) }

func TestVerifiedArtifactReaderSuppliesEventKeyRegistrationLifetimeCR045(t *testing.T) {
	ctx := t.Context()
	const neighbor = "22222222-2222-4222-8222-222222222222"
	st := historyDB.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, closeSource := source.Open(t)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	registrations := make(map[string]orchestrator.TenantRegistrationAuthority)
	for _, tenant := range []string{drTenant, neighbor} {
		if err := orch.RegisterTenant(ctx, tenant, "Recovery customer", "register"); err != nil {
			t.Fatal(err)
		}
		reg, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, log, st, tenant)
		if err != nil {
			t.Fatal(err)
		}
		registrations[tenant] = reg
		if _, err := orch.CreateOwner(ctx, tenant, "team", "Backup operator", "backup@example.test"); err != nil {
			t.Fatal(err)
		}
	}
	head, err := log.LastSequence(ctx)
	if err != nil || head < 4 {
		t.Fatalf("source cut=%d err=%v", head, err)
	}
	closeSource()
	log, closeReopened := source.Open(t)
	key := []byte("fixture-registration-history-key")
	var artifact bytes.Buffer
	if n, err := backup.WriteLogWithKey(ctx, log, &artifact, key); err != nil || n < 0 || uint64(n) != head {
		t.Fatalf("backed up %d records through %d: %v", n, head, err)
	}
	closeReopened()

	if err := backup.WithVerifiedHistoryReader(ctx, bytes.NewReader(artifact.Bytes()), key,
		func(reader *backup.VerifiedHistoryReader) error {
			policy := eventprivacy.SourcePolicy{Reader: reader}
			for tenant, reg := range registrations {
				lifetime, err := policy.LatestLifetime(ctx, tenant)
				if err != nil {
					return err
				}
				if lifetime.Registration.ID != reg.EventID || lifetime.Registration.Sequence != reg.EventSequence ||
					lifetime.Registration.TenantID != tenant || lifetime.Activation != nil {
					t.Fatalf("wrong registration for %s: %+v", tenant, lifetime)
				}
			}
			if _, found, err := reader.TenantMetadataByID(ctx, neighbor, registrations[drTenant].EventID); found || !errors.Is(err, events.ErrConflictingEventIdentity) {
				t.Fatalf("cross-tenant registration found=%t err=%v", found, err)
			}
			return (eventprivacy.SourceKeys{Policy: policy}).VerifyCurrentCustody(ctx)
		}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedArtifactReaderKeepsScopeUntilConcurrentReplayFinishesCR045(t *testing.T) {
	key := []byte("plain concurrent artifact key")
	artifact := makeBackup(t, key)
	entered := make(chan struct{})
	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	scanDone := make(chan error, 1)
	closed := make(chan error, 1)
	go func() {
		closed <- backup.WithVerifiedHistoryReader(context.Background(), bytes.NewReader(artifact), key,
			func(reader *backup.VerifiedHistoryReader) error {
				go func() {
					scanDone <- reader.ReplayThrough(context.Background(), 1, 3, func(events.Event) error {
						select {
						case <-entered:
						default:
							close(entered)
						}
						<-release
						return nil
					})
				}()
				select {
				case <-entered:
					return nil
				case <-time.After(3 * time.Second):
					return context.DeadlineExceeded
				}
			})
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent verified replay did not start")
	}
	select {
	case err := <-closed:
		t.Fatalf("artifact scope ended while replay callback was active: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	released = true
	if err := <-scanDone; err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}
