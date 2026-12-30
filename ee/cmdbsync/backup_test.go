// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// Record each pass by instance and idempotency key. A fresh scheduler can
// hide a lost pass by queuing a replacement the first time it runs.
func pendingCMDBPasses(w *world) map[string]string {
	w.t.Helper()
	entries, err := w.s.Outbox.Pending(w.ctx, w.tenant)
	w.must(err)
	passes := make(map[string]string)
	for _, entry := range entries {
		if entry.Destination != Destination {
			continue
		}
		var command passCommand
		w.must(json.Unmarshal(entry.Payload, &command))
		if entry.Status != "pending" || entry.IdempotencyKey == "" || passes[command.InstanceID] != "" {
			w.t.Fatal("expected one pending pass with a stable identity per instance")
		}
		passes[command.InstanceID] = entry.IdempotencyKey
	}
	return passes
}

// The event log restores the instance and the operator's decision. Only the
// independent PostgreSQL artifact can restore the sealed write credential.
// Both streams go to fresh storage, with a pass queued before one operator
// withdrew permission. Check the actual writes at both simulated instances.
func TestEncryptedRestorePreservesCMDBCredentialsAndStop(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	access := func(st *store.Store, path string) tenantseal.Access {
		t.Helper()
		key, err := kek.LoadOrCreate(filepath.Join(root, path))
		w.must(err)
		t.Cleanup(key.Destroy)
		registry, err := tenantseal.NewLocalWrapperRegistry(nil)
		w.must(err)
		cipher, err := tenantseal.NewAccess(st, key, registry)
		w.must(err)
		return cipher
	}
	w.s.Crypto = access(w.st, "deployment.kek")
	active, stopped := startStandIn(t, "127.0.0.1:0"), startStandIn(t, "127.0.0.1:0")
	cert := w.certificate("restore.example.test", nil)
	on := w.configure(active, w.settings(active, "on"))
	off := w.configure(stopped, w.settings(stopped, "off"))
	w.must(w.s.ScheduleDue(w.ctx))
	_, err := w.s.Disable(w.ctx, w.tenant, off.ID)
	w.must(err)
	queued := pendingCMDBPasses(w)
	if len(queued) != 2 || queued[on.ID] == "" || queued[off.ID] == "" {
		t.Fatal("the test needs pending passes for both the enabled and stopped instances")
	}
	if active.written() != 0 || stopped.written() != 0 {
		t.Fatal("an instance received a write before outbox delivery")
	}

	// The test has no concurrent writers. Capture both encrypted streams at
	// one event cut, using separate encryption and integrity keys.
	raw, err := crypto.RandomBytes(64)
	w.must(err)
	keys, err := secret.NewFrom(raw)
	secret.Wipe(raw)
	w.must(err)
	defer keys.Destroy()
	encryption, integrity := keys.Bytes()[:32], keys.Bytes()[32:]
	cut, err := w.log.LastSequence(w.ctx)
	w.must(err)
	stream := func(name string) *backup.EncryptedStreamWriter {
		t.Helper()
		writer, err := backup.CreateEncryptedStream(filepath.Join(root, name), encryption, backup.FullBackupArtifactAAD(name))
		w.must(err)
		return writer
	}
	history := stream("event-log")
	_, err = backup.WriteLogWithKeyThrough(w.ctx, w.log, history, integrity, cut)
	w.must(errors.Join(err, history.Close()))
	state := stream("postgres-state")
	saved, err := backup.WritePostgresStateAtCutWithKey(w.ctx, w.st, state, cut, integrity, backup.PostgresStateIdentity{})
	w.must(errors.Join(err, state.Close()))

	st, err := store.Open(w.ctx, testDSN(t))
	w.must(err)
	t.Cleanup(st.Close)
	w.must(st.WithExtraMigrations(MigrationsFS()).Migrate(w.ctx))
	w.must(st.BootstrapRestoreAdmission(w.ctx))
	restored := access(st, "deployment.kek")
	authorizer, err := crypto.NewBackupRestoreAuthorizer(integrity)
	w.must(err)
	defer authorizer.Destroy()
	nats := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}
	log, err := events.Open(w.ctx, nats, events.WithRequiredAppendAdmission(),
		server.CustodyValidatedEventIngressOption(st, restored), events.WithBackupRestoreAuthorizer(authorizer),
		events.WithHistoryRewriteCoordinator(store.NewHistoryRewriteCoordinator(st)))
	w.must(err)
	defer func() { w.must(log.Close()) }()
	projector := projections.New(st, projections.WithCanonicalEventSource(log), projections.WithEventProjection(NewProjection(st)))
	replay, err := backup.OpenEncryptedStream(filepath.Join(root, "event-log"), encryption, backup.FullBackupArtifactAAD("event-log"))
	w.must(err)
	_, err = backup.RestoreLogWithKey(w.ctx, log, replay, integrity)
	w.must(errors.Join(err, replay.Close()))
	w.must(projector.Rebuild(w.ctx, log))
	dst := &world{t: t, ctx: w.ctx, st: st, log: log, tenant: w.tenant, mode: w.mode}
	dst.restart()
	dst.s.Crypto = restored
	if _, err := dst.s.Preview(dst.ctx, dst.tenant, on.ID); err == nil || !strings.Contains(err.Error(), "write credential") {
		t.Fatalf("event-only recovery must ask for the missing credential, got %v", err)
	}

	rows, err := backup.OpenEncryptedStream(filepath.Join(root, "postgres-state"), encryption, backup.FullBackupArtifactAAD("postgres-state"))
	w.must(err)
	loaded, err := backup.RestorePostgresStateWithKey(w.ctx, st, rows, integrity, backup.PostgresStateIdentity{})
	w.must(errors.Join(err, rows.Close()))
	w.must(projector.Rebuild(w.ctx, log))
	const table = "cmdb_sync_credentials"
	if saved.Tables[table] != 2 || loaded.Tables[table] != 2 || loaded.EventCutSequence != cut {
		t.Fatalf("sealed CMDB credentials exported %d, restored %d at cut %d, want two at cut %d",
			saved.Tables[table], loaded.Tables[table], loaded.EventCutSequence, cut)
	}
	if dst.instance(off.ID).State != StateOff || dst.instance(on.ID).State != StateEnabled {
		t.Fatal("restore changed which instance may receive writes")
	}
	if !maps.Equal(queued, pendingCMDBPasses(dst)) {
		t.Fatal("restore lost or replaced a pending CMDB pass")
	}
	dst.s.Crypto = access(st, "wrong.kek")
	if _, err := dst.s.Preview(dst.ctx, dst.tenant, on.ID); err == nil || !strings.Contains(err.Error(), "cannot be opened") {
		t.Fatalf("restore with another deployment key must refuse the credential, got %v", err)
	}
	dst.s.Crypto = restored
	dst.run()
	dst.run()
	if len(pendingCMDBPasses(dst)) != 0 {
		t.Fatal("a pass was left behind after two dispatches")
	}
	if active.written() != 1 || stopped.written() != 0 {
		t.Fatalf("writes after restore and retry: enabled %d, disabled %d, want 1 and 0", active.written(), stopped.written())
	}
	record := only(t, active)
	items := dst.items(on.ID)
	if record["fingerprint"] != cert.Fingerprint || len(items) != 1 || items[0].SysID != record["sys_id"] || items[0].Status != StatusSynced {
		t.Fatal("the restored worker did not write and verify the original certificate")
	}
}
