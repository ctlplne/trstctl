// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	natsserver "github.com/nats-io/nats-server/v2/server"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/reportarchive"
	"trstctl.com/trstctl/internal/secrets"
	"trstctl.com/trstctl/internal/store"
)

func TestRunBackupRequiresExternalPostgresHistoryCoordinator(t *testing.T) {
	cfg := config.Default()
	cfg.NATS.Mode = config.NATSExternal
	cfg.NATS.URL = "nats://127.0.0.1:1"
	cfg.Postgres.Mode = config.PostgresBundled
	cfg.Postgres.DSN = ""

	_, err := RunBackup(context.Background(), cfg, filepath.Join(t.TempDir(), "events.jsonl"))
	if err == nil || !strings.Contains(err.Error(), "external Postgres coordination") {
		t.Fatalf("RunBackup error = %v, want external Postgres history-barrier failure", err)
	}
}

func TestPostgresStateBackupRefusesActivePrivacyPreparationBeforeArtifactBytes(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, serverTestPostgresDSN(t))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	const tenantID = "a1050000-0000-4000-8000-000000000105"
	cleanup := func() {
		_, _ = st.SystemPool().Exec(context.Background(),
			`DELETE FROM privacy_subject_erasure_preparations WHERE tenant_id = $1`, tenantID)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, err := st.SystemPool().Exec(ctx, `INSERT INTO privacy_subject_erasure_preparations
		(tenant_id, operation_id, request_binding, event_id, rewrite_operation_id,
		 target_generation, subject_ref, requested_by_ref, reason, selectors, counts,
		 recovery_fences, erased_at)
		VALUES ($1, 'privacy-backup-guard', 'binding', 'event', 'rewrite', 'generation',
		        $2, '', '', '{}'::jsonb, '{}'::jsonb, '[]'::jsonb, now())`,
		tenantID, strings.Repeat("a", 64)); err != nil {
		t.Fatalf("seed active privacy preparation: %v", err)
	}

	var artifact bytes.Buffer
	if _, err := backup.WritePostgresState(ctx, st, &artifact); !errors.Is(err, store.ErrPrivacySubjectErasurePreparationActive) {
		t.Fatalf("WritePostgresState error = %v, want active privacy preparation", err)
	}
	if artifact.Len() != 0 {
		t.Fatalf("refused PostgreSQL-state backup wrote %d bytes; want no apparently valid artifact", artifact.Len())
	}

	// The lower-level writer accepts only an attested snapshot returned by
	// BeginPostgresStateSnapshot; a caller cannot wrap an already-stale
	// transaction and bypass the fence. Nil/expired attestations fail before bytes.
	artifact.Reset()
	if _, err := backup.WritePostgresStateTx(ctx, nil, &artifact, 17); err == nil {
		t.Fatal("WritePostgresStateTx accepted an unattested snapshot")
	}
	if artifact.Len() != 0 {
		t.Fatalf("refused unattested PostgreSQL-state export wrote %d bytes; want zero", artifact.Len())
	}
}

func TestBackupHistoryReadRetainsCheckpointedSourceBeforePinningExport(t *testing.T) {
	ctx := context.Background()
	const (
		tenantA = "11111111-1111-1111-1111-111111111111"
		tenantB = "22222222-2222-2222-2222-222222222222"
	)
	log, err := eventstest.OpenFixture(ctx, config.NATS{
		Mode: config.NATSEmbedded, StoreDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	pending, err := log.Append(ctx, events.Event{
		ID: "backup-pending-prune", Type: "owner.created", TenantID: tenantA,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := log.Append(ctx, events.Event{
		ID: "backup-other-tenant", Type: "owner.created", TenantID: tenantB,
	})
	if err != nil {
		t.Fatal(err)
	}
	survivor, err := log.Append(ctx, events.Event{
		ID: "backup-after-boundary", Type: "owner.updated", TenantID: tenantA,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkpoints := &backupCheckpointSource{byTenant: map[string]audit.Checkpoint{
		tenantA: {
			TenantID: tenantA, BoundarySeq: pending.Sequence,
			BoundaryHash: "archived-head", RecordCount: 1, ArchiveURI: "memory://archive",
		},
	}}

	competingEntered := make(chan struct{})
	competingDone := make(chan error, 1)
	err = withRecoveredBackupHistoryRead(ctx, log, checkpoints, func(readCtx context.Context) error {
		var live []events.Event
		if err := log.Replay(readCtx, 0, func(event events.Event) error {
			live = append(live, event)
			return nil
		}); err != nil {
			return err
		}
		if len(live) != 3 ||
			live[0].ID != pending.ID || live[0].Sequence != pending.Sequence ||
			live[1].ID != other.ID || live[1].Sequence != other.Sequence ||
			live[2].ID != survivor.ID || live[2].Sequence != survivor.Sequence {
			return fmt.Errorf("pinned backup history = %+v, want all source records at sequences 1, 2, and 3", live)
		}

		// The recovery operation must remain held through the pinned export. A
		// retention/rewrite operation queued here may enter only after fn returns.
		go func() {
			competingDone <- log.WithHistoryOperation(ctx, func(context.Context) error {
				close(competingEntered)
				return nil
			})
		}()
		select {
		case <-competingEntered:
			return errors.New("competing history operation entered during pinned backup export")
		case <-time.After(100 * time.Millisecond):
			return nil
		}
	})
	if err != nil {
		t.Fatalf("withRecoveredBackupHistoryRead: %v", err)
	}
	select {
	case err := <-competingDone:
		if err != nil {
			t.Fatalf("competing history operation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("competing history operation did not continue after backup released")
	}
	if strings.Join(checkpoints.queried, ",") != tenantA {
		t.Fatalf("checkpoint lookup order = %v, want checkpoint tenant A", checkpoints.queried)
	}
	var exact []events.BackupHistoryRecord
	if err := log.ExportBackupHistoryThrough(ctx, survivor.Sequence, func(record events.BackupHistoryRecord) error {
		exact = append(exact, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(exact) != 3 || exact[0].IsGap() ||
		exact[0].Sequence != pending.Sequence || exact[0].Event.ID != pending.ID {
		t.Fatalf("pre-backup history = %+v, want retained source event at sequence 1", exact)
	}
}

func TestBackupHistoryReadFailsClosedOnCheckpointBeyondEventHead(t *testing.T) {
	ctx := context.Background()
	const tenantID = "11111111-1111-1111-1111-111111111111"
	log, err := eventstest.OpenFixture(ctx, config.NATS{
		Mode: config.NATSEmbedded, StoreDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	event, err := log.Append(ctx, events.Event{
		ID: "backup-head", Type: "owner.created", TenantID: tenantID,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkpoints := &backupCheckpointSource{byTenant: map[string]audit.Checkpoint{
		tenantID: {
			TenantID: tenantID, BoundarySeq: event.Sequence + 1,
			BoundaryHash: "ahead", RecordCount: 1, ArchiveURI: "memory://ahead",
		},
	}}
	exported := false
	err = withRecoveredBackupHistoryRead(ctx, log, checkpoints, func(context.Context) error {
		exported = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "outside event head") {
		t.Fatalf("withRecoveredBackupHistoryRead error = %v, want ahead-of-log rejection", err)
	}
	if exported {
		t.Fatal("backup export started with an incoherent checkpoint boundary")
	}
	got, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != event.Sequence {
		t.Fatalf("failed recovery changed event head to %d, want %d", got, event.Sequence)
	}
}

func TestBackupHistoryReadRejectsLegacyCheckpointedPruneWithoutDeletingMore(t *testing.T) {
	ctx := context.Background()
	const tenantID = "11111111-1111-1111-1111-111111111111"
	log, err := eventstest.OpenFixture(ctx, config.NATS{
		Mode: config.NATSEmbedded, StoreDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	first, err := log.Append(ctx, events.Event{
		ID: "legacy-pruned-one", Type: "tenant.registered", TenantID: tenantID,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := log.Append(ctx, events.Event{
		ID: "legacy-pruned-two", Type: "owner.created", TenantID: tenantID,
	})
	if err != nil {
		t.Fatal(err)
	}
	//nolint:staticcheck // Model a legacy physical-retention artifact at the served restore boundary.
	if err := log.PruneTenantThroughCheckpoint(ctx, tenantID, second.Sequence, nil); err != nil {
		t.Fatalf("simulate legacy physical retention: %v", err)
	}
	checkpoints := &backupCheckpointSource{byTenant: map[string]audit.Checkpoint{
		tenantID: {
			TenantID: tenantID, BoundarySeq: second.Sequence,
			BoundaryHash: "legacy-head", RecordCount: 2, ArchiveURI: "memory://legacy",
		},
	}}
	exported := false
	err = withRecoveredBackupHistoryRead(ctx, log, checkpoints, func(context.Context) error {
		exported = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "retained 0 of 2") {
		t.Fatalf("legacy prune error = %v, want incomplete retained-source rejection", err)
	}
	if exported {
		t.Fatal("backup export began after legacy retention removed its AN-2 source")
	}
	var history []events.BackupHistoryRecord
	if err := log.ExportBackupHistoryThrough(ctx, second.Sequence, func(record events.BackupHistoryRecord) error {
		history = append(history, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || !history[0].IsGap() ||
		history[0].Sequence != first.Sequence || history[0].GapThrough != second.Sequence {
		t.Fatalf("legacy history changed during rejection: %+v", history)
	}
}

func TestBackupHistoryReadAcceptsRetainedLegacyProviderArchiveScope(t *testing.T) {
	ctx := context.Background()
	const scope = "provider-control-plane"
	log, err := eventstest.OpenFixture(ctx, config.NATS{
		Mode: config.NATSEmbedded, StoreDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	old, err := log.Append(ctx, events.Event{Type: "provider.isolation.drill", TenantID: scope})
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(ctx, events.Event{Type: audit.EventTypeArchived, TenantID: scope})
	if err != nil {
		t.Fatal(err)
	}
	checkpoints := &backupCheckpointSource{byTenant: map[string]audit.Checkpoint{
		scope: {TenantID: scope, BoundarySeq: old.Sequence, BoundaryHash: "signed-archive-head", RecordCount: 1, ArchiveURI: "memory://legacy-provider-archive"},
	}}
	called := false
	if err := withRecoveredBackupHistoryRead(ctx, log, checkpoints, func(readCtx context.Context) error {
		called = true
		seen := 0
		if err := log.Replay(readCtx, old.Sequence, func(event events.Event) error {
			seen++
			if event.TenantID != scope || (seen == 1 && event.Sequence != old.Sequence) {
				return errors.New("backup changed the legacy Provider partition")
			}
			return nil
		}); err != nil {
			return err
		}
		if seen != 2 {
			return fmt.Errorf("backup kept %d of 2 legacy Provider events", seen)
		}
		return nil
	}); err != nil || !called || len(checkpoints.queried) != 1 || checkpoints.queried[0] != scope {
		t.Fatalf("legacy Provider backup history: called=%v queried=%v err=%v", called, checkpoints.queried, err)
	}
}

type backupCheckpointSource struct {
	byTenant map[string]audit.Checkpoint
	queried  []string
}

func (s *backupCheckpointSource) ListAuditCheckpointTenants(context.Context) ([]string, error) {
	tenants := make([]string, 0, len(s.byTenant))
	for tenantID := range s.byTenant {
		tenants = append(tenants, tenantID)
	}
	sort.Strings(tenants)
	return tenants, nil
}

func (s *backupCheckpointSource) LatestAuditCheckpoint(
	_ context.Context,
	tenantID string,
) (audit.Checkpoint, bool, error) {
	s.queried = append(s.queried, tenantID)
	checkpoint, ok := s.byTenant[tenantID]
	return checkpoint, ok, nil
}

func TestFullBackupEncryptsSensitiveArtifacts(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "signer-auth-secret.bin")
	secretBytes := []byte("signer-auth-token-material")
	if err := os.WriteFile(src, secretBytes, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	defer secret.Wipe(key)
	keyID, err := backup.BackupArtifactKeyID(key)
	if err != nil {
		t.Fatalf("BackupArtifactKeyID: %v", err)
	}
	enc := &fullBackupEncryption{key: key, keyID: keyID}

	artifact, err := fileArtifact(
		"signer-auth-secret",
		"signer-auth-secret",
		src,
		filepath.Join(dir, "backup", "files", "signer-auth-secret.bin"),
		true,
		false,
		true,
		true,
		filepath.Join(dir, "backup"),
		enc,
	)
	if err != nil {
		t.Fatalf("fileArtifact: %v", err)
	}
	if artifact.Encryption == nil {
		t.Fatal("sensitive artifact was captured without encryption metadata")
	}
	stored, err := os.ReadFile(filepath.Join(dir, "backup", filepath.FromSlash(artifact.Path))) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read encrypted artifact: %v", err)
	}
	if bytes.Contains(stored, secretBytes) {
		t.Fatal("encrypted backup artifact still contains signer auth material in plaintext")
	}
	if artifact.PlaintextSHA256 == "" || artifact.PlaintextBytes == 0 {
		t.Fatal("encrypted artifact manifest must keep plaintext digest metadata for restore verification")
	}
}

func TestFullRestoreEncryptionPolicyUsesFixedArtifactRoles(t *testing.T) {
	for _, artifact := range []backup.Artifact{
		{Name: "signer-auth-secret", Role: "signer-auth-secret", Captured: true, Required: true},
		{Name: "signer-keystore", Role: "signer-keystore", Captured: true, Required: true},
		{Name: "audit-signing-key", Role: "audit-signing-key", Captured: true, Required: true},
	} {
		manifest := backup.NewFullManifest([]backup.Artifact{artifact})
		if err := requireFullBackupEncryptionForRestore(manifest, &fullBackupEncryption{}); err == nil {
			t.Fatalf("%s was accepted without required encryption", artifact.Name)
		}
		if err := requireFullBackupEncryptionForRestore(manifest, &fullBackupEncryption{allowUnencrypted: true}); err != nil {
			t.Fatalf("%s explicit plaintext override: %v", artifact.Name, err)
		}
		artifact.Role = "ca-certificate"
		manifest = backup.NewFullManifest([]backup.Artifact{artifact})
		if err := requireFullBackupEncryptionForRestore(manifest, &fullBackupEncryption{allowUnencrypted: true}); err == nil {
			t.Fatalf("%s was accepted with inconsistent role", artifact.Name)
		}
		artifact.Role = artifact.Name
		artifact.Captured = false
		manifest = backup.NewFullManifest([]backup.Artifact{artifact})
		if err := requireFullBackupEncryptionForRestore(manifest, &fullBackupEncryption{}); err == nil {
			t.Fatalf("%s was accepted without captured content", artifact.Name)
		}
	}
}

func TestFullRestoreDecryptsEncryptedArtifact(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "audit-signing-key.pem")
	want := []byte("audit-signing-private-key")
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	key := []byte("abcdef0123456789abcdef0123456789")
	defer secret.Wipe(key)
	keyID, err := backup.BackupArtifactKeyID(key)
	if err != nil {
		t.Fatalf("BackupArtifactKeyID: %v", err)
	}
	enc := &fullBackupEncryption{key: key, keyID: keyID}
	backupDir := filepath.Join(dir, "backup")

	artifact, err := fileArtifact(
		"audit-signing-key",
		"audit-signing-key",
		src,
		filepath.Join(backupDir, "files", "audit-signing-key.pem"),
		true,
		false,
		true,
		true,
		backupDir,
		enc,
	)
	if err != nil {
		t.Fatalf("fileArtifact: %v", err)
	}
	manifest := backup.NewFullManifest([]backup.Artifact{artifact})
	restored := filepath.Join(dir, "restore", "audit-signing-key.pem")
	if err := restoreFileArtifact(manifest, "audit-signing-key", backupDir, restored, key); err != nil {
		t.Fatalf("restoreFileArtifact: %v", err)
	}
	got, err := os.ReadFile(restored) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read restored: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("restored artifact = %q, want %q", got, want)
	}
}

func TestFullRestoreArtifactPairPreflightRequiresMatchingCuts(t *testing.T) {
	eventArtifact := fullRestoreEmptyEventArtifact(t)
	matchedPostgres := fullRestoreEmptyPostgresArtifact(t, 0)
	// Zero identity: this test covers cut PAIRING, not artifact authentication
	// (that is TestBackupDigestIsKeyed / TestPostgresStateVerifyRejectsWrongKey).
	if err := verifyFullRestoreArtifactPair(
		bytes.NewReader(eventArtifact),
		bytes.NewReader(matchedPostgres),
		nil,
		backup.PostgresStateIdentity{},
	); err != nil {
		t.Fatalf("matching full-restore artifacts rejected: %v", err)
	}

	mismatchedPostgres := fullRestoreEmptyPostgresArtifact(t, 1)
	err := verifyFullRestoreArtifactPair(
		bytes.NewReader(eventArtifact),
		bytes.NewReader(mismatchedPostgres),
		nil,
		backup.PostgresStateIdentity{},
	)
	if err == nil {
		t.Fatal("full-restore preflight accepted event cut 0 paired with postgres cut 1")
	}
	for _, want := range []string{"cut mismatch", "event log names cut 0", "postgres state names cut 1", "before any restore mutation"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("mismatch error = %v, want %q", err, want)
		}
	}
}

func fullRestoreEmptyEventArtifact(t *testing.T) []byte {
	t.Helper()
	type eventHeader struct {
		Format           string    `json:"format"`
		Version          int       `json:"version"`
		CreatedAt        time.Time `json:"created_at"`
		EventCutSequence uint64    `json:"event_cut_sequence,omitempty"`
		HistoryLayout    string    `json:"history_layout,omitempty"`
	}
	type eventTrailer struct {
		Format           string `json:"format"`
		SHA256           string `json:"sha256"`
		Records          int    `json:"records"`
		Entries          int    `json:"entries,omitempty"`
		EventCutSequence uint64 `json:"event_cut_sequence,omitempty"`
		HistoryLayout    string `json:"history_layout,omitempty"`
	}
	var prefix bytes.Buffer
	if err := json.NewEncoder(&prefix).Encode(eventHeader{
		Format: "trstctl-event-log-backup", Version: 2,
		CreatedAt: time.Unix(0, 0).UTC(), HistoryLayout: "exact-sequence-v1",
	}); err != nil {
		t.Fatal(err)
	}
	var artifact bytes.Buffer
	artifact.Write(prefix.Bytes())
	if err := json.NewEncoder(&artifact).Encode(eventTrailer{
		Format:        "trstctl-event-log-backup-trailer",
		SHA256:        crypto.SHA256Hex(prefix.Bytes()),
		Records:       0,
		HistoryLayout: "exact-sequence-v1",
	}); err != nil {
		t.Fatal(err)
	}
	return artifact.Bytes()
}

func fullRestoreEmptyPostgresArtifact(t *testing.T, cut uint64) []byte {
	t.Helper()
	type postgresHeader struct {
		Format           string    `json:"format"`
		Version          int       `json:"version"`
		CreatedAt        time.Time `json:"created_at"`
		Tables           []string  `json:"tables"`
		EventCutSequence uint64    `json:"event_cut_sequence,omitempty"`
	}
	type postgresTrailer struct {
		Format           string         `json:"format"`
		SHA256           string         `json:"sha256"`
		Records          int            `json:"records"`
		Tables           map[string]int `json:"tables"`
		EventCutSequence uint64         `json:"event_cut_sequence,omitempty"`
	}
	tables := append([]string(nil), backup.RecoveredFromPostgresBackup...)
	sort.Strings(tables)
	var prefix bytes.Buffer
	if err := json.NewEncoder(&prefix).Encode(postgresHeader{
		Format: "trstctl-postgres-state-backup", Version: 1,
		CreatedAt: time.Unix(0, 0).UTC(), Tables: tables,
		EventCutSequence: cut,
	}); err != nil {
		t.Fatal(err)
	}
	var artifact bytes.Buffer
	artifact.Write(prefix.Bytes())
	if err := json.NewEncoder(&artifact).Encode(postgresTrailer{
		Format:  "trstctl-postgres-state-backup-trailer",
		SHA256:  crypto.SHA256Hex(prefix.Bytes()),
		Records: 0, Tables: map[string]int{},
		EventCutSequence: cut,
	}); err != nil {
		t.Fatal(err)
	}
	return artifact.Bytes()
}

func TestFullBackupDirectoryArtifactsRestoreAndVerify(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "event-log")
	if err := os.MkdirAll(filepath.Join(src, "stream"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "stream", "events.dat"), []byte("event log bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(dir, "backup")

	artifact, err := dirArtifact("event-log", "event-log", src, filepath.Join(backupDir, "event-log"), true, false, true, backupDir, nil)
	if err != nil {
		t.Fatalf("dirArtifact: %v", err)
	}
	if !artifact.Captured || artifact.Path != "event-log" || artifact.SHA256 == "" || artifact.Bytes == 0 {
		t.Fatalf("captured directory artifact incomplete: %+v", artifact)
	}
	if err := verifyStoredDirArtifact(artifact, "event-log", filepath.Join(backupDir, filepath.FromSlash(artifact.Path))); err != nil {
		t.Fatalf("verifyStoredDirArtifact: %v", err)
	}
	restored := filepath.Join(dir, "restore", "event-log")
	if err := restoreDirArtifact(backup.NewFullManifest([]backup.Artifact{artifact}), "event-log", backupDir, restored, nil); err != nil {
		t.Fatalf("restoreDirArtifact: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(restored, "stream", "events.dat")) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read restored tree: %v", err)
	}
	if string(got) != "event log bytes" {
		t.Fatalf("restored tree content = %q", got)
	}
	bad := artifact
	bad.SHA256 = "sha256:not-the-tree"
	if err := verifyStoredDirArtifact(bad, "event-log", filepath.Join(backupDir, filepath.FromSlash(artifact.Path))); err == nil {
		t.Fatal("verifyStoredDirArtifact accepted a mismatched digest")
	}
	if _, ok := manifestArtifact(backup.NewFullManifest([]backup.Artifact{artifact}), "event-log"); !ok {
		t.Fatal("manifestArtifact did not find captured event-log")
	}
	if got, err := artifactPath(backupDir, backup.Artifact{Path: "event-log"}); err != nil || got != filepath.Join(backupDir, "event-log") {
		t.Fatalf("artifactPath relative = %q, err = %v", got, err)
	}
}

func TestFullBackupEncryptedDirectoryAndRestorePolicy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "signer-keystore")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	secretBytes := []byte("sealed signer keystore bytes")
	if err := os.WriteFile(filepath.Join(src, "keystore.bin"), secretBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	defer secret.Wipe(key)
	keyID, err := backup.BackupArtifactKeyID(key)
	if err != nil {
		t.Fatalf("BackupArtifactKeyID: %v", err)
	}
	enc := &fullBackupEncryption{key: key, keyID: keyID}
	backupDir := filepath.Join(dir, "backup")

	artifact, err := dirArtifact("signer-keystore", "signer-keystore", src, filepath.Join(backupDir, "signer-keystore"), true, true, true, backupDir, enc)
	if err != nil {
		t.Fatalf("encrypted dirArtifact: %v", err)
	}
	if artifact.Encryption == nil || artifact.PlaintextSHA256 == "" || !strings.HasSuffix(artifact.Path, ".enc") {
		t.Fatalf("encrypted directory artifact incomplete: %+v", artifact)
	}
	containsPlaintext, err := treeContainsBytes(filepath.Join(backupDir, filepath.FromSlash(artifact.Path)), secretBytes)
	if err != nil {
		t.Fatalf("inspect encrypted tree artifact: %v", err)
	}
	if containsPlaintext {
		t.Fatal("encrypted directory artifact contains plaintext keystore bytes")
	}
	if err := restoreDirArtifact(backup.NewFullManifest([]backup.Artifact{artifact}), "signer-keystore", backupDir, filepath.Join(dir, "restored-keystore"), key); err != nil {
		t.Fatalf("restore encrypted dirArtifact: %v", err)
	}
	if err := validateArtifactEncryption(artifact, "signer-keystore"); err != nil {
		t.Fatalf("validateArtifactEncryption: %v", err)
	}
	if err := requireFullBackupEncryptionForRestore(backup.NewFullManifest([]backup.Artifact{artifact}), &fullBackupEncryption{key: key, keyID: "wrong"}); err == nil {
		t.Fatal("restore policy accepted the wrong backup encryption key")
	}
	if err := requireFullBackupEncryptionForRestore(backup.NewFullManifest([]backup.Artifact{{Name: "plain", Sensitive: true, Captured: true}}), &fullBackupEncryption{allowUnencrypted: true}); err != nil {
		t.Fatalf("restore policy rejected explicit plaintext override: %v", err)
	}
	keyFile := filepath.Join(dir, "backup.key")
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	fromConfig, err := fullBackupEncryptionFromConfig(&config.Config{Backup: config.Backup{EncryptionKeyFile: keyFile}})
	if err != nil {
		t.Fatalf("fullBackupEncryptionFromConfig: %v", err)
	}
	defer fromConfig.wipe()
	if !fromConfig.enabled() || fromConfig.manifestEncryption().KeyID != keyID || !fromConfig.manifestEncryption().SensitiveArtifactsEncrypted {
		t.Fatalf("encryption config did not produce manifest metadata: %+v", fromConfig.manifestEncryption())
	}
	plain, err := fullBackupEncryptionFromConfig(&config.Config{Backup: config.Backup{AllowUnencrypted: true}})
	if err != nil {
		t.Fatalf("plaintext fullBackupEncryptionFromConfig: %v", err)
	}
	if plain.enabled() || !plain.manifestEncryption().AllowUnencryptedSensitiveArtifactsOverride {
		t.Fatalf("plaintext backup override metadata = %+v", plain.manifestEncryption())
	}
}

func TestRestoreFileArtifactRequiresConfinedSource(t *testing.T) {
	parent := t.TempDir()
	backupDir := filepath.Join(parent, "backup")
	if err := os.MkdirAll(filepath.Join(backupDir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.bin")
	if err := os.WriteFile(outside, []byte("source fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "inside.bin"), []byte("source fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(backupDir, "link.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, filepath.Join(backupDir, "parent-link")); err != nil {
		t.Fatal(err)
	}
	sum, n, err := backup.HashFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{outside, "../outside.bin", "link.bin", "parent-link/outside.bin", "nested/../inside.bin"} {
		t.Run(rel, func(t *testing.T) {
			artifact := backup.Artifact{Name: "signer-auth-secret", Path: rel, SHA256: sum, Bytes: n, Captured: true, Required: true}
			dst := filepath.Join(t.TempDir(), "restored.bin")
			if err := restoreFileArtifact(backup.NewFullManifest([]backup.Artifact{artifact}), artifact.Name,
				backupDir, dst, nil); err == nil {
				t.Fatal("restore accepted an artifact path outside the staged manifest location")
			}
			if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("restore destination exists after refusal: %v", err)
			}
		})
	}
}

// The scheduled J2 verdict must exercise the artifact an operator would
// deliver during an outage, not a private event-only shortcut. This proof uses
// the shipped signer binary, real external JetStream, real PostgreSQL, the
// production full-backup/full-restore functions, an isolated NATS target, and
// the recovered server's real /readyz handler.
func TestScheduledRestoreDrillRestoresFullDeliveredSetAndRecoveredRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the shipped signer with real PostgreSQL and NATS")
	}
	assertNoSourceTreeSignerAuthSecret(t, "restore-drill preflight")
	installSiblingSignerBinary(t)
	assertNoSourceTreeSignerAuthSecret(t, "building the shipped signer")
	ctx := context.Background()
	dir := t.TempDir()

	nats := startBackupTestNATS(t)
	cfg := config.Default()
	cfg.Postgres.Mode = config.PostgresExternal
	cfg.Postgres.DSN = serverTestPostgresDSN(t)
	cfg.NATS = config.NATS{
		Mode: config.NATSExternal, URL: nats.ClientURL(), Replicas: 1,
		AllowSingleReplica: true, AllowPlaintextDev: true,
	}
	cfg.Secrets.KEKFile = filepath.Join(dir, "source", "deployment-kek.bin")
	cfg.Signer.KeyStoreDir = filepath.Join(dir, "source", "signer-keystore")
	cfg.Signer.AuthSecretFile = filepath.Join(dir, "source", "signer-auth-secret.bin")
	socketDir, err := os.MkdirTemp("", "trstctl-drill-signer-")
	if err != nil {
		t.Fatalf("create short signer socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	cfg.Signer.Socket = filepath.Join(socketDir, "s.sock")
	cfg.Signer.AllowInsecureDevNonLinux = runtime.GOOS != "linux"
	cfg.Audit.SigningKeyFile = filepath.Join(dir, "source", "legacy-audit.pem")
	cfg.CA.CertFile = filepath.Join(dir, "source", "issuing-ca.crt")
	cfg.Backup.EncryptionKeyFile = filepath.Join(dir, "backup-encryption-key.bin")
	cfg.Audit.ArchiveDir = filepath.Join(dir, "source", "audit-archive")
	if err := os.MkdirAll(filepath.Dir(cfg.Secrets.KEKFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.Audit.ArchiveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kek, err := secrets.LoadOrCreateKEK(cfg.Secrets.KEKFile)
	if err != nil {
		t.Fatalf("create deployment KEK: %v", err)
	}
	kek.Destroy()
	if err := os.WriteFile(cfg.Backup.EncryptionKeyFile, []byte("0123456789abcdef0123456789abcdef"), 0o400); err != nil {
		t.Fatalf("write backup encryption key: %v", err)
	}

	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		t.Fatalf("open source store: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate source store: %v", err)
	}
	resetServerTestStore(t, st)
	const tenantID = "11111111-1111-1111-1111-111111111111"
	now := time.Now().UTC()
	if _, err := st.SystemPool().Exec(ctx,
		`INSERT INTO provider_tenants (tenant_id, slug, name, status, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		tenantID, "drill-customer", "Drill Customer", "suspended", now.Add(-time.Hour), now); err != nil {
		t.Fatalf("seed provider tenant: %v", err)
	}
	if _, err := st.SystemPool().Exec(ctx,
		`INSERT INTO provider_breakglass_grants
		 (id, tenant_id, operator_id, operator_email, reason, requested_at, expires_at,
		  consented_at, consented_by, consented_at_2, consented_by_2, use_count)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		"drill-breakglass", tenantID, "operator", "operator@example.test", "drill proof",
		now.Add(-30*time.Minute), now.Add(30*time.Minute), now.Add(-20*time.Minute),
		"approver-one", now.Add(-10*time.Minute), "approver-two", 2); err != nil {
		t.Fatalf("seed break-glass ledger: %v", err)
	}

	sourceLog, err := eventstest.OpenFixture(ctx, cfg.NATS)
	if err != nil {
		t.Fatalf("open source event log: %v", err)
	}
	if _, err := sourceLog.Append(ctx, events.Event{
		ID: "drill-tenant-event", Type: projections.EventTenantRegistered,
		TenantID: tenantID, SchemaVersion: 1, Time: now,
		Data: []byte(`{"name":"Drill Customer"}`),
	}); err != nil {
		t.Fatalf("append source tenant event: %v", err)
	}
	if err := sourceLog.Close(); err != nil {
		t.Fatalf("close source event log: %v", err)
	}

	// Provision a real issuing key/certificate before the backup. The restored
	// server must bind this certificate to the recovered signer handle; a dummy
	// PEM would let file copying pass while runtime assembly correctly failed.
	signerRuntime, err := openRunSigner(ctx, cfg)
	if err != nil {
		t.Fatalf("start source signer: %v", err)
	}
	assertNoSourceTreeSignerAuthSecret(t, "starting the source signer")
	provisioner := &Server{signAuthz: signerRuntime.tokenProvider}
	if err := provisioner.provisionCA(ctx, signerRuntime.signer.Client(), "Drill Source CA", cfg.CA.CertFile, cfg.CA.PublicCertFile); err != nil {
		signerRuntime.Close()
		t.Fatalf("provision source CA: %v", err)
	}
	signerRuntime.Close()
	// A second backup must restore signed drill history already recorded by the
	// first one. Older test artifacts contained only tenant registration, so
	// they missed the production replay failure after the first scheduled drill.
	evidenceRuntime, auditKey, err := openAuditSigningRuntime(ctx, cfg)
	if err != nil {
		t.Fatalf("open source audit signing runtime: %v", err)
	}
	const drillID = "source-drill-before-next-backup"
	drillEvidence, err := backup.SignDrillEvidence(ctx, auditKey, drillID, backup.DrillAttestation{
		Outcome: backup.DrillRestored, StartedAt: now.Add(-time.Minute),
		CompletedAt: now, EventsRestored: 1, PostgresRecordsRestored: 2,
		ArtifactsRestored: []string{"event-log", "postgres-state", "signer-keystore"},
		FullSetRestored:   true, StoreHealthy: true, EventLogHealthy: true,
		SignerHealthy: true, ServerHealthy: true, Detail: "source restore verified",
	}, 24*time.Hour, time.Hour)
	if err != nil {
		evidenceRuntime.Close()
		t.Fatalf("sign source restore drill: %v", err)
	}
	data, err := json.Marshal(projections.RestoreDrillRecorded{
		AttestationID: projections.RestoreDrillAttestationID(tenantID, drillID), Evidence: drillEvidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	sourceLog, err = eventstest.OpenFixture(ctx, cfg.NATS)
	if err != nil {
		t.Fatalf("reopen source event log: %v", err)
	}
	if _, err := sourceLog.Append(ctx, events.Event{
		ID: "drill-evidence-event", Type: projections.EventRestoreDrillRecorded,
		TenantID: tenantID, SchemaVersion: 1, Time: now, Data: data,
	}); err != nil {
		t.Fatalf("append source restore-drill evidence: %v", err)
	}
	if err := projections.New(st, projections.WithRestoreDrillVerificationKeys(auditKey.JWKS())).Rebuild(ctx, sourceLog); err != nil {
		t.Fatalf("project source signed drill history before backup: %v", err)
	}
	evidenceRuntime.Close()
	if err := sourceLog.Close(); err != nil {
		t.Fatalf("close source event log with drill history: %v", err)
	}

	// A246: a stored secret, sealed as the server seals it, that the drill must
	// open under the restored keys.
	sealKEK, err := secrets.LoadOrCreateKEK(cfg.Secrets.KEKFile)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, sourceCrypto, _, err := idempotencyResultProtectionFromConfig(cfg.Secrets, st, sealKEK, nil)
	if err != nil {
		t.Fatal(err)
	}
	drillSecret, err := sealTenantValue(ctx, sourceCrypto, nil, tenantID, []byte("drill secret value"), []byte(tenantID+"/secret-store/drill-db-password"))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSecretFixture(t, st, tenantID, "drill-db-password", drillSecret)
	sealKEK.Destroy()

	// A206: a completed compliance report run whose signed report lives in the
	// archive outside the replay log; the drill must restore and check it.
	report := []byte(`{"signed_export":{"report":"drill","signature":"AQ=="}}`)
	reportRef, reportDigest, err := reportarchive.Dir{Root: cfg.Audit.ArchiveDir}.Put(tenantID, "11111111-1111-4111-8111-0000000000a6", report)
	if err != nil {
		t.Fatalf("archive a source report: %v", err)
	}
	seedCompletedReportRun(t, st, tenantID, "11111111-1111-4111-8111-0000000000b6", "11111111-1111-4111-8111-0000000000a6",
		now.Add(-2*time.Hour).Truncate(time.Hour), reportRef, reportDigest)

	backupDir := filepath.Join(dir, "delivered-backup")
	if _, err := RunFullBackup(ctx, cfg, backupDir); err != nil {
		t.Fatalf("RunFullBackup: %v", err)
	}
	// A backup worker can see a directory at the same path as the signer's
	// keystore while its container has mounted a different volume there. It must
	// refuse a plausible manifest when that directory lacks the live CA handle.
	wrongCfg := *cfg
	wrongCfg.Signer.KeyStoreDir = filepath.Join(dir, "unrelated-signer-keystore")
	wrongCfg.Signer.Socket = filepath.Join(socketDir, "wrong.sock")
	wrongDir := filepath.Join(dir, "wrong-backup")
	if _, err := RunFullBackup(ctx, &wrongCfg, wrongDir); err == nil || !strings.Contains(err.Error(), "issuing-ca.key") {
		t.Fatalf("full backup with unrelated signer custody error = %v, want missing CA-key refusal", err)
	}
	if _, err := os.Stat(filepath.Join(wrongDir, backup.FullManifestName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong-custody backup published a manifest: %v", err)
	}
	assertNoSourceTreeSignerAuthSecret(t, "full backup")
	att, err := RunRestoreDrill(ctx, cfg, backupDir)
	if err != nil {
		t.Fatalf("RunRestoreDrill: %v; attestation=%+v", err, att)
	}
	assertNoSourceTreeSignerAuthSecret(t, "successful restore drill")
	if att.Outcome != backup.DrillRestored || !att.FullSetRestored {
		t.Fatalf("drill outcome = %q full_set=%v: %s", att.Outcome, att.FullSetRestored, att.Detail)
	}
	if att.EventsRestored != 2 {
		t.Errorf("events restored = %d, want 2 including signed drill history", att.EventsRestored)
	}
	if att.PostgresTablesRestored["provider_tenants"] != 1 ||
		att.PostgresTablesRestored["provider_breakglass_grants"] != 1 {
		t.Errorf("provider state restore evidence = %+v, want one registry and one break-glass row", att.PostgresTablesRestored)
	}
	if !att.StoreHealthy || !att.EventLogHealthy || !att.SignerHealthy || !att.ServerHealthy {
		t.Errorf("recovered health = postgres:%v event-log:%v signer:%v server:%v, want all true",
			att.StoreHealthy, att.EventLogHealthy, att.SignerHealthy, att.ServerHealthy)
	}
	if att.ReportsRestored != 1 || !strings.Contains(att.Detail, "1 compliance reports restored") {
		t.Errorf("drill reports restored = %d (%s), want the source report", att.ReportsRestored, att.Detail)
	}
	// A246: what the restored target read back against the backup.
	if att.EventsVerified != 2 || att.KeysVerified != 1 || att.SecretsVerified != 2 {
		t.Errorf("read back against the backup: events %d, keys %d, secrets %d; want 2, 1 (the issuing CA) and 2 (the secret's current value and its version)",
			att.EventsVerified, att.KeysVerified, att.SecretsVerified)
	}
	for _, name := range []string{"event-log", "postgres-state", "signer-auth-secret", "signer-keystore", "ca-certificate", "report-archive"} {
		if !backupContainsString(att.ArtifactsRestored, name) {
			t.Errorf("restored artifacts %v do not include %s", att.ArtifactsRestored, name)
		}
	}

	// A246: a stored secret that no longer opens under the deployment's keys
	// restores byte for byte; reading it back must fail the drill, naming only
	// the check in the signed attestation.
	flipLastByte := func() {
		t.Helper()
		if _, err := st.SystemPool().Exec(ctx, `UPDATE secret_store_versions
			SET sealed = set_byte(sealed, length(sealed)-1, get_byte(sealed, length(sealed)-1) # 1)
			WHERE tenant_id = $1 AND name = 'drill-db-password'`, tenantID); err != nil {
			t.Fatal(err)
		}
	}
	flipLastByte()
	tamperedDir := filepath.Join(dir, "tampered-secret-backup")
	if _, err := RunFullBackup(ctx, cfg, tamperedDir); err != nil {
		t.Fatalf("RunFullBackup with a secret that does not open: %v", err)
	}
	tampered, err := RunRestoreDrill(ctx, cfg, tamperedDir)
	var inconsistent *backup.RestoreInconsistency
	if tampered.Outcome != backup.DrillFailed || !errors.As(err, &inconsistent) || inconsistent.Check != backup.ConsistencySecrets {
		t.Fatalf("a secret that does not open: outcome %q, error %v: %s", tampered.Outcome, err, tampered.Detail)
	}
	if !strings.Contains(tampered.Detail, "stored secrets") || strings.Contains(tampered.Detail, "drill-db-password") {
		t.Fatalf("tampered-secret drill detail: %s", tampered.Detail)
	}
	flipLastByte()

	// The isolated drill may copy production inputs but must not rewrite them.
	var sourceProviderTenants int
	if err := st.SystemPool().QueryRow(ctx,
		`SELECT count(*) FROM provider_tenants WHERE tenant_id = $1`, tenantID).Scan(&sourceProviderTenants); err != nil {
		t.Fatalf("read source after drill: %v", err)
	}
	if sourceProviderTenants != 1 {
		t.Fatalf("drill changed source provider registry: rows=%d, want 1", sourceProviderTenants)
	}

	// A self-consistent but incomplete manifest used to be enough for the
	// event-only scheduler to report green. Remove one required delivered
	// artifact and prove the production full-restore path makes the verdict red.
	manifest, err := backup.ReadFullManifest(filepath.Join(backupDir, backup.FullManifestName))
	if err != nil {
		t.Fatalf("read full manifest for missing-artifact proof: %v", err)
	}
	kept := manifest.Artifacts[:0]
	for _, artifact := range manifest.Artifacts {
		if artifact.Name != "signer-keystore" {
			kept = append(kept, artifact)
		}
	}
	manifest.Artifacts = kept
	// The drill verifies the manifest under the deployment key before it trusts
	// any hash, so the incomplete manifest must be re-authenticated; an unsigned
	// rewrite is refused earlier with the generic "did not verify" verdict.
	integrityKey, err := backupIntegrityKey(cfg)
	if err != nil {
		t.Fatalf("derive backup integrity key: %v", err)
	}
	if err := backup.WriteAuthenticatedFullManifest(filepath.Join(backupDir, backup.FullManifestName), manifest, integrityKey); err != nil {
		t.Fatalf("write incomplete manifest: %v", err)
	}
	secret.Wipe(integrityKey)
	missing, err := RunRestoreDrill(ctx, cfg, backupDir)
	if err == nil || !strings.Contains(err.Error(), "manifest missing captured artifact signer-keystore") {
		t.Fatalf("failed drill must attest and return its private diagnostic: %v", err)
	}
	if missing.Outcome != backup.DrillFailed || missing.FullSetRestored {
		t.Fatalf("missing signer-keystore drill = outcome:%q full_set:%v detail:%s",
			missing.Outcome, missing.FullSetRestored, missing.Detail)
	}
}

func installSiblingSignerBinary(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate server test binary: %v", err)
	}
	binary := filepath.Join(filepath.Dir(exe), "trstctl-signer")
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	repoRoot := filepath.Clean(filepath.Join(workingDir, "../.."))
	cmd := exec.Command("go", "build", "-o", binary, "./cmd/trstctl-signer") // #nosec G204 -- fixed repository binary and test-owned destination (CWE-78)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sibling trstctl-signer: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(binary) })
}

func startBackupTestNATS(t *testing.T) *natsserver.Server {
	t.Helper()
	srv, err := natsserver.NewServer(&natsserver.Options{
		ServerName: "full-restore-drill-source", JetStream: true,
		StoreDir: t.TempDir(), Port: -1,
	})
	if err != nil {
		t.Fatalf("create NATS server: %v", err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		srv.Shutdown()
		t.Fatal("NATS server not ready")
	}
	t.Cleanup(srv.Shutdown)
	return srv
}

func backupContainsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func treeContainsBytes(root string, needle []byte) (bool, error) {
	found := false
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || found || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path) // #nosec G122 G304 -- test reads its own fixture/tempdir path (CWE-22, CWE-367)
		if err != nil {
			return err
		}
		if bytes.Contains(data, needle) {
			found = true
		}
		return nil
	})
	return found, err
}

// C0459: a new full backup refuses an encryption key file shorter than 32 bytes, while
// a restore still accepts the key an older backup was made with.
func TestFullBackupRefusesAShortEncryptionKeyForNewBackups(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, []byte("correct horse"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Backup: config.Backup{EncryptionKeyFile: short}}
	if enc, err := fullBackupEncryptionForNewBackup(cfg); err == nil {
		enc.wipe()
		t.Fatal("a 13-byte backup key was accepted for a new backup")
	}
	restore, err := fullBackupEncryptionFromConfig(cfg)
	if err != nil || !restore.enabled() {
		t.Fatalf("a restore must still read the older short key: %v", err)
	}
	restore.wipe()

	strong := filepath.Join(dir, "strong.key")
	if err := os.WriteFile(strong, bytes.Repeat([]byte{0x5a}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	enc, err := fullBackupEncryptionForNewBackup(&config.Config{Backup: config.Backup{EncryptionKeyFile: strong}})
	if err != nil {
		t.Fatalf("a 32-byte key was refused: %v", err)
	}
	enc.wipe()
}
