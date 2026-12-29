// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/backup"
)

func TestFullRestorePinsVerifiedEventAndPostgresInputs(t *testing.T) {
	source := t.TempDir()
	stage := t.TempDir()
	artifacts := make([]backup.Artifact, 0, 2)
	for _, item := range []struct{ name, path, content string }{
		{"event-log", "events.jsonl", "verified events"},
		{"postgres-state", "postgres-state.jsonl", "verified rows"},
	} {
		path := filepath.Join(source, item.path)
		if err := os.WriteFile(path, []byte(item.content), 0o600); err != nil {
			t.Fatal(err)
		}
		sum, size, err := backup.HashFile(path)
		if err != nil {
			t.Fatal(err)
		}
		artifacts = append(artifacts, backup.Artifact{Name: item.name, Role: item.name,
			Path: item.path, Captured: true, SHA256: sum, Bytes: size})
	}
	manifest := backup.NewFullManifest(artifacts)
	if err := stageFullRestoreSpineArtifacts(t.Context(), manifest, source, stage, nil); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ path, content string }{
		{"events.jsonl", "verified events"},
		{"postgres-state.jsonl", "verified rows"},
	} {
		if err := os.WriteFile(filepath.Join(source, item.path), []byte("later bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(stage, item.path)) // #nosec G304 -- test reads its private stage fixture
		if err != nil || string(got) != item.content {
			t.Fatalf("staged %s = %q, %v", item.path, got, err)
		}
	}
}

// With a backup key both inputs arrive encrypted and are decrypted in the private stage only,
// where their content is compared with the manifest once more.
func TestFullRestoreDecryptsItsInputsInThePrivateStage(t *testing.T) {
	source, key := t.TempDir(), []byte("0123456789abcdef0123456789abcdef")
	enc := &fullBackupEncryption{key: key, keyID: "test"}
	var artifacts []backup.Artifact
	for _, item := range []struct{ name, file, content string }{
		{eventLogArtifact, eventLogFile, "verified events"},
		{postgresStateArtifact, postgresStateFile, "verified rows"},
	} {
		stream, err := createBackupStream(source, item.name, item.file, enc, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write([]byte(item.content)); err != nil {
			t.Fatal(err)
		}
		artifact, err := stream.finish(source)
		if err != nil {
			t.Fatal(err)
		}
		artifacts = append(artifacts, artifact)
	}
	stage := t.TempDir()
	if err := stageFullRestoreSpineArtifacts(t.Context(), backup.NewFullManifest(artifacts), source, stage, key); err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{eventLogFile: "verified events", postgresStateFile: "verified rows"} {
		if got, err := os.ReadFile(filepath.Join(stage, file)); err != nil || string(got) != content { // #nosec G304 -- test reads its private stage fixture
			t.Errorf("staged %s = %q, %v", file, got, err)
		}
		if _, err := os.Stat(filepath.Join(stage, file+".enc")); !os.IsNotExist(err) {
			t.Errorf("the encrypted copy of %s stays in the stage: %v", file, err)
		}
	}
	artifacts[0].PlaintextSHA256 = artifacts[1].PlaintextSHA256
	if err := stageFullRestoreSpineArtifacts(t.Context(), backup.NewFullManifest(artifacts), source, t.TempDir(), key); err == nil {
		t.Error("a content that the manifest does not name was accepted")
	}
}
