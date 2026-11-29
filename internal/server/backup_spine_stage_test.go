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
	if err := stageFullRestoreSpineArtifacts(t.Context(), manifest, source, stage); err != nil {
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
