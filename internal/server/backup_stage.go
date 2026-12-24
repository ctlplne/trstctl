// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"os"

	"trstctl.com/trstctl/internal/backup"
)

// stageFullRestoreArtifacts pins source, signer, CA, and report input bytes in
// an owned directory before target restore admission. Restore reads these
// verified private copies after the marker is recorded.
func stageFullRestoreArtifacts(ctx context.Context, manifest backup.FullManifest, sourceDir string) (string, error) {
	stageDir, err := os.MkdirTemp("", "trstctl-full-restore-files-")
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stageDir)
		}
	}()
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{"signer-auth-secret", "ca-certificate", "signer-keystore", "audit-signing-key", controlPlaneKeysArtifact, serverTLSIdentityArtifact} {
		artifact, ok := manifestArtifact(manifest, name)
		if (!ok || !artifact.Captured) && name == serverTLSIdentityArtifact {
			continue
		}
		if !ok && (name == "audit-signing-key" || name == controlPlaneKeysArtifact) {
			continue
		}
		if !ok || !artifact.Captured {
			return "", fmt.Errorf("restore: manifest missing captured artifact %s", name)
		}
		if err := backup.StageFullBackupArtifact(ctx, root, artifact, stageDir); err != nil {
			return "", fmt.Errorf("restore: stage artifact %s: %w", name, err)
		}
	}
	if err := stageFullRestoreReportArchive(ctx, manifest, sourceDir, stageDir); err != nil {
		return "", err
	}
	if err := stageFullRestoreSpineArtifacts(ctx, manifest, sourceDir, stageDir); err != nil {
		return "", err
	}
	keep = true
	return stageDir, nil
}

// stageFullRestoreSpineArtifacts pins the event and independent PostgreSQL
// inputs whose authenticated cuts were checked before the restore marker.
func stageFullRestoreSpineArtifacts(ctx context.Context, manifest backup.FullManifest, sourceDir, stageDir string) error {
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{"event-log", "postgres-state"} {
		artifact, ok := manifestArtifact(manifest, name)
		if !ok || !artifact.Captured {
			return fmt.Errorf("restore: manifest missing captured artifact %s", name)
		}
		if err := backup.StageFullBackupArtifact(ctx, root, artifact, stageDir); err != nil {
			return fmt.Errorf("restore: stage artifact %s: %w", name, err)
		}
	}
	return nil
}

// stageFullRestoreReportArchive pins an optional report artifact in the same
// verified private directory as the signer inputs before restore admission.
func stageFullRestoreReportArchive(ctx context.Context, manifest backup.FullManifest, sourceDir, stageDir string) error {
	artifact, ok := manifestArtifact(manifest, reportArchiveArtifactName)
	if !ok || !artifact.Captured {
		return nil
	}
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := backup.StageFullBackupArtifact(ctx, root, artifact, stageDir); err != nil {
		return fmt.Errorf("restore: stage report archive: %w", err)
	}
	return nil
}
