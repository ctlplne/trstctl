// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"os"

	"trstctl.com/trstctl/internal/backup"
)

// stageFullRestoreSignerArtifacts pins the signer and CA input bytes in an
// owned directory before target restore admission. The ordinary restore path
// reads only these verified private copies after the marker is recorded.
func stageFullRestoreSignerArtifacts(ctx context.Context, manifest backup.FullManifest, sourceDir string) (string, error) {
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
	for _, name := range []string{"signer-auth-secret", "ca-certificate", "signer-keystore", "audit-signing-key"} {
		artifact, ok := manifestArtifact(manifest, name)
		if !ok && name == "audit-signing-key" {
			continue
		}
		if !ok || !artifact.Captured {
			return "", fmt.Errorf("restore: manifest missing captured artifact %s", name)
		}
		if err := backup.StageFullBackupArtifact(ctx, root, artifact, stageDir); err != nil {
			return "", fmt.Errorf("restore: stage artifact %s: %w", name, err)
		}
	}
	keep = true
	return stageDir, nil
}
