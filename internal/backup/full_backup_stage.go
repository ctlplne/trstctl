// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"trstctl.com/trstctl/internal/safefile"
)

// StageFullBackupArtifact copies a verified manifest artifact through checked
// root-relative handles into a private restore directory. Its digest is checked
// again after copying, so restore can use stable bytes after source preflight.
func StageFullBackupArtifact(ctx context.Context, root *os.Root, artifact Artifact, stageDir string) error {
	if artifact.SHA256 == "" || artifact.Bytes < 0 || artifact.Bytes >= math.MaxInt64-1 {
		return errors.New("backup: artifact staging requires a bounded digest")
	}
	if err := validateProtectedArtifactPath(root, artifact.Path); err != nil {
		return fmt.Errorf("backup: artifact staging path: %w", err)
	}
	info, err := root.Lstat(artifact.Path)
	if err != nil {
		return err
	}
	target := filepath.Join(stageDir, artifact.Path)
	if info.IsDir() {
		if err := stageFullBackupTree(ctx, root, artifact.Path, target, artifact.Bytes); err != nil {
			return err
		}
		sum, n, err := HashTree(target)
		if err != nil {
			return err
		}
		if sum != artifact.SHA256 || n != artifact.Bytes {
			return errors.New("backup: staged directory artifact digest does not match")
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return safefile.ErrNotRegular
	}
	if _, err := safefile.CopyRegularFileNoFollow(ctx, root, artifact.Path, target, artifact.Bytes+1); err != nil {
		return err
	}
	sum, n, err := HashFile(target)
	if err != nil {
		return err
	}
	if sum != artifact.SHA256 || n != artifact.Bytes {
		return errors.New("backup: staged file artifact digest does not match")
	}
	return nil
}

func stageFullBackupTree(ctx context.Context, root *os.Root, rel, target string, expectedBytes int64) error {
	var entries int
	var copied int64
	var stage func(string, string) error
	stage = func(dirName, dst string) error {
		dir, err := safefile.OpenDirectory(ctx, root, dirName)
		if err != nil {
			return err
		}
		defer func() { _ = dir.Close() }()
		if err := os.MkdirAll(dst, 0o700); err != nil {
			return err
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			batch, readErr := dir.ReadDir(128)
			for _, entry := range batch {
				entries++
				if entries > maxBackupTreeEntries {
					return errors.New("backup: staged tree exceeds its entry limit")
				}
				child := filepath.Join(dirName, entry.Name())
				childTarget := filepath.Join(dst, entry.Name())
				info, err := root.Lstat(child)
				if err != nil {
					return err
				}
				switch {
				case info.IsDir():
					if err := stage(child, childTarget); err != nil {
						return err
					}
				case info.Mode().IsRegular():
					remaining := expectedBytes - copied
					if remaining < 0 {
						return safefile.ErrFileLimit
					}
					n, err := safefile.CopyRegularFileNoFollow(ctx, root, child, childTarget, remaining+1)
					if err != nil {
						return err
					}
					copied += n
					if copied > expectedBytes {
						return safefile.ErrFileLimit
					}
				default:
					return safefile.ErrNotRegular
				}
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if readErr != nil {
				return readErr
			}
			if len(batch) == 0 {
				return errors.New("backup: staged tree enumeration did not advance")
			}
		}
	}
	if err := stage(rel, target); err != nil {
		return err
	}
	if copied != expectedBytes {
		return errors.New("backup: staged tree byte count does not match")
	}
	return nil
}
