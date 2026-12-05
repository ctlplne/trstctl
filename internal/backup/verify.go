// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/safefile"
)

// Checking a backup by recomputing it, not by reading what it claims (epic J2).
//
// A manifest records a SHA-256 for every artifact. Reading those back and
// reporting "integrity: ok" would be checking that the manifest agrees with
// itself, which it always does — the file was written in one pass by the process
// that computed the hashes.
//
// The only statement worth serving is one produced by hashing the bytes on disk
// again and comparing. That is the difference between "this backup says it is
// intact" and "this backup is intact", and it is the whole reason an operator
// looks at a DR page.
//
// The distinction has teeth because the failure it catches is silent: bit rot,
// a truncated copy, an artifact restored from the wrong directory. None of those
// change the manifest, and all of them are discovered during the restore that
// was supposed to save you.

// ArtifactCheck is one artifact's verification result.
type ArtifactCheck struct {
	Name string `json:"name"`
	// Verified is true only when the bytes on disk were hashed and matched.
	Verified bool `json:"verified"`
	// Detail says what went wrong, in terms an operator can act on.
	Detail string `json:"detail,omitempty"`
	// Required marks an artifact the deployment cannot be restored without.
	// A failed optional artifact is a warning; a failed required one means this
	// backup will not restore, and the two must not be shown the same way.
	Required bool `json:"required"`
}

// VerifyReport is what a recomputation found.
type VerifyReport struct {
	// ManifestPath is what was checked.
	ManifestPath string `json:"manifest_path"`
	// CreatedAt is when the backup was taken, from its manifest.
	CreatedAt time.Time `json:"created_at"`
	// CheckedAt is when this verification pass completed.
	CheckedAt time.Time `json:"checked_at,omitempty"`
	// Checks is every artifact, verified or not.
	Checks []ArtifactCheck `json:"checks"`
	// Verified is true only when every REQUIRED artifact re-hashed correctly.
	//
	// Not "no errors": an optional artifact that failed leaves this true and is
	// still reported, because a backup missing a nice-to-have will restore and
	// one missing the event log will not.
	Verified bool `json:"verified"`
	// Unverifiable counts artifacts recorded with no hash to check against.
	//
	// Its own number rather than folded into failures. An artifact the backup
	// never hashed is not corrupt — it is unchecked, and an operator reading a
	// green page deserves to know how much of it was actually examined.
	Unverifiable int `json:"unverifiable"`
}

// FreshFor is how old a verified backup may be and still be the restore point
// for today's change: a daily backup, with two hours' slack. The operations
// dashboard and the upgrade preflight both hold a deployment to it.
const FreshFor = 26 * time.Hour

// ErrVerificationPending means a bounded background pass is still checking the
// configured backup; callers should report unknown until it completes.
var ErrVerificationPending = errors.New("backup verification is in progress")

// VerifyFullBackup re-hashes every artifact in a backup directory.
//
// dir is the directory holding the manifest. Nothing is restored and nothing is
// written: this reads bytes and computes, so it is safe to run against a live
// backup on a schedule.
func VerifyFullBackup(dir string) (VerifyReport, error) {
	manifestPath := filepath.Join(dir, FullManifestName)
	m, err := ReadFullManifest(manifestPath)
	if err != nil {
		return VerifyReport{ManifestPath: manifestPath}, err
	}
	return verifyFullBackupManifest(context.Background(), dir, m, false)
}

// VerifyAuthenticatedFullBackup checks the deployment proof before reporting
// whether the files still match their recorded digests.
func VerifyAuthenticatedFullBackup(dir string, key []byte) (VerifyReport, error) {
	return VerifyAuthenticatedFullBackupContext(context.Background(), dir, key)
}

// VerifyAuthenticatedFullBackupContext bounds file reads by their recorded
// sizes and confines every artifact to regular entries under the set root.
func VerifyAuthenticatedFullBackupContext(ctx context.Context, dir string, key []byte) (VerifyReport, error) {
	manifestPath := filepath.Join(dir, FullManifestName)
	m, err := ReadAuthenticatedFullManifestContext(ctx, manifestPath, key)
	if err != nil {
		return VerifyReport{ManifestPath: manifestPath}, err
	}
	return verifyFullBackupManifest(ctx, dir, m, true)
}

func verifyFullBackupManifest(ctx context.Context, dir string, m FullManifest, protected bool) (VerifyReport, error) {
	manifestPath := filepath.Join(dir, FullManifestName)
	var root *os.Root
	if protected {
		var err error
		root, err = os.OpenRoot(dir)
		if err != nil {
			return VerifyReport{ManifestPath: manifestPath}, err
		}
		defer func() { _ = root.Close() }()
	}
	report := VerifyReport{
		ManifestPath: manifestPath, CreatedAt: m.CreatedAt, Verified: true,
	}
	for _, artifact := range m.Artifacts {
		if err := ctx.Err(); err != nil {
			return VerifyReport{ManifestPath: manifestPath}, err
		}
		if !artifact.Captured {
			// Not in the backup at all. That is a fact about what was taken
			// rather than a corruption, and conflating them would make every
			// partial backup look damaged.
			continue
		}
		check := ArtifactCheck{Name: artifact.Name, Required: artifact.Required}
		path := filepath.Join(dir, artifact.Path)

		var (
			info    os.FileInfo
			statErr error
		)
		if protected {
			statErr = validateProtectedArtifactPath(root, artifact.Path)
			if statErr == nil {
				info, statErr = root.Lstat(artifact.Path)
			}
		} else {
			info, statErr = os.Stat(path)
		}
		switch {
		case statErr != nil && protected:
			check.Detail = "artifact path is not a regular entry inside the backup directory"
		case statErr != nil:
			check.Detail = "the manifest lists this artifact and it is not in the backup directory"
		case artifact.SHA256 == "":
			// Recorded without a hash. Reported as unverifiable rather than
			// verified: there is nothing to compare against, and calling it
			// good would be the manifest agreeing with itself again.
			check.Detail = "the manifest records no checksum for this artifact, so its bytes " +
				"cannot be checked"
			report.Unverifiable++
		default:
			var (
				sum   string
				bytes int64
				hErr  error
			)
			if protected {
				sum, bytes, hErr = hashProtectedArtifact(ctx, root, artifact, info)
			} else if info.IsDir() {
				sum, bytes, hErr = HashTree(path)
			} else {
				sum, bytes, hErr = HashFile(path)
			}
			switch {
			case hErr != nil && protected:
				check.Detail = "artifact could not be verified within the backup directory"
			case hErr != nil:
				check.Detail = fmt.Sprintf("could not read this artifact to check it: %v", hErr)
			case sum != artifact.SHA256:
				check.Detail = "the bytes on disk do not match the checksum recorded when this " +
					"backup was taken; the artifact has changed or been replaced since"
			case artifact.Bytes != 0 && bytes != artifact.Bytes:
				check.Detail = fmt.Sprintf("size is %d bytes, the manifest recorded %d", bytes, artifact.Bytes)
			default:
				check.Verified = true
			}
		}
		if !check.Verified && check.Required {
			// A required artifact that did not re-hash means this backup will
			// not restore. An optional one that failed is reported and does not
			// change the verdict, because the two lead to different decisions.
			report.Verified = false
		}
		report.Checks = append(report.Checks, check)
	}
	sort.Slice(report.Checks, func(i, j int) bool { return report.Checks[i].Name < report.Checks[j].Name })
	if len(report.Checks) == 0 {
		// A manifest listing nothing captured cannot be called verified: there
		// is no evidence either way, and green on an empty set is the most
		// misleading answer available.
		report.Verified = false
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	report.CheckedAt = time.Now().UTC()
	return report, nil
}

// VerifyStagedArtifact re-hashes one captured artifact of a backup set just
// before a restore reads it (C0119). The path must be local, canonical and
// free of symlinks inside dir; a file artifact must be a regular file and a
// tree artifact must hold only directories and regular files; every read is
// bounded by the size the manifest recorded. The error is fixed text, so a
// restore never reports host paths or read errors from outside the set.
func VerifyStagedArtifact(ctx context.Context, dir string, artifact Artifact) error {
	if artifact.SHA256 == "" {
		return errors.New("backup: the manifest records no checksum for this artifact")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("backup: the backup directory is unavailable")
	}
	defer func() { _ = root.Close() }()
	rel := filepath.FromSlash(artifact.Path)
	if err := validateProtectedArtifactPath(root, rel); err != nil {
		return errors.New("backup: artifact path is not a regular entry inside the backup directory")
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return errors.New("backup: artifact path is not a regular entry inside the backup directory")
	}
	artifact.Path = rel
	sum, n, err := hashProtectedArtifact(ctx, root, artifact, info)
	if err != nil {
		return errors.New("backup: artifact could not be verified within the backup directory")
	}
	if sum != artifact.SHA256 || n != artifact.Bytes {
		return errors.New("backup: artifact hash/size mismatch")
	}
	return nil
}

func validateProtectedArtifactPath(root *os.Root, rel string) error {
	if rel == "" || rel == "." || !filepath.IsLocal(rel) || filepath.Clean(rel) != rel {
		return errors.New("backup artifact path is outside the backup directory")
	}
	current := ""
	for _, component := range splitArtifactPath(rel) {
		current = filepath.Join(current, component)
		info, err := root.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("backup artifact path contains a symlink")
		}
	}
	return nil
}

func splitArtifactPath(rel string) []string {
	var parts []string
	for rel != "." && rel != "" {
		dir, file := filepath.Split(rel)
		if file != "" {
			parts = append(parts, file)
		}
		rel = filepath.Clean(dir)
	}
	for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
		parts[left], parts[right] = parts[right], parts[left]
	}
	return parts
}

func hashProtectedArtifact(ctx context.Context, root *os.Root, artifact Artifact, info os.FileInfo) (string, int64, error) {
	if artifact.Bytes < 0 || artifact.Bytes >= math.MaxInt64-1 {
		return "", 0, errors.New("backup artifact has no usable size bound")
	}
	if info.IsDir() {
		return hashProtectedTree(ctx, root, artifact.Path, artifact.Bytes)
	}
	if !info.Mode().IsRegular() || info.Size() != artifact.Bytes {
		return "", 0, safefile.ErrNotRegular
	}
	sum, err := safefile.SHA256RegularFileNoFollow(ctx, root, artifact.Path, artifact.Bytes+1)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(sum), info.Size(), nil
}

const maxBackupTreeEntries = 100000

func hashProtectedTree(ctx context.Context, root *os.Root, tree string, expectedBytes int64) (string, int64, error) {
	var files []string
	entries := 0
	var collect func(string) error
	collect = func(dirName string) error {
		dir, err := safefile.OpenDirectory(ctx, root, dirName)
		if err != nil {
			return err
		}
		defer func() { _ = dir.Close() }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			batch, readErr := dir.ReadDir(128)
			for _, entry := range batch {
				entries++
				if entries > maxBackupTreeEntries {
					return errors.New("backup artifact tree exceeds its entry limit")
				}
				child := filepath.Join(dirName, entry.Name())
				info, err := root.Lstat(child)
				if err != nil {
					return err
				}
				switch {
				case info.IsDir():
					if err := collect(child); err != nil {
						return err
					}
				case info.Mode().IsRegular():
					files = append(files, child)
				default:
					return safefile.ErrNotRegular
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				return readErr
			}
			if len(batch) == 0 {
				return errors.New("backup artifact tree enumeration did not advance")
			}
		}
		return nil
	}
	if err := collect(tree); err != nil {
		return "", 0, err
	}
	sort.Strings(files)
	digest := crypto.NewSHA256HMACDigest(nil)
	var total int64
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return "", total, err
		}
		info, err := root.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > expectedBytes-total {
			return "", total, safefile.ErrFileLimit
		}
		sum, err := safefile.SHA256RegularFileNoFollow(ctx, root, file, info.Size()+1)
		if err != nil {
			return "", total, err
		}
		rel, err := filepath.Rel(tree, file)
		if err != nil {
			return "", total, err
		}
		if _, err := digest.Write([]byte(filepath.ToSlash(rel) + " " + hex.EncodeToString(sum) + "\n")); err != nil {
			return "", total, err
		}
		total += info.Size()
	}
	return digest.SHA256Hex(), total, nil
}
