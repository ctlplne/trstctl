// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"trstctl.com/trstctl/internal/backup"
)

// The two large files of a full backup: the event history and the independent database rows.
// They hold names, addresses, hosts and hashes of access keys, so they are as sensitive as the
// keys beside them. A restore reads them under these names in its private stage.
const (
	eventLogArtifact      = "event-log"
	postgresStateArtifact = "postgres-state"
	eventLogFile          = "events.jsonl"
	postgresStateFile     = "postgres-state.jsonl"
)

// backupStream is one of these files while it is written: encrypted with the backup key on its
// way to the disk, or in clear where the operator allowed a backup without a key.
type backupStream struct {
	io.WriteCloser
	name, path string
	sealed     *backup.EncryptedStreamWriter
	keyID      string
	olderForm  bool
}

// createBackupStream opens one of the two files. olderForm writes it in clear
// for a release that reads it only so (backup.LastPlainStreamSchema).
func createBackupStream(dir, name, file string, enc *fullBackupEncryption, olderForm bool) (*backupStream, error) {
	s := &backupStream{name: name, path: filepath.Join(dir, file), olderForm: olderForm}
	if !enc.enabled() || olderForm {
		plain, err := createOwnerOnlyFile(s.path)
		s.WriteCloser = plain
		return s, err
	}
	s.path += ".enc"
	sealed, err := backup.CreateEncryptedStream(s.path, enc.key, backup.FullBackupArtifactAAD(name))
	s.WriteCloser, s.sealed, s.keyID = sealed, sealed, enc.keyID
	return s, err
}

// finish closes the file and describes it for the manifest.
func (s *backupStream) finish(dir string) (backup.Artifact, error) {
	if err := s.Close(); err != nil {
		return backup.Artifact{}, fmt.Errorf("close %s backup: %w", s.name, err)
	}
	sum, n, err := backup.HashFile(s.path)
	if err != nil {
		return backup.Artifact{}, fmt.Errorf("backup: hash %s: %w", s.name, err)
	}
	// A reader of the older form refuses a file in clear that is marked sensitive,
	// so such a file is not marked, as that release itself did not mark it.
	a := backup.Artifact{Name: s.name, Role: s.name, Path: backupManifestPath(dir, s.path), SourcePath: s.path, SHA256: sum, Bytes: n,
		Exists: true, Captured: true, Sensitive: !s.olderForm, Required: true}
	if s.sealed != nil {
		a.PlaintextSHA256, a.PlaintextBytes = s.sealed.Plaintext()
		a.Encryption = &backup.ArtifactEncryption{Algorithm: backup.FullBackupStreamEncryptionAlgorithm, KeyID: s.keyID, AAD: backup.FullBackupArtifactAAD(s.name)}
	}
	return a, nil
}

// openBackupStream opens one of the two files of the backup set in dir, decrypted.
func openBackupStream(manifest backup.FullManifest, name, dir string, encryptionKey []byte) (io.ReadCloser, error) {
	a, ok := manifestArtifact(manifest, name)
	if !ok || !a.Captured {
		return nil, fmt.Errorf("restore: manifest missing captured artifact %s", name)
	}
	path, err := artifactPath(dir, a)
	if err != nil {
		return nil, err
	}
	return backup.OpenArtifactStream(path, a, encryptionKey)
}

// decryptStagedStream replaces the encrypted copy of one of the two files in the private stage
// by its content, and checks that content against the authenticated manifest.
func decryptStagedStream(ctx context.Context, a backup.Artifact, file, stageDir string, encryptionKey []byte) (err error) {
	staged, target := filepath.Join(stageDir, a.Path), filepath.Join(stageDir, file)
	if a.Encryption == nil {
		if staged == target {
			return nil
		}
		return os.Rename(staged, target)
	}
	in, err := backup.OpenArtifactStream(staged, a, encryptionKey)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	out, err := createOwnerOnlyFile(target)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, contextReader{ctx: ctx, Reader: in})
	if err := errors.Join(copyErr, out.Close()); err != nil {
		return err
	}
	if sum, n, err := backup.HashFile(target); err != nil || sum != a.PlaintextSHA256 || n != a.PlaintextBytes {
		return errors.Join(errors.New("its content does not match the manifest"), err)
	}
	return os.Remove(staged)
}

// contextReader ends a long copy when its context ends.
type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
