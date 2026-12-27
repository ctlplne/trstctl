// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/safefile"
)

const (
	FullManifestName = "manifest.json"
	fullFormatTag    = "trstctl-full-backup"
	fullVersion      = 1
)

// Artifact describes one file or directory covered by a full DR backup manifest.
type Artifact struct {
	Name            string              `json:"name"`
	Role            string              `json:"role"`
	Path            string              `json:"path"`
	SourcePath      string              `json:"source_path,omitempty"`
	SHA256          string              `json:"sha256,omitempty"`
	Bytes           int64               `json:"bytes,omitempty"`
	PlaintextSHA256 string              `json:"plaintext_sha256,omitempty"`
	PlaintextBytes  int64               `json:"plaintext_bytes,omitempty"`
	Encryption      *ArtifactEncryption `json:"encryption,omitempty"`
	Exists          bool                `json:"exists"`
	Captured        bool                `json:"captured"`
	Sensitive       bool                `json:"sensitive"`
	Required        bool                `json:"required"`
}

// ArtifactEncryption describes how a captured artifact is encrypted inside the
// full backup directory. The per-file nonce lives inside the artifact envelope;
// the manifest names the algorithm, key identity, and AAD binding so restore can
// reject a misplaced or wrong-key blob before it is copied into the deployment.
type ArtifactEncryption struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	AAD       string `json:"aad"`
}

// FullBackupEncryption summarizes the encryption posture of the whole backup set:
// which operational-secret artifacts were sealed, which operator key identity
// sealed them, and whether a plaintext override was explicitly used.
type FullBackupEncryption struct {
	Mode                                       string `json:"mode"`
	Algorithm                                  string `json:"algorithm,omitempty"`
	KeyID                                      string `json:"key_id,omitempty"`
	SensitiveArtifactsEncrypted                bool   `json:"sensitive_artifacts_encrypted"`
	AllowUnencryptedSensitiveArtifactsOverride bool   `json:"allow_unencrypted_sensitive_artifacts_override,omitempty"`
}

// FullManifest is the buyer/auditor-facing inventory of a full DR artifact.
type FullManifest struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	// CutAt is the moment the event log and the database were read as one
	// consistent cut. Whatever happened after it is not in the backup.
	CutAt *time.Time `json:"cut_at,omitempty"`
	// HeldWork is what a restore of this backup keeps for a person.
	HeldWork        *HeldWork            `json:"held_work,omitempty"`
	Artifacts       []Artifact           `json:"artifacts"`
	Encryption      FullBackupEncryption `json:"encryption,omitempty"`
	RecoveryClasses map[string][]string  `json:"recovery_classes"`
	HMACSHA256      string               `json:"hmac_sha256,omitempty"`
}

func NewFullManifest(artifacts []Artifact) FullManifest {
	return FullManifest{
		Format:    fullFormatTag,
		Version:   fullVersion,
		CreatedAt: time.Now().UTC(),
		Artifacts: artifacts,
		RecoveryClasses: map[string][]string{
			string(ClassLogRebuild):     append([]string(nil), RecoveredByLogRebuild...),
			string(ClassPostgresBackup): append([]string(nil), RecoveredFromPostgresBackup...),
			string(ClassEphemeral):      append([]string(nil), Ephemeral...),
			string(ClassTargetLocal):    append([]string(nil), TargetLocal...),
		},
	}
}

func WriteFullManifest(path string, m FullManifest) error {
	sortFullManifest(&m)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return fmt.Errorf("backup: create full manifest: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: encode full manifest: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: close full manifest: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: publish full manifest: %w", err)
	}
	return nil
}

func sortFullManifest(m *FullManifest) {
	for class := range m.RecoveryClasses {
		sort.Strings(m.RecoveryClasses[class])
	}
	sort.SliceStable(m.Artifacts, func(i, j int) bool { return m.Artifacts[i].Name < m.Artifacts[j].Name })
}

// WriteAuthenticatedFullManifest binds the complete artifact inventory to the
// deployment's backup integrity key before publishing the manifest.
func WriteAuthenticatedFullManifest(path string, m FullManifest, key []byte) error {
	if len(key) == 0 {
		return errors.New("backup: full manifest requires an integrity key")
	}
	sortFullManifest(&m)
	m.HMACSHA256 = ""
	mac, err := fullManifestMAC(m, key)
	if err != nil {
		return err
	}
	m.HMACSHA256 = hex.EncodeToString(mac)
	return WriteFullManifest(path, m)
}

// ReadAuthenticatedFullManifest rejects missing or altered manifest authority
// before any artifact role, encryption policy, or restore path is trusted.
func ReadAuthenticatedFullManifest(path string, key []byte) (FullManifest, error) {
	return ReadAuthenticatedFullManifestContext(context.Background(), path, key)
}

// ReadAuthenticatedFullManifestContext bounds the manifest read before
// validating its deployment proof.
func ReadAuthenticatedFullManifestContext(ctx context.Context, path string, key []byte) (FullManifest, error) {
	m, _, err := ReadAuthenticatedFullManifestDigestContext(ctx, path, key)
	return m, err
}

// ReadAuthenticatedFullManifestDigestContext also returns the SHA-256 of the
// exact bytes that were authenticated, so a caller that needs the manifest's
// file digest never reads the file a second time (C0118).
func ReadAuthenticatedFullManifestDigestContext(ctx context.Context, path string, key []byte) (FullManifest, string, error) {
	m, digest, err := readFullManifestDigest(ctx, path)
	if err != nil {
		return m, "", err
	}
	m, err = authenticateFullManifest(m, key)
	if err != nil {
		return FullManifest{}, "", err
	}
	return m, digest, nil
}

func authenticateFullManifest(m FullManifest, key []byte) (FullManifest, error) {
	if len(key) == 0 || m.HMACSHA256 == "" {
		return FullManifest{}, errors.New("backup: full manifest has no HMAC integrity proof")
	}
	stored, err := hex.DecodeString(m.HMACSHA256)
	if err != nil || len(stored) != 32 {
		return FullManifest{}, errors.New("backup: full manifest HMAC integrity proof is invalid")
	}
	m.HMACSHA256 = ""
	want, err := fullManifestMAC(m, key)
	if err != nil {
		return FullManifest{}, err
	}
	if !crypto.ConstantTimeEqual(stored, want) {
		return FullManifest{}, errors.New("backup: full manifest HMAC integrity proof does not match")
	}
	m.HMACSHA256 = hex.EncodeToString(stored)
	return m, nil
}

func fullManifestMAC(m FullManifest, key []byte) ([]byte, error) {
	m.HMACSHA256 = ""
	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("backup: encode full manifest integrity payload: %w", err)
	}
	message := append([]byte("trstctl.full-backup-manifest.v1\x00"), encoded...)
	return crypto.HMACSHA256(key, message), nil
}

func ReadFullManifest(path string) (FullManifest, error) {
	return ReadFullManifestContext(context.Background(), path)
}

const maxFullManifestBytes = 64 << 20

// ReadFullManifestContext reads one regular manifest within a fixed size bound.
func ReadFullManifestContext(ctx context.Context, path string) (FullManifest, error) {
	m, _, err := readFullManifestDigest(ctx, path)
	return m, err
}

func readFullManifestDigest(ctx context.Context, path string) (FullManifest, string, error) {
	m, data, err := readFullManifestBytes(ctx, path)
	if err != nil {
		return m, "", err
	}
	return m, crypto.SHA256Hex(data), nil
}

func readFullManifestBytes(ctx context.Context, path string) (FullManifest, []byte, error) {
	var m FullManifest
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return m, nil, fmt.Errorf("backup: open full manifest: %w", err)
	}
	defer func() { _ = root.Close() }()
	data, err := safefile.ReadRegularFileNoFollow(ctx, root, filepath.Base(path), maxFullManifestBytes)
	if err != nil {
		return m, nil, fmt.Errorf("backup: read full manifest: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return m, nil, fmt.Errorf("backup: decode full manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return FullManifest{}, nil, errors.New("backup: full manifest has trailing data")
	}
	if m.Format != fullFormatTag {
		return m, nil, fmt.Errorf("backup: not a trstctl full backup manifest (format %q)", m.Format)
	}
	if m.Version != fullVersion {
		return m, nil, fmt.Errorf("backup: unsupported full backup manifest version %d (want %d)", m.Version, fullVersion)
	}
	return m, data, nil
}

func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	return crypto.SHA256ReaderHex(f)
}

func HashTree(root string) (string, int64, error) {
	var entries []string
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		entries = append(entries, path)
		return nil
	}); err != nil {
		return "", 0, err
	}
	sort.Strings(entries)
	var payload []byte
	var total int64
	for _, path := range entries {
		sum, n, err := HashFile(path)
		if err != nil {
			return "", total, err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return "", total, err
		}
		payload = append(payload, []byte(filepath.ToSlash(rel)+" "+sum+"\n")...)
		total += n
	}
	return crypto.SHA256Hex(payload), total, nil
}

func CopyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// CopyRegularTree copies a staged backup tree for a restore (C0119). Unlike
// CopyTree it refuses any entry that is not a directory or a regular file, so
// a symlink, device or FIFO placed in the set is never followed or opened.
func CopyRegularTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return errors.New("backup: restore tree holds an entry that is not a regular file")
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		return CopyFile(path, target, info.Mode().Perm())
	})
}

func CopyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		return CopyFile(path, target, info.Mode().Perm())
	})
}
