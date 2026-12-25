// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"

	cryptoutil "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The event history and the database rows of a full backup can be larger than memory. They are
// encrypted in blocks on their way to the disk, under the same operator key as the other
// artifacts: one line that says what the file is, then a sealed stream bound to that line.
const (
	FullBackupStreamEncryptionAlgorithm = "AES-256-GCM-STREAM"
	backupStreamFormat                  = "trstctl-full-backup-stream"
	backupStreamVersion                 = 1
	maxBackupStreamHeader               = 4096
)

type encryptedStreamHeader struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	AAD       string `json:"aad"`
}

// EncryptedStreamWriter writes one encrypted artifact and keeps the digest of what went in.
type EncryptedStreamWriter struct {
	file  *os.File
	seal  *cryptoutil.SealWriter
	plain hash.Hash
	bytes int64
}

// CreateEncryptedStream begins an encrypted artifact at dst, readable by its owner alone.
// Nothing of it is ever on the disk in clear.
func CreateEncryptedStream(dst string, key []byte, aad string) (*EncryptedStreamWriter, error) {
	derived, err := deriveBackupArtifactKey(key)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(derived)
	header, err := json.Marshal(encryptedStreamHeader{Format: backupStreamFormat, Version: backupStreamVersion,
		Algorithm: FullBackupStreamEncryptionAlgorithm, KeyID: cryptoutil.SHA256Hex(derived)[:16], AAD: aad})
	if err != nil {
		return nil, err
	}
	header = append(header, '\n')
	file, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return nil, err
	}
	w := &EncryptedStreamWriter{file: file, plain: cryptoutil.NewSHA256()}
	if err = file.Chmod(0o600); err == nil {
		if _, err = file.Write(header); err == nil {
			w.seal, err = cryptoutil.NewSealWriter(file, derived, header)
		}
	}
	if err != nil {
		_ = file.Close()
		_ = os.Remove(dst)
		return nil, err
	}
	return w, nil
}

func (w *EncryptedStreamWriter) Write(p []byte) (int, error) {
	n, err := w.seal.Write(p)
	_, _ = w.plain.Write(p[:n])
	w.bytes += int64(n)
	return n, err
}

// Close completes the artifact. Without it, a restore refuses the file.
func (w *EncryptedStreamWriter) Close() error {
	return errors.Join(w.seal.Close(), w.file.Close())
}

// Plaintext returns the digest and the size of what was written.
func (w *EncryptedStreamWriter) Plaintext() (sha string, n int64) {
	return hex.EncodeToString(w.plain.Sum(nil)), w.bytes
}

type encryptedStreamReader struct {
	*cryptoutil.OpenReader
	file *os.File
}

func (r encryptedStreamReader) Close() error {
	return errors.Join(r.OpenReader.Close(), r.file.Close())
}

// OpenEncryptedStream reads the artifact that CreateEncryptedStream wrote. The data is complete
// only when the reader has returned io.EOF.
func OpenEncryptedStream(src string, key []byte, aad string) (io.ReadCloser, error) {
	file, err := os.Open(src) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return nil, err
	}
	reader, err := openEncryptedStream(file, key, aad)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return encryptedStreamReader{OpenReader: reader, file: file}, nil
}

func openEncryptedStream(file io.Reader, key []byte, aad string) (*cryptoutil.OpenReader, error) {
	buffered := bufio.NewReaderSize(file, maxBackupStreamHeader)
	header, err := buffered.ReadSlice('\n')
	if err != nil {
		return nil, fmt.Errorf("backup: read the beginning of an encrypted artifact: %w", err)
	}
	header = bytes.Clone(header)
	var h encryptedStreamHeader
	if err := json.Unmarshal(header, &h); err != nil {
		return nil, fmt.Errorf("backup: decode the beginning of an encrypted artifact: %w", err)
	}
	if h.Format != backupStreamFormat || h.Version != backupStreamVersion || h.Algorithm != FullBackupStreamEncryptionAlgorithm {
		return nil, fmt.Errorf("backup: unsupported encrypted artifact format %q version %d with %q", h.Format, h.Version, h.Algorithm)
	}
	if h.AAD != aad {
		return nil, errors.New("backup: encrypted artifact AAD mismatch")
	}
	derived, err := deriveBackupArtifactKey(key)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(derived)
	if cryptoutil.SHA256Hex(derived)[:16] != h.KeyID {
		return nil, errors.New("backup: encrypted artifact key id mismatch")
	}
	return cryptoutil.NewOpenReader(buffered, derived, header)
}

// OpenArtifactStream reads a captured file of the backup set at path: decrypted when the
// manifest says that it is encrypted, as it is when an earlier version wrote it in clear.
func OpenArtifactStream(path string, a Artifact, key []byte) (io.ReadCloser, error) {
	if a.Encryption == nil {
		return os.Open(path) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	}
	if a.Encryption.Algorithm != FullBackupStreamEncryptionAlgorithm {
		return nil, fmt.Errorf("backup: artifact %s is encrypted with %q, not as a stream", a.Name, a.Encryption.Algorithm)
	}
	return OpenEncryptedStream(path, key, FullBackupArtifactAAD(a.Name))
}
