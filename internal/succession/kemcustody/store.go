// SPDX-License-Identifier: BUSL-1.1

// Package kemcustody keeps PCAS KEM private keys inside the isolated signer
// process. It has no HTTP, SQL, or NATS dependency; persistence, when enabled, is
// sealed file storage under the signer keystore directory.
package kemcustody

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pqc"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

const (
	kemFileExt = ".kem"
	// tombstoneExt marks a zeroized handle (N0280). It is written before the key file
	// is removed and is never cleared, so no replica or alias can load or recreate it.
	tombstoneExt = ".kem.destroyed"
)

var errHandleDestroyed = errors.New("kem custody: handle was zeroized")

var kemMagic = []byte("KEM1")

type Store struct {
	mu      sync.Mutex
	dir     string
	wrapper seal.KeyWrapper
	keys    map[string]*pqc.KEMPrivateKey
}

func NewStore(dir string, wrapper seal.KeyWrapper) (*Store, error) {
	if dir != "" && wrapper == nil {
		return nil, errors.New("kem custody: signer keystore wrapper required for persistent KEM custody")
	}
	return &Store{dir: dir, wrapper: wrapper, keys: map[string]*pqc.KEMPrivateKey{}}, nil
}

func (s *Store) GenerateSuccessorKEM(_ context.Context, handle string, protoAlg signerpb.Algorithm) (signerpb.Algorithm, []byte, error) {
	if handle == "" {
		return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, errors.New("kem custody: handle required")
	}
	alg, err := pqc.KEMAlgorithmFromProto(protoAlg)
	if err != nil {
		return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.keys[cacheKey(handle)]; ok {
		return existingKEMResult(handle, protoAlg, alg, existing)
	}
	if s.dir != "" {
		if dead, err := s.destroyedLocked(handle); err != nil {
			return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, err
		} else if dead {
			return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, fmt.Errorf("%w: %q", errHandleDestroyed, handle)
		}
		if exists, err := s.fileExists(handle); err != nil {
			return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, err
		} else if exists {
			existing, err := s.loadLocked(handle)
			if err != nil {
				return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, err
			}
			if existing == nil {
				return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, fmt.Errorf("kem custody: handle %q vanished during replay", handle)
			}
			s.keys[cacheKey(handle)] = existing
			return existingKEMResult(handle, protoAlg, alg, existing)
		}
	}
	key, err := pqc.GenerateKEMKey(alg)
	if err != nil {
		return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, err
	}
	if s.dir != "" {
		if err := s.saveLocked(handle, protoAlg, key); err != nil {
			key.Destroy()
			return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil, err
		}
	}
	s.keys[cacheKey(handle)] = key
	return protoAlg, append([]byte(nil), key.Public().DER...), nil
}

func existingKEMResult(handle string, requestedProto signerpb.Algorithm, requestedAlg crypto.Algorithm, key *pqc.KEMPrivateKey) (signerpb.Algorithm, []byte, error) {
	if key.Algorithm() != requestedAlg {
		return signerpb.Algorithm_ALGORITHM_UNSPECIFIED, nil,
			fmt.Errorf("kem custody: handle %q already exists with a different algorithm", handle)
	}
	return requestedProto, append([]byte(nil), key.Public().DER...), nil
}

func (s *Store) Decapsulate(_ context.Context, handle string, ciphertext []byte) ([]byte, error) {
	if handle == "" {
		return nil, errors.New("kem custody: handle required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.lookupLocked(handle)
	if err != nil {
		return nil, err
	}
	return key.Decapsulate(ciphertext)
}

// RewrapDataKey implements signing.KEMCustody: decapsulate under the
// predecessor, open the data key, encapsulate to the successor's own public key
// and seal the same data key again. Every secret intermediate is wiped before
// return; only ciphertext and the data key's SHA-256 leave custody.
func (s *Store) RewrapDataKey(_ context.Context, predecessorHandle, successorHandle string, kemCiphertext, wrappedDEK, predecessorAAD, successorAAD []byte) ([]byte, []byte, []byte, error) {
	if predecessorHandle == "" || successorHandle == "" {
		return nil, nil, nil, errors.New("kem custody: predecessor and successor handles required")
	}
	if predecessorHandle == successorHandle {
		return nil, nil, nil, errors.New("kem custody: re-wrap needs two distinct KEM keys")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	predecessor, err := s.lookupLocked(predecessorHandle)
	if err != nil {
		return nil, nil, nil, err
	}
	successor, err := s.lookupLocked(successorHandle)
	if err != nil {
		return nil, nil, nil, err
	}
	dek, digest, err := openDataKeyLocked(predecessor, kemCiphertext, wrappedDEK, predecessorAAD)
	if err != nil {
		return nil, nil, nil, err
	}
	defer secret.Wipe(dek)
	ct, ss, err := pqc.Encapsulate(successor.Public())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("kem custody: encapsulate to successor: %w", err)
	}
	defer secret.Wipe(ss)
	wrapped, err := crypto.KEMDataKeySeal(ss, dek, successorAAD)
	if err != nil {
		return nil, nil, nil, err
	}
	return ct, wrapped, digest, nil
}

// VerifyDataKey implements signing.KEMCustody: it opens an envelope under the
// held key and returns only the data key's SHA-256.
func (s *Store) VerifyDataKey(_ context.Context, handle string, kemCiphertext, wrappedDEK, aad []byte) ([]byte, error) {
	if handle == "" {
		return nil, errors.New("kem custody: handle required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.lookupLocked(handle)
	if err != nil {
		return nil, err
	}
	dek, digest, err := openDataKeyLocked(key, kemCiphertext, wrappedDEK, aad)
	if err != nil {
		return nil, err
	}
	secret.Wipe(dek)
	return digest, nil
}

func openDataKeyLocked(key *pqc.KEMPrivateKey, kemCiphertext, wrappedDEK, aad []byte) ([]byte, []byte, error) {
	if len(kemCiphertext) == 0 || len(wrappedDEK) == 0 {
		return nil, nil, errors.New("kem custody: data-key envelope required")
	}
	ss, err := key.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("kem custody: decapsulate: %w", err)
	}
	defer secret.Wipe(ss)
	dek, err := crypto.KEMDataKeyOpen(ss, wrappedDEK, aad)
	if err != nil {
		return nil, nil, err
	}
	return dek, crypto.SHA256Sum(dek), nil
}

func (s *Store) ZeroizeKey(_ context.Context, handle string) error {
	if handle == "" {
		return errors.New("kem custody: handle required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if key, ok := s.keys[cacheKey(handle)]; ok {
		key.Destroy()
		delete(s.keys, cacheKey(handle))
	}
	if s.dir == "" {
		return nil
	}
	if err := s.writeTombstoneLocked(handle); err != nil {
		return err
	}
	err := os.Remove(s.path(handle))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) DestroyAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for handle, key := range s.keys {
		key.Destroy()
		delete(s.keys, handle)
	}
}

func (s *Store) lookupLocked(handle string) (*pqc.KEMPrivateKey, error) {
	if key, ok := s.keys[cacheKey(handle)]; ok {
		if s.dir != "" {
			// A key another replica zeroized (tombstone written or file gone) must
			// not stay usable from this replica's memory (N0280).
			if dead, err := s.destroyedLocked(handle); err == nil && dead {
				key.Destroy()
				delete(s.keys, cacheKey(handle))
				return nil, fmt.Errorf("%w: %q", errHandleDestroyed, handle)
			}
			if exists, err := s.fileExists(handle); err == nil && !exists {
				key.Destroy()
				delete(s.keys, cacheKey(handle))
				return nil, fmt.Errorf("kem custody: unknown handle %q", handle)
			}
		}
		return key, nil
	}
	if s.dir == "" {
		return nil, fmt.Errorf("kem custody: unknown handle %q", handle)
	}
	if dead, err := s.destroyedLocked(handle); err != nil {
		return nil, err
	} else if dead {
		return nil, fmt.Errorf("%w: %q", errHandleDestroyed, handle)
	}
	key, err := s.loadLocked(handle)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("kem custody: unknown handle %q", handle)
	}
	s.keys[cacheKey(handle)] = key
	return key, nil
}

func (s *Store) saveLocked(handle string, protoAlg signerpb.Algorithm, key *pqc.KEMPrivateKey) error {
	privateBytes, err := key.PrivateKeyBytes()
	if err != nil {
		return err
	}
	defer secret.Wipe(privateBytes)
	algByte, err := algorithmByte(protoAlg)
	if err != nil {
		return err
	}
	plaintext := make([]byte, 0, len(kemMagic)+1+len(privateBytes))
	plaintext = append(plaintext, kemMagic...)
	plaintext = append(plaintext, algByte)
	plaintext = append(plaintext, privateBytes...)
	defer secret.Wipe(plaintext)
	sealed, err := seal.Seal(s.wrapper, plaintext, []byte(sanitizeHandle(handle)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	// Publish a complete, synced sealed key only after its temp file is durable.
	// Link is an atomic no-replace operation: a second signer cannot overwrite
	// the first writer's key at the same handle after a lost response.
	tmp, err := os.CreateTemp(s.dir, ".kem-tmp-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpPath, s.path(handle)); err != nil {
		return err
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return err
	}
	return dir.Close()
}

// algorithmByte narrows a proto algorithm to the single byte used by the sealed
// KEM record header. The record format reserves exactly one byte for the
// algorithm, so any value outside 0..255 is unrepresentable and fails closed
// rather than being silently truncated into a different algorithm.
func algorithmByte(protoAlg signerpb.Algorithm) (byte, error) {
	v := int32(protoAlg)
	if v < 0 || v > math.MaxUint8 {
		return 0, fmt.Errorf("kem custody: algorithm %d is not representable in the sealed KEM record", v)
	}
	return byte(v), nil
}

func (s *Store) loadLocked(handle string) (*pqc.KEMPrivateKey, error) {
	sealed, err := os.ReadFile(s.path(handle))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	plaintext, err := seal.Open(s.wrapper, sealed, []byte(sanitizeHandle(handle)))
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(plaintext)
	if len(plaintext) <= len(kemMagic) || string(plaintext[:len(kemMagic)]) != string(kemMagic) {
		return nil, errors.New("kem custody: malformed sealed KEM key")
	}
	protoAlg := signerpb.Algorithm(plaintext[len(kemMagic)])
	alg, err := pqc.KEMAlgorithmFromProto(protoAlg)
	if err != nil {
		return nil, err
	}
	privateBytes := plaintext[len(kemMagic)+1:]
	return pqc.NewKEMPrivateKey(alg, privateBytes)
}

func (s *Store) fileExists(handle string) (bool, error) {
	_, err := os.Stat(s.path(handle))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) tombstonePath(handle string) string {
	return filepath.Join(s.dir, sanitizeHandle(handle)+tombstoneExt)
}

func (s *Store) destroyedLocked(handle string) (bool, error) {
	_, err := os.Stat(s.tombstonePath(handle))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// writeTombstoneLocked durably records that handle was zeroized. It carries no key
// material. Creating it again is a no-op.
func (s *Store) writeTombstoneLocked(handle string) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.tombstonePath(handle), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

func (s *Store) path(handle string) string {
	return filepath.Join(s.dir, sanitizeHandle(handle)+kemFileExt)
}

func sanitizeHandle(h string) string {
	var b strings.Builder
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// cacheKey is the in-memory key for a handle: the same name the file gets, so a
// handle spelled differently but stored in the same file shares one entry and a
// zeroize clears every alias (N0280).
func cacheKey(handle string) string { return sanitizeHandle(handle) }
