// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// MigrateLegacySigningKeyFile moves a historical plaintext PKCS#8 PEM into the
// signer's sealed keystore. It is intentionally a Server method so the only
// production caller can be cmd/trstctl-signer: legacy private bytes never enter
// the control-plane address space. The plaintext is removed only after the sealed
// key and parent directory have been synced (AUD-63 / AN-4 / AN-8).
func (s *Server) MigrateLegacySigningKeyFile(path, handle string, allowedPurposes []KeyPurpose) (bool, error) {
	if path == "" {
		return false, nil
	}
	if s == nil || s.store == nil {
		return false, errors.New("signing: legacy key migration requires a persistent signer")
	}
	if handle == "" || sanitizeHandle(handle) != handle {
		return false, fmt.Errorf("signing: invalid legacy key handle %q", handle)
	}
	if reservedAttestationHandle(handle) {
		return false, errReservedAttestationHandle
	}
	if hierarchy, err := hierarchyCustodySlot(handle); hierarchy || err != nil {
		return false, errors.New("signing: legacy audit migration cannot write a CA hierarchy slot")
	}
	if err := checkLegacyKeyFile(path); err != nil {
		return false, err
	}
	pemBytes, err := os.ReadFile(path) // #nosec G304 -- signer operator supplies the one legacy migration path
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("signing: read legacy key: %w", err)
	}
	defer secret.Wipe(pemBytes)

	legacy, err := crypto.LockedKeyFromPKCS8PEM(pemBytes)
	if err != nil {
		return false, fmt.Errorf("signing: import legacy key: %w", err)
	}
	keepLegacy := false
	defer func() {
		if !keepLegacy {
			legacy.Destroy()
		}
	}()
	if legacy.Algorithm() != crypto.RSA2048 && legacy.Algorithm() != crypto.RSA3072 && legacy.Algorithm() != crypto.RSA4096 {
		return false, fmt.Errorf("signing: legacy audit key is %s, want RSA", legacy.Algorithm())
	}
	if err := ceremonyCheck(legacy); err != nil {
		return false, fmt.Errorf("signing: legacy key import ceremony check: %w", err)
	}
	constraints, err := constraintsFromGenerate(&signerpb.GenerateKeyRequest{AllowedPurposes: allowedPurposes})
	if err != nil {
		return false, err
	}
	if len(constraints.purposes) == 0 {
		return false, errors.New("signing: legacy audit key migration requires an allowed purpose")
	}
	if handle == "audit-export" {
		constraints.artifactOnly = true
	}

	s.mu.Lock()
	existing := s.keys[handle]
	if existing != nil {
		if !bytes.Equal(existing.signer.Public().DER, legacy.Public().DER) {
			s.mu.Unlock()
			return false, errors.New("signing: legacy key does not match the persisted handle")
		}
		if handle == "audit-export" && !existing.constraints.artifactOnly {
			previous := constraints
			previous.artifactOnly = false
			if !sameKeyConstraints(existing.constraints, previous) {
				s.mu.Unlock()
				return false, errors.New("signing: persisted legacy handle has different usage constraints")
			}
			if err := s.store.Save(handle, existing.signer, constraints); err != nil {
				s.mu.Unlock()
				return false, fmt.Errorf("signing: seal artifact-only audit key: %w", err)
			}
			if err := s.store.syncHandle(handle); err != nil {
				s.mu.Unlock()
				return false, fmt.Errorf("signing: sync artifact-only audit key: %w", err)
			}
			existing.constraints = constraints
		}
		if !sameKeyConstraints(existing.constraints, constraints) {
			s.mu.Unlock()
			return false, errors.New("signing: persisted legacy handle has different usage constraints")
		}
		s.mu.Unlock()
	} else {
		if err := s.store.Save(handle, legacy, constraints); err != nil {
			s.mu.Unlock()
			return false, fmt.Errorf("signing: seal legacy key: %w", err)
		}
		if err := s.store.syncHandle(handle); err != nil {
			s.mu.Unlock()
			return false, fmt.Errorf("signing: sync sealed legacy key: %w", err)
		}
		s.keys[handle] = &heldKey{signer: legacy, constraints: constraints}
		keepLegacy = true
		s.mu.Unlock()
	}

	if err := os.Remove(path); err != nil {
		// A Secret mounted into the signer is read-only and cannot be removed
		// (C0204). The key is already sealed; the operator deletes the Secret.
		if legacyRemoveBenign(err) {
			return true, nil
		}
		return true, fmt.Errorf("signing: remove migrated legacy key: %w", err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return true, fmt.Errorf("signing: sync legacy key directory: %w", err)
	}
	return true, nil
}

// legacyRemoveBenign reports a remove failure that only means the legacy file
// sits on a read-only or mounted path (C0204).
func legacyRemoveBenign(err error) bool {
	return errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EBUSY)
}

func sameKeyConstraints(a, b keyConstraints) bool {
	if a.requireAuth != b.requireAuth || a.offlineOnly != b.offlineOnly || a.custodyOnly != b.custodyOnly ||
		a.artifactOnly != b.artifactOnly || a.importReceipt != b.importReceipt || len(a.purposes) != len(b.purposes) || len(a.hashes) != len(b.hashes) {
		return false
	}
	for purpose := range a.purposes {
		if !b.purposes[purpose] {
			return false
		}
	}
	for hash := range a.hashes {
		if !b.hashes[hash] {
			return false
		}
	}
	return true
}

func (ks *KeyStore) syncHandle(handle string) error {
	file, err := os.Open(ks.path(sanitizeHandle(handle)))
	if err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return syncDirectory(ks.dir)
}

// checkLegacyKeyFile refuses a legacy audit key file that a less-trusted writer could
// have planted or replaced (C0204): it must be a regular file (not a symlink or device)
// and must not be group- or other-writable. A missing file is left to the caller.
func checkLegacyKeyFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("signing: inspect legacy key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("signing: legacy key path is not a regular file; refusing to import")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return errors.New("signing: legacy key file is group- or other-writable; refusing to import")
	}
	return nil
}
