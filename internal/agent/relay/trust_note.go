// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
)

// A job can come again after the host did it and before its report arrived. The
// host then finds its own file, and must not report it as one that was there
// before the run: a rollback would leave the root that the run brought. So it
// notes, before it writes, that this member of this run writes this path.

func (s *HostRollbackStore) trustNotePath(intent TrustDistributionIntent) string {
	name := trstcrypto.SHA256Hex([]byte("trust\x00" + s.tenantID + "\x00" + intent.RunID + "\x00" + intent.WaveID + "\x00" +
		intent.IdentityID + "\x00" + intent.AnchorPath + "\x00" + intent.AnchorFingerprint))
	return filepath.Join(s.root, name+".trust")
}

// noteTrustWrite is durable before it returns. A nil store remembers nothing.
func (s *HostRollbackStore) noteTrustWrite(intent TrustDistributionIntent) error {
	if s == nil {
		return nil
	}
	if err := writeHostRollbackStateAtomic(s.trustNotePath(intent), []byte(intent.AnchorFingerprint)); err != nil {
		return fmt.Errorf("relay: note the trust file of this run: %w", err)
	}
	return nil
}

func (s *HostRollbackStore) wroteTrust(intent TrustDistributionIntent) (bool, error) {
	if s == nil {
		return false, nil
	}
	_, err := os.Lstat(s.trustNotePath(intent))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (s *HostRollbackStore) forgetTrustWrite(intent TrustDistributionIntent) error {
	if s == nil {
		return nil
	}
	if err := os.Remove(s.trustNotePath(intent)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("relay: remove the note of a trust file: %w", err)
	}
	return nil
}
