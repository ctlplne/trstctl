// SPDX-License-Identifier: BUSL-1.1

package store

// WaitTrailing waits for the bookkeeping that finishes beside the caller of an event append.
func (s *Store) WaitTrailing() { s.trailing.Wait() }

// KeyStateCommitLockKeyForTest is the transaction lock of the key-state admission.
const KeyStateCommitLockKeyForTest = keyStateCommitLockKey
