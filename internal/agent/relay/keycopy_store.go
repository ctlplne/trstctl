// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// What an agent holds for the copies it may receive, sealed with the host's
// local state key like the rest of the host's records:
//
//   - its receiver key, which stays for as long as this state folder does and
//     whose public half an administrator pins on a sending host;
//   - a one-time key for each run and destination that it offered one for,
//     removed when the run no longer needs it.

const (
	receiverKeyFile = "receiver.key"
	// ReceiverPinFile holds the public pin of the receiver key, for
	// "trstctl-agent key-copy pin".
	ReceiverPinFile = "receiver.pin"
	oneTimeSuffix   = ".keycopy"
)

// oneTimeKey is one sealed record.
type oneTimeKey struct {
	RolloutID     string    `json:"rollout_id"`
	RunID         string    `json:"run_id"`
	DestinationID string    `json:"destination_id"`
	Seed          []byte    `json:"seed"`
	Created       time.Time `json:"created"`
}

// ErrNoOneTimeKey says that this agent holds no one-time key for a copy.
var ErrNoOneTimeKey = errors.New("relay: this agent holds no one-time key for this run and destination")

// ReceiverKey returns this agent's receiver key, made on first use. The caller
// destroys it.
func (s *HostRollbackStore) ReceiverKey() (*trstcrypto.LockedSigner, error) {
	lock := s.targetLock("", receiverKeyFile)
	lock.Lock()
	defer lock.Unlock()
	path := filepath.Join(s.root, receiverKeyFile)
	aad := []byte("trstctl.host.receiver.v1\x00" + s.tenantID)
	plaintext, err := s.readSealed(path, aad)
	if errors.Is(err, fs.ErrNotExist) {
		key, genErr := trstcrypto.GenerateLockedKey(trstcrypto.ECDSAP256)
		if genErr != nil {
			return nil, genErr
		}
		der, genErr := key.PKCS8()
		if genErr == nil {
			genErr = s.writeSealed(path, aad, der)
			secret.Wipe(der)
		}
		if genErr == nil {
			genErr = s.writeReceiverPin(key)
		}
		if genErr != nil {
			key.Destroy()
			return nil, fmt.Errorf("relay: keep the receiver key: %w", genErr)
		}
		return key, nil
	}
	if err != nil {
		return nil, fmt.Errorf("relay: read the receiver key: %w", err)
	}
	defer secret.Wipe(plaintext)
	key, err := trstcrypto.LockedKeyFromPKCS8(plaintext)
	if err != nil {
		return nil, fmt.Errorf("relay: read the receiver key: %w", err)
	}
	if err := s.writeReceiverPin(key); err != nil {
		key.Destroy()
		return nil, err
	}
	return key, nil
}

func (s *HostRollbackStore) writeReceiverPin(key *trstcrypto.LockedSigner) error {
	return writeHostRollbackStateAtomic(filepath.Join(s.root, ReceiverPinFile),
		[]byte(trstcrypto.KeyCopyReceiverPin(key.Public().DER)+"\n"))
}

func (s *HostRollbackStore) oneTimePath(runID, destinationID string) string {
	return filepath.Join(s.root, trstcrypto.SHA256Hex([]byte(s.tenantID+"\x00"+runID+"\x00"+destinationID))+oneTimeSuffix)
}

func (s *HostRollbackStore) oneTimeAAD(path string) []byte {
	return []byte("trstctl.host.keycopy.v1\x00" + s.tenantID + "\x00" + filepath.Base(path))
}

func (s *HostRollbackStore) loadOneTime(path string) (*oneTimeKey, error) {
	plaintext, err := s.readSealed(path, s.oneTimeAAD(path))
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(plaintext)
	var record oneTimeKey
	if err := json.Unmarshal(plaintext, &record); err != nil {
		secret.Wipe(record.Seed)
		return nil, fmt.Errorf("relay: decode a one-time key record: %w", err)
	}
	return &record, nil
}

// OneTimeKey returns the one-time key of a run and destination, made on first
// use. A repeated offer gets the same key, so a copy sealed to the first offer
// still opens. A key of an earlier run of the same rollout and destination is
// removed. The caller destroys the result.
func (s *HostRollbackStore) OneTimeKey(rolloutID, runID, destinationID string, now time.Time) (*trstcrypto.KeyImportKey, error) {
	if rolloutID == "" || runID == "" || destinationID == "" {
		return nil, ErrNoOneTimeKey
	}
	if err := s.removeOneTimeKeys(func(r *oneTimeKey) bool {
		return r.RolloutID == rolloutID && r.DestinationID == destinationID && r.RunID != runID ||
			now.Sub(r.Created) > trstcrypto.KeyCopyOfferLifetime
	}); err != nil {
		return nil, err
	}
	lock := s.targetLock("", oneTimeSuffix)
	lock.Lock()
	defer lock.Unlock()
	path := s.oneTimePath(runID, destinationID)
	if record, err := s.loadOneTime(path); err == nil {
		defer secret.Wipe(record.Seed)
		return trstcrypto.NewKeyImportKey(record.Seed)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := trstcrypto.GenerateKeyImportKey()
	if err != nil {
		return nil, err
	}
	seed, err := key.Seed()
	if err != nil {
		key.Destroy()
		return nil, err
	}
	defer secret.Wipe(seed)
	plaintext, err := json.Marshal(oneTimeKey{RolloutID: rolloutID, RunID: runID, DestinationID: destinationID, Seed: seed, Created: now.UTC()})
	if err == nil {
		err = s.writeSealed(path, s.oneTimeAAD(path), plaintext)
		secret.Wipe(plaintext)
	}
	if err != nil {
		key.Destroy()
		return nil, fmt.Errorf("relay: keep the one-time key: %w", err)
	}
	return key, nil
}

// LoadOneTimeKey returns the one-time key that an offer was made with. The
// caller destroys it.
func (s *HostRollbackStore) LoadOneTimeKey(runID, destinationID string) (*trstcrypto.KeyImportKey, error) {
	lock := s.targetLock("", oneTimeSuffix)
	lock.Lock()
	defer lock.Unlock()
	record, err := s.loadOneTime(s.oneTimePath(runID, destinationID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoOneTimeKey
	}
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(record.Seed)
	return trstcrypto.NewKeyImportKey(record.Seed)
}

// KeepOneTimeKey restarts the lifetime of a one-time key that a step just used.
// A step that waits for weeks, such as for a device that is away, opens its
// copy at every attempt, and another offer must not sweep the key meanwhile.
func (s *HostRollbackStore) KeepOneTimeKey(runID, destinationID string, now time.Time) error {
	lock := s.targetLock("", oneTimeSuffix)
	lock.Lock()
	defer lock.Unlock()
	path := s.oneTimePath(runID, destinationID)
	record, err := s.loadOneTime(path)
	if err != nil {
		return err
	}
	defer secret.Wipe(record.Seed)
	record.Created = now.UTC()
	plaintext, err := json.Marshal(record)
	if err != nil {
		return err
	}
	defer secret.Wipe(plaintext)
	return s.writeSealed(path, s.oneTimeAAD(path), plaintext)
}

// ForgetOneTimeKeys removes the one-time keys of a run; destinationID, when
// set, limits it to one destination.
func (s *HostRollbackStore) ForgetOneTimeKeys(runID, destinationID string) error {
	return s.removeOneTimeKeys(func(r *oneTimeKey) bool {
		return r.RunID == runID && (destinationID == "" || r.DestinationID == destinationID)
	})
}

func (s *HostRollbackStore) removeOneTimeKeys(remove func(*oneTimeKey) bool) error {
	lock := s.targetLock("", oneTimeSuffix)
	lock.Lock()
	defer lock.Unlock()
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), oneTimeSuffix) {
			continue
		}
		path := filepath.Join(s.root, entry.Name())
		record, err := s.loadOneTime(path)
		if err != nil {
			// A record that cannot be read can open nothing.
			errs = append(errs, os.Remove(path))
			continue
		}
		secret.Wipe(record.Seed)
		if remove(record) {
			errs = append(errs, os.Remove(path))
		}
	}
	return errors.Join(append(errs, syncHostRenewDirectory(s.root))...)
}

func (s *HostRollbackStore) readSealed(path string, aad []byte) ([]byte, error) {
	ciphertext, err := secretfile.Load(path)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(ciphertext)
	var plaintext []byte
	err = s.withKey(func(key []byte) error {
		var openErr error
		plaintext, openErr = trstcrypto.AESGCMOpen(key, ciphertext, aad)
		return openErr
	})
	return plaintext, err
}

func (s *HostRollbackStore) writeSealed(path string, aad, plaintext []byte) error {
	return s.withKey(func(key []byte) error {
		ciphertext, err := trstcrypto.AESGCMSeal(key, plaintext, aad)
		if err != nil {
			return err
		}
		defer secret.Wipe(ciphertext)
		if err := writeHostRollbackStateAtomic(path, ciphertext); err != nil {
			return err
		}
		return syncHostRenewDirectory(s.root)
	})
}
