// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// SSH KRL reset (C0463). A host keeps every revocation its installed list
// holds; nothing the control plane serves can make it drop one. The one way
// out is a reset: a signature made here, offline, with a key whose public
// half the host's operator pinned with --ssh-krl-reset-keys. It names the
// tenant and the SHA-256 of one release list, and lapses.

// runSSHKRLResetKeygen creates a reset key and prints its public half.
func runSSHKRLResetKeygen(keyPath string, stdout io.Writer) error {
	if keyPath == "" {
		return errors.New("--ssh-krl-reset-key names where the new private key is written")
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return err
	}
	defer key.Destroy()
	privatePEM, err := key.PrivateKeyPEM()
	if err != nil {
		return err
	}
	defer func() {
		for i := range privatePEM {
			privatePEM[i] = 0
		}
	}()
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-named key file (CWE-22)
	if err != nil {
		return fmt.Errorf("write SSH KRL reset key: %w", err)
	}
	if _, err := f.Write(privatePEM); err != nil {
		_ = f.Close()
		return fmt.Errorf("write SSH KRL reset key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write SSH KRL reset key: %w", err)
	}
	_, err = stdout.Write(crypto.MarshalPublicKeyPEM(key.Public().DER))
	return err
}

// runSSHKRLResetSign signs one reset and prints it as base64.
func runSSHKRLResetSign(keyPath, tenantID, releaseSHA256 string, lifetime time.Duration, stdout io.Writer, now time.Time) error {
	if keyPath == "" || tenantID == "" {
		return errors.New("--ssh-krl-reset-sign needs --ssh-krl-reset-key and --ssh-krl-tenant")
	}
	digest, err := hex.DecodeString(strings.TrimSpace(releaseSHA256))
	if err != nil || len(digest) != 32 {
		return errors.New("--ssh-krl-reset-sign takes the release list's SHA-256 as 64 hex digits")
	}
	if lifetime < time.Minute || lifetime > crypto.SSHKRLResetMaxLifetime {
		return fmt.Errorf("--ssh-krl-reset-lifetime must be between 1m and %s", crypto.SSHKRLResetMaxLifetime)
	}
	key, err := loadSignApproverKey(keyPath)
	if err != nil {
		return fmt.Errorf("SSH KRL reset key: %w", err)
	}
	defer key.Destroy()
	reset, err := crypto.SignSSHKRLReset(key, tenantID, digest, now.Add(lifetime))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(reset))
	return err
}

// readSSHKRLResetKeys reads the reset public keys a host pins.
func readSSHKRLResetKeys(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("--ssh-krl-reset-keys: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return nil, errors.New("--ssh-krl-reset-keys must name a regular file of at most 64 KiB")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-named public key file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("--ssh-krl-reset-keys: %w", err)
	}
	if _, err := crypto.ParseSSHKRLResetKeys(data); err != nil {
		return nil, fmt.Errorf("--ssh-krl-reset-keys: %w", err)
	}
	return data, nil
}
