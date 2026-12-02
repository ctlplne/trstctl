//go:build windows

// SPDX-License-Identifier: BUSL-1.1
package windependents

import (
	"errors"
	"os"
	"path/filepath"
	"trstctl.com/trstctl/internal/crypto/secret"
)

func nativePoolPersistedProvider(name string) (string, error) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "inetsrv", "config", "applicationHost.config")
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Size() <= 0 || info.Size() > 16<<20 {
		return "", errors.New("windows pool: native configuration size exceeds protection bound")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	held, err := secret.NewFrom(raw)
	secret.Wipe(raw)
	if err != nil {
		return "", err
	}
	defer held.Destroy()
	return persistedIISPoolProvider(held.Bytes(), name)
}
