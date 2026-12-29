// SPDX-License-Identifier: BUSL-1.1
//go:build !linux && !darwin

package server

import (
	"errors"
	"os"
)

func lockBundledDirectory(string, bool) (*os.File, error) {
	return nil, errors.New("bundled postgres: unsupported platform")
}
