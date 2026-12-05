// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package backup

import "errors"

func makeTestFIFO(string) error {
	return errors.New("named pipes in a directory tree are not available on Windows")
}
