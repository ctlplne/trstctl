// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package connector

import (
	"errors"
	"os"
)

func sameFileOwner(_, _ os.FileInfo) bool { return true }
func grantServiceRead(_ *os.File, _ int) error {
	return errors.New("service_read_groups requires Linux")
}
