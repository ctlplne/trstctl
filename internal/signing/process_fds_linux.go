// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package signing

import (
	"context"
	"os"
)

func selfProcessFDCount(ctx context.Context) (count uint64, err error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	directory, err := os.Open("/proc/self/fd")
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := directory.Close(); err == nil && closeErr != nil {
			count, err = 0, closeErr
		}
	}()
	return countProcessFDNames(ctx, uint64(directory.Fd()), directory.Readdirnames)
}
