// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package signing

import "context"

func selfProcessFDCount(context.Context) (uint64, error) {
	return 0, errProcessFDObservation
}
