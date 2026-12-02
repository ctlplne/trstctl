// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// recoveryHistoryBound limits a recovery scan to its verified finite history
// cut. An inline projection may advance the SQL checkpoint after that cut is
// captured; the next pass will inspect the remaining source events. A checkpoint
// beyond the current source head is still an integrity failure.
func recoveryHistoryBound(ctx context.Context, log *events.Log, label string, applied, cut uint64) (uint64, error) {
	if applied <= cut {
		return applied, nil
	}
	liveHead, err := log.LastSequence(ctx)
	if err != nil {
		return 0, fmt.Errorf("projections: inspect %s recovery history head: %w", label, err)
	}
	if applied > liveHead {
		return 0, fmt.Errorf("projections: %s recovery checkpoint %d beyond history head %d", label, applied, liveHead)
	}
	return cut, nil
}
