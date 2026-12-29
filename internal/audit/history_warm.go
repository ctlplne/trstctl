// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"errors"
	"time"
)

// warmChunks is how much of a history one turn of Warm inspects.
const warmChunks = 4

// Warm reads a tenant's history into memory a little at a time, so that the first
// question after a start does not wait for all of it. It rests twice as long as it
// works. A question that comes in between takes over from there at full speed.
func (s *Service) Warm(ctx context.Context, tenantID string) error {
	for {
		start := time.Now()
		err := s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
			_, err := s.rememberSome(readCtx, tenantID, warmChunks)
			return err
		})
		if !errors.Is(err, errMoreHistory) {
			return err
		}
		rest := time.NewTimer(2 * time.Since(start))
		select {
		case <-ctx.Done():
			rest.Stop()
			return context.Cause(ctx)
		case <-rest.C:
		}
	}
}
