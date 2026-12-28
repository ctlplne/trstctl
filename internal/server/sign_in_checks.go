// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"
	"time"
)

// signInCheckTick is how often the leader looks for sessions whose source is due
// to be asked: the delay it adds to the interval an administrator set.
const signInCheckTick = 5 * time.Second

// RunSignInChecks asks the sources of open sign-ins on the leader, so that a
// person who is gone there is gone here although they make no request.
func (s *Server) RunSignInChecks(ctx context.Context) {
	ticker := time.NewTicker(signInCheckTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.AskDueSignInsOnce(ctx); err != nil && s.logger != nil && ctx.Err() == nil {
				s.logger.Warn("the due sign-in checks could not all be asked", slog.String("error", err.Error()))
			}
		}
	}
}

// AskDueSignInsOnce asks about every session that is due now.
func (s *Server) AskDueSignInsOnce(ctx context.Context) error {
	if s.api == nil {
		return nil
	}
	return s.api.AskDueSignIns(ctx)
}
