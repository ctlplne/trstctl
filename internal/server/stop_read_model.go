// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"
	"time"
)

// stopReadModelBudget is what a stop gives the read model to reach the end of the
// log. It is apart from the time for requests and deliveries, which may have used
// all of theirs.
const stopReadModelBudget = 8 * time.Second

// completeReadModel brings the projection checkpoint to the end of the event log
// before the process ends. An older release that is started afterwards reads
// again what lies behind the checkpoint, and some records of a newer release stop
// an organization there.
func (s *Server) completeReadModel(ctx context.Context) {
	if s.proj == nil || s.log == nil || s.store == nil || s.logger == nil {
		return
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopReadModelBudget)
	defer cancel()
	through, end, err := s.proj.CompleteReadModel(bounded, s.log)
	if err == nil && through >= end {
		s.logger.Info("the read model is complete up to the last record of the event log",
			slog.Uint64("complete_through_record", through))
		return
	}
	attrs := []any{slog.Uint64("complete_through_record", through), slog.Uint64("last_record", end)}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	s.logger.Warn("the read model did not reach the end of the event log before the stop; "+
		"before you go back to an older release, start this release again and stop it", attrs...)
}
