// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"

	"trstctl.com/trstctl/internal/config"
)

// startupAlertNotices are the warnings that a lack of channels leaves unheard. The
// settings alone cannot say it: a channel added in the console is in the database. If
// the database cannot be asked the notice stays, with its own words about the console.
func startupAlertNotices(ctx context.Context, cfg *config.Config, anyChannel func(context.Context) (bool, error), logger *slog.Logger) []string {
	notices := cfg.AlertNotices()
	if len(notices) == 0 {
		return nil
	}
	found, err := anyChannel(ctx)
	if err != nil {
		logger.Warn("the start could not look for notification channels added in the console", slog.String("error", err.Error()))
		return notices
	}
	if found {
		return nil
	}
	return notices
}
