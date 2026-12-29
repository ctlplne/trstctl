// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestStartupSaysNoChannelOnlyWhenNoChannelExists(t *testing.T) {
	cfg := &config.Config{}
	cfg.Lifecycle.AlertBefore = "336h"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ask := func(found bool, err error) func(context.Context) (bool, error) {
		return func(context.Context) (bool, error) { return found, err }
	}
	if got := startupAlertNotices(t.Context(), cfg, ask(false, nil), logger); len(got) != 1 {
		t.Fatalf("no channel anywhere gave %d notices, want 1", len(got))
	}
	if got := startupAlertNotices(t.Context(), cfg, ask(true, nil), logger); len(got) != 0 {
		t.Fatalf("a channel added in the console still gave the notice %q", got)
	}
	if got := startupAlertNotices(t.Context(), cfg, ask(false, errors.New("down")), logger); len(got) != 1 {
		t.Fatalf("an unanswered question gave %d notices, want the notice kept", len(got))
	}
	cfg.Notifications.Slack.Enabled = true
	if got := startupAlertNotices(t.Context(), cfg, ask(false, nil), logger); len(got) != 0 {
		t.Fatalf("a channel set in the environment still gave the notice %q", got)
	}
}
