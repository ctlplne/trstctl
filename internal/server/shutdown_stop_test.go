// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// A service manager reads an error from a stop as a failed unit. What was not
// delivered stays queued, so the stop says it in one line and succeeds.
func TestAStopThatCannotDeliverEverythingIsStillClean(t *testing.T) {
	var said bytes.Buffer
	s := &Server{logger: slog.New(slog.NewTextHandler(&said, nil)), outbox: &orchestrator.Outbox{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.shutdown(ctx, false); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if strings.Count(said.String(), "delivered after the next start") != 1 {
		t.Fatalf("the stop said: %s", said.String())
	}
}
