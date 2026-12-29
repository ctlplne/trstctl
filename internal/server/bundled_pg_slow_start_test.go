// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Somebody who starts trstctl on a slow machine reads that the database is still starting, and
// nothing more once it has started.
func TestReportSlowStartSaysSoUntilItStarted(t *testing.T) {
	var out bytes.Buffer
	done := reportSlowStart(slog.New(slog.NewTextHandler(&out, nil)), 10*time.Millisecond, "bundled PostgreSQL", bundledPGStartTimeout)
	time.Sleep(60 * time.Millisecond)
	done()
	said := strings.Count(out.String(), "bundled PostgreSQL is still starting")
	if said == 0 || !strings.Contains(out.String(), "limit=5m0s") {
		t.Fatalf("a slow start said nothing: %q", out.String())
	}
	time.Sleep(30 * time.Millisecond)
	if again := strings.Count(out.String(), "bundled PostgreSQL is still starting"); again != said {
		t.Fatalf("it went on after the database had started: %d lines, then %d", said, again)
	}
}
