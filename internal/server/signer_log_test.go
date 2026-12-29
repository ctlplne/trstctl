// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/signing"
)

type loggedSigner struct {
	SignerProvider
	exit signing.ExitSummary
}

func (s loggedSigner) LastExit() signing.ExitSummary { return s.exit }

// Nothing can be signed while the signer is down. An operator reading the
// control plane's log after a failed issuance must find that it stopped, why,
// and that it came back, without a line for every healthy sample.
func TestSignerChangesAreLoggedOnce(t *testing.T) {
	out := &lockedBuffer{}
	s := &Server{logger: slog.New(slog.NewJSONHandler(out, nil)), signer: loggedSigner{exit: signing.ExitSummary{
		Kind: signing.ExitUnexpected, Summary: "signal: killed", At: time.Date(2026, 12, 22, 9, 17, 5, 0, time.UTC),
	}}}
	for _, sample := range []struct {
		up       bool
		restarts uint64
	}{{true, 0}, {true, 0}, {false, 0}, {false, 0}, {true, 1}, {true, 1}} {
		s.logSignerChange(sample.up, sample.restarts)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := [][]string{
		{`"level":"ERROR"`, "signer is not answering"},
		{`"level":"WARN"`, "signer process stopped and was restarted", `"restarts":1`, `"cause":"signal: killed"`, "2026-12-22T09:17:05Z"},
		{`"level":"INFO"`, "signer is answering again"},
	}
	if len(lines) != len(want) {
		t.Fatalf("log = %d lines, want %d:\n%s", len(lines), len(want), out.String())
	}
	for i, parts := range want {
		for _, part := range parts {
			if !strings.Contains(lines[i], part) {
				t.Errorf("line %d = %s, want %q", i+1, lines[i], part)
			}
		}
	}
}
