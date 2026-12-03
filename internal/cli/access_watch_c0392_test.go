// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// C0392: bytes and event text chosen by the watched user must not drive the
// reviewer's terminal.
func TestC0392WatchNeutralizesTerminalControlSequences(t *testing.T) {
	hostile := "ok\x1b]52;c;ZXZpbA==\x07\x1b]0;title\x1b\\\x1b[2J\x1b[H\x1bPq\x1b\\\x1b[6n\x9b2Jline\rforged\x07\x7fend\r\nnext\tcol"
	var out bytes.Buffer
	writeRecordingFrame(&out, recordingFrame{Stream: "out", Data: base64.StdEncoding.EncodeToString([]byte(hostile))}, false)
	got := out.String()
	for _, bad := range []string{"\x1b", "\x07", "\x7f", "\x9b", "\xc2\x9b"} {
		if strings.Contains(got, bad) {
			t.Fatalf("control byte %q reached the terminal: %q", bad, got)
		}
	}
	if got != "ok\uFFFD2Jline\nforgedend\nnext\tcol" {
		t.Fatalf("rendered bytes = %q", got)
	}

	out.Reset()
	writeRecordingFrame(&out, recordingFrame{Event: "command", Kind: "sql\x1b[2K", Text: "ls\x1b[31m\n[recording sealed]\r\x1b]0;x\x07"}, false)
	if strings.ContainsAny(out.String(), "\x1b\x07\r") || strings.Count(out.String(), "\n") != 2 {
		t.Fatalf("event text kept control characters: %q", out.String())
	}
	if !strings.Contains(out.String(), `\x1b[2K`) {
		t.Fatalf("control characters should be visible escapes: %q", out.String())
	}
}

func TestC0392RawFlagReplaysBytesUntouched(t *testing.T) {
	var out bytes.Buffer
	writeRecordingFrame(&out, recordingFrame{Stream: "out", Data: base64.StdEncoding.EncodeToString([]byte("a\x1b[31mb"))}, true)
	if out.String() != "a\x1b[31mb" {
		t.Fatalf("raw replay changed bytes: %q", out.String())
	}
}

func TestC0392PlainTextAndUTF8SurviveTheSafeRenderer(t *testing.T) {
	var out bytes.Buffer
	writeRecordingFrame(&out, recordingFrame{Stream: "err", Data: base64.StdEncoding.EncodeToString([]byte("héllo wörld ✓\n"))}, false)
	if out.String() != "héllo wörld ✓\n" {
		t.Fatalf("plain UTF-8 changed: %q", out.String())
	}
}
