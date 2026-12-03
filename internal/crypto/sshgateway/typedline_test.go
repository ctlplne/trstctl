// SPDX-License-Identifier: BUSL-1.1

package sshgateway

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

type judgedLine struct {
	line     string
	readable bool
}

// pumpFor runs pumpTypedLines over input with a check that refuses any line
// whose first word is "write" or "wr" (and any unreadable line), and returns
// what reached the device, what the client was told, the lines judged and
// how many were refused.
func pumpFor(t *testing.T, input string) (string, string, []judgedLine, int) {
	t.Helper()
	var device, client bytes.Buffer
	var judged []judgedLine
	refused := 0
	check := func(_ context.Context, line []byte, readable bool) bool {
		judged = append(judged, judgedLine{string(line), readable})
		fields := strings.Fields(string(line))
		return readable && (len(fields) == 0 || (fields[0] != "write" && fields[0] != "wr"))
	}
	if err := pumpTypedLines(context.Background(), strings.NewReader(input), &device, &client, check, func() { refused++ }); err != nil {
		t.Fatal(err)
	}
	return device.String(), client.String(), judged, refused
}

// A270-L1: every key reaches the device as typed; an allowed line's Enter is
// forwarded, and a refused line is killed (Ctrl-U) and submitted empty, with
// the client told.
func TestTypedLinesHoldOnlyARefusedLinesSubmission(t *testing.T) {
	device, client, judged, refused := pumpFor(t, "show version\rwr mem\rterminal length 0\r")
	if want := "show version\rwr mem\x15\rterminal length 0\r"; device != want {
		t.Fatalf("the device received %q, want %q", device, want)
	}
	if refused != 1 || !strings.Contains(client, "refused this line") {
		t.Fatalf("refused %d, client told %q", refused, client)
	}
	if len(judged) != 3 || judged[1] != (judgedLine{"wr mem", true}) {
		t.Fatalf("judged %+v", judged)
	}
}

// The gateway keeps a copy for review, while edits remain unreadable until
// the operator resets the line because device editors may handle them differently.
func TestTypedLinesFollowTheDevicesEditingKeys(t *testing.T) {
	for _, tc := range []struct {
		name, input, judged string
		readable            bool
	}{
		{"backspace", "show versioX\x7fn\r", "show version", false},
		{"ctrl-h", "show versioX\x08n\r", "show version", false},
		{"kill line", "write mem\x15show version\r", "show version", true},
		{"ctrl-c abandons the line", "write mem\x03show clock\r", "show clock", true},
		{"erase word", "show write\x17version\r", "show version", false},
		{"erase word over trailing spaces", "write me  \x17\x17show run\r", "show run", false},
		{"help is not part of the line", "wr?\r", "wr", false},
		{"a multi-byte rune is withheld and unreadable (C0134)", "show caf\xc3\xa9\r", "show caf", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, judged, _ := pumpFor(t, tc.input)
			if len(judged) != 1 || judged[0] != (judgedLine{tc.judged, tc.readable}) {
				t.Fatalf("judged %+v, want %q readable=%t", judged, tc.judged, tc.readable)
			}
		})
	}
}

// Keys the gateway cannot follow make the line unreadable, and an unreadable
// line is refused, however it looks; killing the line makes the next one
// readable again.
func TestTypedLinesTheGatewayCannotFollowAreRefused(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"history recall", "\x1b[A\r"},
		{"completion", "wri\tmem\r"},
		{"cursor movement", "show version\x01wr \r"},
		{"a C1 control smuggling a line kill", "z\u0095reload\r"},
		{"a base character and a combining mark", "wr\u0301ite\r"},
		{"a raw high byte", "show\xc2\r"},
		{"a line longer than a command", strings.Repeat("a", MaxExecCommandBytes+1) + "\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, _, judged, refused := pumpFor(t, tc.input)
			if strings.ContainsAny(device, "\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xc2\xcc") {
				t.Fatalf("a non-ASCII byte reached the device: %q", device)
			}
			if len(judged) != 1 || judged[0].readable || refused != 1 || !strings.HasSuffix(device, "\x15\r") {
				t.Fatalf("judged %+v, refused %d, device ends %q", judged, refused, device[max(0, len(device)-8):])
			}
		})
	}
	_, _, judged, refused := pumpFor(t, "\x1b[A\x15show version\r")
	if len(judged) != 1 || judged[0] != (judgedLine{"show version", true}) || refused != 0 {
		t.Fatalf("after a kill: judged %+v, refused %d", judged, refused)
	}
}

func TestTypedLinesRequireFreshLineAfterAmbiguousEditing(t *testing.T) {
	for _, input := range []string{
		"show version\x7f\r",
		"show version\x08\r",
		"show version\x17\r",
		"show version?\r",
		"show caf\xc3\xa9\x08\r",
	} {
		device, _, judged, refused := pumpFor(t, input)
		if len(judged) != 1 || judged[0].readable || refused != 1 || !strings.HasSuffix(device, "\x15\r") {
			t.Errorf("edited line %q: judged %+v, refused %d, device %q", input, judged, refused, device)
		}
	}
	_, _, judged, refused := pumpFor(t, "show version\x08\x15show clock\r")
	if len(judged) != 1 || judged[0] != (judgedLine{"show clock", true}) || refused != 0 {
		t.Fatalf("fresh line after reset: judged %+v, refused %d", judged, refused)
	}
}

// Ctrl-Z runs the line on IOS-XE as it leaves configuration mode, so it
// submits the line like Enter; an empty Enter is forwarded unjudged.
func TestTypedLinesSubmitOnCtrlZAndPassEmptyLines(t *testing.T) {
	device, _, judged, refused := pumpFor(t, "\r\rwrite mem\x1a")
	if len(judged) != 1 || judged[0] != (judgedLine{"write mem", true}) || refused != 1 {
		t.Fatalf("judged %+v, refused %d", judged, refused)
	}
	if device != "\r\rwrite mem\x15\r" {
		t.Fatalf("the device received %q", device)
	}
}

// IOS-XE Ctrl-U removes text to the left of the cursor. The gateway must not
// tell an operator it refused a command while its cleanup Enter runs that
// command on the device, nor forward an unjudged Enter after a cursor move.
func TestCR130CursorMovesCannotExecuteARefusedLine(t *testing.T) {
	for _, tc := range []struct {
		name, input string
	}{
		{"refused after Ctrl-A", "write memory\x01\r"},
		{"refused after repeated Ctrl-B", "write memory" + strings.Repeat("\x02", len("write memory")) + "\r"},
		{"refused after CSI cursor-left", "write memory" + strings.Repeat("\x1b[D", len("write memory")) + "\r"},
		{"client Ctrl-U after Ctrl-A", "write memory\x01\x15\r"},
		{"client Ctrl-C after Ctrl-A", "write memory\x01\x03\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, _, _, _ := pumpFor(t, tc.input)
			if strings.ContainsAny(device, "\x01\x02\x1b") {
				t.Fatalf("cursor control reached device: %q", device)
			}
			for _, ran := range cr130IOSXESubmissions(device) {
				if ran == "write memory" {
					t.Fatalf("device ran the protected command after gateway sent %q", device)
				}
			}
		})
	}
}

// cr130IOSXESubmissions models the editing behavior relevant to this bypass.
// It deliberately differs from the older stand-in's whole-line Ctrl-U: at a
// moved cursor, IOS-XE leaves the suffix in place for the next Enter.
func cr130IOSXESubmissions(keys string) []string {
	var line []byte
	cursor := 0
	var submitted []string
	for i := 0; i < len(keys); i++ {
		b := keys[i]
		switch b {
		case '\r', '\n':
			if len(line) > 0 {
				submitted = append(submitted, string(line))
			}
			line = nil
			cursor = 0
		case 0x01: // Ctrl-A: beginning of line
			cursor = 0
		case 0x02: // Ctrl-B: move left
			if cursor > 0 {
				cursor--
			}
		case keyCtrlU: // delete cursor-to-start, not the suffix
			line = append([]byte(nil), line[cursor:]...)
			cursor = 0
		case keyCtrlC:
			line = nil
			cursor = 0
		default:
			if b >= ' ' && b != keyDelete {
				line = append(line, 0)
				copy(line[cursor+1:], line[cursor:])
				line[cursor] = b
				cursor++
			}
		}
	}
	return submitted
}

// The client controls this byte stream. Unknown controls must not reach the
// device's line editor, where they could move the cursor behind the gateway's
// checked copy of the command.
func FuzzPumpTypedLinesWithholdsUnknownControls(f *testing.F) {
	f.Add([]byte("write memory\x01\r"))
	f.Add([]byte("write memory\x1b[12D\r"))
	f.Add([]byte("write memory\x01\x15\r"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 8192 {
			return
		}
		var device, client bytes.Buffer
		err := pumpTypedLines(context.Background(), bytes.NewReader(input), &device, &client,
			func(context.Context, []byte, bool) bool { return false }, func() {})
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range device.Bytes() {
			if b == 0x1b || b == 0x01 || b == 0x02 || b == '\t' || b == 0x00 {
				t.Fatalf("unknown control %#x reached device", b)
			}
		}
	})
}
