// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// runAccessWatch is "trstctl-cli access sessions watch <session-id>" (A255): it
// plays a gateway session's recording from the start and keeps following it
// while the session runs, printing what the client saw (already masked at the
// gateway) and each command, statement and SFTP operation. It ends when the
// recording is sealed.
func runAccessWatch(ctx context.Context, args []string, env Env, stdout, stderr io.Writer, server, token, tenant, caFile string) int {
	// C0392: the watched user controls the recorded bytes and event text, so
	// control sequences are neutralized unless the reviewer asks for --raw.
	raw := false
	if len(args) == 2 && args[1] == "--raw" {
		raw, args = true, args[:1]
	}
	if commandHelpRequested(args) {
		_, _ = fmt.Fprintln(stdout, "usage: trstctl-cli access sessions watch <session-id> [--raw]")
		return 0
	}
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(stderr, "usage: trstctl-cli access sessions watch <session-id> [--raw]")
		return 2
	}
	sessionID := args[0]
	client, err := httpClientForEnv(env, caFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl:", err)
		return 1
	}
	next := 0
	for {
		page, err := readRecordingPage(ctx, client, server, token, tenant, sessionID, next)
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			_, _ = fmt.Fprintln(stderr, "trstctl:", err)
			return 1
		}
		for _, f := range page.Frames {
			writeRecordingFrame(stdout, f, raw)
		}
		next = page.Next
		if page.Status != "recording" && len(page.Frames) == 0 {
			_, _ = fmt.Fprintf(stdout, "\n[recording %s]\n", page.Status)
			return 0
		}
	}
}

type recordingPage struct {
	Status string           `json:"status"`
	Next   int              `json:"next"`
	Frames []recordingFrame `json:"frames"`
}

type recordingFrame struct {
	Conn   int             `json:"c"`
	Stream string          `json:"s"`
	Data   string          `json:"d"`
	Event  string          `json:"e"`
	From   string          `json:"from"`
	Kind   string          `json:"kind"`
	Text   string          `json:"v"`
	SFTP   json.RawMessage `json:"op"`
}

func readRecordingPage(ctx context.Context, client *http.Client, server, token, tenant, sessionID string, from int) (recordingPage, error) {
	url := strings.TrimRight(server, "/") + "/api/v1/access/sessions/" + sessionID + "/recording/frames?wait=25&from=" + strconv.Itoa(from)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return recordingPage{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	resp, err := client.Do(req)
	if err != nil {
		return recordingPage{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != http.StatusOK {
		return recordingPage{}, fmt.Errorf("read recording: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var page recordingPage
	if err := json.Unmarshal(body, &page); err != nil {
		return recordingPage{}, err
	}
	return page, nil
}

// writeRecordingFrame renders one frame: the bytes the client saw, everything
// else as a bracketed line. Unless raw is set, terminal control sequences in
// the bytes and in the event text are neutralized (C0392).
func writeRecordingFrame(w io.Writer, f recordingFrame, raw bool) {
	switch {
	case f.Stream == "out" || f.Stream == "err":
		if b, err := base64.StdEncoding.DecodeString(f.Data); err == nil {
			if !raw {
				b = safeTerminalBytes(b)
			}
			_, _ = w.Write(b)
		}
	case f.Stream == "in":
		// What the client typed is echoed back by its terminal; it is
		// in the recording, not repeated on the watch.
	case f.Event == "sftp":
		_, _ = fmt.Fprintf(w, "\n[sftp %s]\n", visibleText(string(f.SFTP), raw))
	case f.Event == "connect" || f.Event == "close":
		_, _ = fmt.Fprintf(w, "\n[connection %d %s]\n", f.Conn, visibleText(f.Event, raw))
	case f.Event != "":
		_, _ = fmt.Fprintf(w, "\n[%s %s] %s\n", visibleText(f.Event, raw), visibleText(f.Kind, raw), visibleText(f.Text, raw))
	}
}

// visibleText makes every control character in free text visible as an escape
// so recorded text cannot move the cursor, erase lines or forge status lines.
func visibleText(s string, raw bool) string {
	if raw {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "\uFFFD"):
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case unicode.IsControl(r):
			if r < 0x100 {
				fmt.Fprintf(&b, "\\x%02x", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// safeTerminalBytes keeps printable text, newline and tab. Every escape
// sequence (colors, cursor moves, erase, alternate screen, OSC titles and
// clipboard writes, DCS/APC/PM/SOS, device reports), every other C0 control,
// DEL and every C1 control is dropped; --raw replays the bytes untouched. A carriage return that is not part of CRLF is shown as a newline so
// it cannot overwrite a line already shown.
func safeTerminalBytes(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		c := in[i]
		switch {
		case c == 0x1b:
			i = skipEscape(in, i)
		case c == '\n' || c == '\t':
			out = append(out, c)
			i++
		case c == '\r':
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
				continue
			}
			out = append(out, '\n')
			i++
		case c < 0x20 || c == 0x7f:
			i++
		case c < 0x80:
			out = append(out, c)
			i++
		default:
			r, n := utf8.DecodeRune(in[i:])
			switch {
			case r == utf8.RuneError && n <= 1:
				out = append(out, "\uFFFD"...)
			case r >= 0x80 && r <= 0x9f:
				// C1 control: dropped.
			default:
				out = append(out, in[i:i+n]...)
			}
			i += n
		}
	}
	return out
}

// skipEscape returns the index after the escape sequence starting at in[i].
func skipEscape(in []byte, i int) int {
	if i+1 >= len(in) {
		return i + 1
	}
	switch in[i+1] {
	case '[': // CSI: parameters, intermediates, one final byte
		j := i + 2
		for j < len(in) && in[j] >= 0x20 && in[j] <= 0x3f {
			j++
		}
		if j < len(in) && in[j] >= 0x40 && in[j] <= 0x7e {
			j++
		}
		return j
	case ']', 'P', '_', '^', 'X': // OSC, DCS, APC, PM, SOS: up to BEL or ST
		j := i + 2
		for j < len(in) {
			if in[j] == 0x07 {
				return j + 1
			}
			if in[j] == 0x1b && j+1 < len(in) && in[j+1] == '\\' {
				return j + 2
			}
			j++
		}
		return j
	default: // two-byte escape (and intermediates)
		j := i + 1
		for j < len(in) && in[j] >= 0x20 && in[j] <= 0x2f {
			j++
		}
		if j < len(in) {
			j++
		}
		return j
	}
}
