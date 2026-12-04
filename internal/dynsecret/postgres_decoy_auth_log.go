// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Q6-L6: refused sign-ins by a decoy login, read where PostgreSQL writes them.
// PostgreSQL keeps no statistic for a refused authentication, so the decoy
// database's session counter never sees a wrong password. With jsonlog in
// log_destination and the logging collector on, the server's structured log
// records each refusal — SQLSTATE 28P01 (invalid_password) or 28000
// (invalid_authorization_specification) — with the role it was for. The
// provider's admin connection reads the current log through
// pg_current_logfile and pg_read_file (a superuser, or a member of pg_monitor
// with EXECUTE on pg_read_file), a bounded chunk at a time from where the
// last read stopped.

// DecoyLogCursor is where a reader of the server's jsonlog stopped.
type DecoyLogCursor struct {
	File   string
	Offset int64
	// Behind is set when a read stopped (chunk budget, deadline or a failing
	// chunk) before the end of the current log, so the reader is not caught up
	// (C0489).
	Behind bool
}

// DecoyFailedLogin is one refused sign-in by a watched role.
type DecoyFailedLogin struct {
	Role, Database, RemoteHost, StateCode string
	At                                    time.Time
}

// decoyAuthLogChunk bounds one read of the server log (AN-7).
const decoyAuthLogChunk = 1 << 20

// ErrDecoyAuthLogUnavailable is a server that writes no jsonlog.
var ErrDecoyAuthLogUnavailable = errors.New("dynsecret postgres: the server writes no jsonlog (set log_destination to include jsonlog and logging_collector to on)")

// DecoyFailedLogins reads the server's jsonlog from cursor and returns the
// refused sign-ins by any of roles and where the read stopped. A log the
// server rotated away from is read to its end before the new one; a partial
// last line waits for the next read.
func (b *PostgresBackend) DecoyFailedLogins(ctx context.Context, cursor DecoyLogCursor, roles map[string]bool) ([]DecoyFailedLogin, DecoyLogCursor, error) {
	conn, err := connectPostgresAdmin(ctx, b.dsn.Bytes(), b.transport)
	if err != nil {
		return nil, cursor, err
	}
	defer func() { _ = conn.Close(ctx) }()
	var current *string
	if err := conn.QueryRow(ctx, `SELECT pg_current_logfile('jsonlog')`).Scan(&current); err != nil {
		return nil, cursor, fmt.Errorf("dynsecret postgres: read the current log file: %w", err)
	}
	if current == nil || *current == "" {
		return nil, cursor, ErrDecoyAuthLogUnavailable
	}
	return drainDecoyAuthLogTracked(ctx, conn, *current, cursor, roles, &b.decoyStalls)
}

// decoyStallLimit is how many reads in a row may fail with a server error at one
// offset before the chunk is skipped (N0183).
const decoyStallLimit = 3

// decoyStallTracker counts consecutive server errors at one log position, so a
// chunk the server cannot return does not hold the cursor forever. The zero
// value is ready to use.
type decoyStallTracker struct {
	mu     sync.Mutex
	file   string
	offset int64
	count  int
}

// failed records a failed read at cursor and reports whether the chunk should
// now be skipped. Only an error from the server counts: a lost connection says
// nothing about the chunk.
func (t *decoyStallTracker) failed(cursor DecoyLogCursor, err error) bool {
	var pgErr *pgconn.PgError
	if t == nil || !errors.As(err, &pgErr) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.file != cursor.File || t.offset != cursor.Offset {
		t.file, t.offset, t.count = cursor.File, cursor.Offset, 0
	}
	t.count++
	if t.count < decoyStallLimit {
		return false
	}
	t.file, t.offset, t.count = "", 0, 0
	return true
}

// decoyAuthLogMaxChunks bounds the chunks one call reads, so a busy log is caught up
// within a tick without one call reading without end (AN-7). With 1 MiB chunks it is
// 32 MiB per watch tick.
const decoyAuthLogMaxChunks = 32

// decoyLogQueryer is the part of a connection the log reader uses.
type decoyLogQueryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// drainDecoyAuthLog reads the log from the cursor toward the end, a chunk at a time,
// until it reaches the current file's end, the chunk budget or the deadline. One chunk
// per tick (about 35 KB/s) let a log busier than that, or a restart with a large
// current file, fall behind and lose refusals to rotation (C0489).
func drainDecoyAuthLog(ctx context.Context, q decoyLogQueryer, current string, cursor DecoyLogCursor, roles map[string]bool) ([]DecoyFailedLogin, DecoyLogCursor, error) {
	return drainDecoyAuthLogTracked(ctx, q, current, cursor, roles, nil)
}

func drainDecoyAuthLogTracked(ctx context.Context, q decoyLogQueryer, current string, cursor DecoyLogCursor, roles map[string]bool, stalls *decoyStallTracker) ([]DecoyFailedLogin, DecoyLogCursor, error) {
	var found []DecoyFailedLogin
	caughtUp := false
	for chunks := 0; chunks < decoyAuthLogMaxChunks; chunks++ {
		if ctx.Err() != nil {
			cursor.Behind = true
			return found, cursor, nil
		}
		if cursor.File != "" && cursor.File != current {
			// A log the server rotated away from is read to its end before the new one.
			more, next, done, err := readDecoyAuthLog(ctx, q, cursor, roles)
			if err != nil {
				if stalls.failed(cursor, err) {
					cursor = skipStalledChunk(cursor, err)
					continue
				}
				return keepProgress(found, cursor, err)
			}
			found = append(found, more...)
			cursor = next
			if done {
				cursor = DecoyLogCursor{File: current}
			}
			continue
		}
		if cursor.File != current {
			cursor = DecoyLogCursor{File: current}
		}
		more, next, done, err := readDecoyAuthLog(ctx, q, cursor, roles)
		if err != nil {
			if stalls.failed(cursor, err) {
				cursor = skipStalledChunk(cursor, err)
				continue
			}
			return keepProgress(found, cursor, err)
		}
		found = append(found, more...)
		if chunks == 0 && done && next.Offset == cursor.Offset && cursor.Offset > 0 && decoyLogShrunk(ctx, q, cursor) {
			// C0489: only on the first read of a call (the saved cursor, not one moved by a
			// skipped chunk), the server reused this file name and truncated it (for example
			// log_truncate_on_rotation), so the offset is past its end; read it afresh.
			slog.Warn("decoy sign-in log is shorter than the saved offset; reading it from the start",
				"file", cursor.File, "offset", cursor.Offset)
			cursor.Offset = 0
			continue
		}
		cursor = next
		if done {
			caughtUp = true
			break
		}
	}
	cursor.Behind = !caughtUp
	return found, cursor, nil
}

// decoyLogShrunk reports whether the byte just before the cursor is gone, which
// means the file is now shorter than the offset. A read that merely sits at the
// end of the file still returns that byte.
func decoyLogShrunk(ctx context.Context, q decoyLogQueryer, cursor DecoyLogCursor) bool {
	var chunk *[]byte
	if err := q.QueryRow(ctx, `SELECT pg_read_binary_file($1, $2, $3, true)`, cursor.File, cursor.Offset-1, int64(1)).Scan(&chunk); err != nil {
		return false
	}
	return chunk != nil && len(*chunk) == 0
}

// skipStalledChunk moves the cursor past a chunk the server keeps refusing and
// says so, so the gap is visible (N0183).
func skipStalledChunk(cursor DecoyLogCursor, err error) DecoyLogCursor {
	slog.Warn("decoy sign-in log chunk skipped after repeated server errors",
		"file", cursor.File, "offset", cursor.Offset, "bytes", decoyAuthLogChunk, "error", err)
	cursor.Offset += decoyAuthLogChunk
	return cursor
}

// keepProgress returns what earlier chunks of the same call already found when a later
// chunk fails, so those refusals are reported and the cursor stays past them; the next
// tick retries the failed chunk and reports its error then. With nothing read yet the
// error is returned as before.
func keepProgress(found []DecoyFailedLogin, cursor DecoyLogCursor, err error) ([]DecoyFailedLogin, DecoyLogCursor, error) {
	if len(found) == 0 {
		return nil, cursor, err
	}
	cursor.Behind = true
	return found, cursor, nil
}

// readDecoyAuthLog reads one bounded chunk of a log file from the cursor:
// the refusals on its complete lines, the cursor after them, and whether the
// read reached the end of the file.
func readDecoyAuthLog(ctx context.Context, conn decoyLogQueryer, cursor DecoyLogCursor, roles map[string]bool) ([]DecoyFailedLogin, DecoyLogCursor, bool, error) {
	// The binary variant: the text one raises an error for a chunk that is not
	// valid in the database encoding or ends inside a multibyte character, which
	// stalled the cursor forever (N0183).
	var chunk *[]byte
	if err := conn.QueryRow(ctx, `SELECT pg_read_binary_file($1, $2, $3, true)`, cursor.File, cursor.Offset, int64(decoyAuthLogChunk)).Scan(&chunk); err != nil {
		return nil, cursor, false, fmt.Errorf("dynsecret postgres: read the server log: %w", err)
	}
	if chunk == nil {
		// The file is gone (removed by log rotation): nothing more to read.
		return nil, cursor, true, nil
	}
	data := *chunk
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		if len(data) >= decoyAuthLogChunk {
			// One line longer than the bound: skip it rather than stall.
			cursor.Offset += int64(len(data))
			return nil, cursor, false, nil
		}
		return nil, cursor, true, nil
	}
	found := parseDecoyAuthLog(string(data[:end]), roles)
	cursor.Offset += int64(end + 1)
	return found, cursor, len(data) < decoyAuthLogChunk, nil
}

// parseDecoyAuthLog reads the refusals by roles from complete jsonlog lines.
// A line that is not a JSON log record is skipped.
func parseDecoyAuthLog(lines string, roles map[string]bool) []DecoyFailedLogin {
	var found []DecoyFailedLogin
	for _, line := range strings.Split(lines, "\n") {
		if !strings.Contains(line, `"state_code":"28`) {
			continue
		}
		var rec struct {
			Timestamp  string `json:"timestamp"`
			User       string `json:"user"`
			Database   string `json:"dbname"`
			RemoteHost string `json:"remote_host"`
			StateCode  string `json:"state_code"`
		}
		if json.Unmarshal([]byte(line), &rec) != nil || (rec.StateCode != "28P01" && rec.StateCode != "28000") || !roles[rec.User] {
			continue
		}
		at, err := time.Parse("2006-01-02 15:04:05.000 MST", rec.Timestamp)
		if err != nil {
			at = time.Now().UTC()
		}
		found = append(found, DecoyFailedLogin{Role: rec.User, Database: rec.Database, RemoteHost: rec.RemoteHost, StateCode: rec.StateCode, At: at.UTC()})
	}
	return found
}
