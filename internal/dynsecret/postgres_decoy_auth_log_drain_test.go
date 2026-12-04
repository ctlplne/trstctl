// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// fakeDecoyLog serves pg_read_file(file, offset, length) from in-memory files.
type fakeDecoyLog struct {
	files map[string]string
	reads int
	sql   string
}

type fakeDecoyRow struct{ chunk *[]byte }

func (r fakeDecoyRow) Scan(dest ...any) error {
	*(dest[0].(**[]byte)) = r.chunk
	return nil
}

func (f *fakeDecoyLog) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.reads++
	f.sql = sql
	file, offset, length := args[0].(string), args[1].(int64), args[2].(int64)
	data, ok := f.files[file]
	if !ok {
		return fakeDecoyRow{}
	}
	if offset > int64(len(data)) {
		offset = int64(len(data))
	}
	end := min(offset+length, int64(len(data)))
	chunk := []byte(data[offset:end])
	return fakeDecoyRow{&chunk}
}

func decoyRefusalLine(role string) string {
	return fmt.Sprintf(`{"timestamp":"2026-12-01 10:00:00.000 UTC","user":%q,"dbname":"app","remote_host":"10.0.0.9","state_code":"28P01"}`, role) + "\n"
}

// C0489: one call reads through a log busier than one chunk, so refusals behind the
// first megabyte are reported in the same tick and the cursor lands at the log's end.
func TestDecoyAuthLogIsReadPastOneChunkPerCall(t *testing.T) {
	noise := `{"timestamp":"2026-12-01 10:00:00.000 UTC","user":"app","state_code":"00000","message":"` + strings.Repeat("x", 900) + `"}` + "\n"
	var log strings.Builder
	for log.Len() < 3*decoyAuthLogChunk {
		log.WriteString(noise)
	}
	log.WriteString(decoyRefusalLine("decoy_admin"))
	fake := &fakeDecoyLog{files: map[string]string{"log/pg.json": log.String()}}

	found, cursor, err := drainDecoyAuthLog(t.Context(), fake, "log/pg.json", DecoyLogCursor{}, map[string]bool{"decoy_admin": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Role != "decoy_admin" {
		t.Fatalf("refusals = %+v; want the one behind three chunks of other lines", found)
	}
	if cursor.Offset != int64(log.Len()) || fake.reads < 3 {
		t.Fatalf("cursor offset %d after %d reads; want the log's end %d", cursor.Offset, fake.reads, log.Len())
	}
}

// A rotated-away file is read to its end and the read carries on into the new file.
func TestDecoyAuthLogContinuesFromARotatedFileIntoTheCurrentOne(t *testing.T) {
	old := decoyRefusalLine("decoy_admin")
	fake := &fakeDecoyLog{files: map[string]string{"log/old.json": old, "log/new.json": decoyRefusalLine("decoy_admin")}}
	found, cursor, err := drainDecoyAuthLog(t.Context(), fake, "log/new.json", DecoyLogCursor{File: "log/old.json"}, map[string]bool{"decoy_admin": true})
	if err != nil || len(found) != 2 {
		t.Fatalf("refusals = %d, %v; want one from the rotated file and one from the current", len(found), err)
	}
	if cursor.File != "log/new.json" || cursor.Offset != int64(len(fake.files["log/new.json"])) {
		t.Fatalf("cursor = %+v; want the end of the current file", cursor)
	}
}

// The read is bounded: a log far larger than the budget stops at the chunk limit and
// leaves the cursor part-way for the next tick.
func TestDecoyAuthLogReadIsBoundedPerCall(t *testing.T) {
	line := `{"user":"x","message":"` + strings.Repeat("y", 1000) + `"}` + "\n"
	big := strings.Repeat(line, (decoyAuthLogMaxChunks+4)*decoyAuthLogChunk/len(line))
	fake := &fakeDecoyLog{files: map[string]string{"log/pg.json": big}}
	_, cursor, err := drainDecoyAuthLog(t.Context(), fake, "log/pg.json", DecoyLogCursor{}, map[string]bool{"decoy_admin": true})
	if err != nil {
		t.Fatal(err)
	}
	if fake.reads != decoyAuthLogMaxChunks || cursor.Offset >= int64(len(big)) {
		t.Fatalf("reads=%d offset=%d of %d; want the budget to stop the call before the end", fake.reads, cursor.Offset, len(big))
	}
}

// N0183: a chunk with bytes that are not valid text is read through the binary
// function and does not stall the cursor.
func TestN0183InvalidEncodingChunkDoesNotStallTheWatcher(t *testing.T) {
	log := "{\"message\":\"bad \xff\xfe bytes\"}\n" + decoyRefusalLine("decoy_admin")
	fake := &fakeDecoyLog{files: map[string]string{"log/pg.json": log}}
	found, cursor, err := drainDecoyAuthLog(t.Context(), fake, "log/pg.json", DecoyLogCursor{}, map[string]bool{"decoy_admin": true})
	if err != nil || len(found) != 1 || cursor.Offset != int64(len(log)) {
		t.Fatalf("found %d, offset %d, err %v", len(found), cursor.Offset, err)
	}
	if !strings.Contains(fake.sql, "pg_read_binary_file") {
		t.Fatalf("query %q does not use the binary read", fake.sql)
	}
}

// stallingDecoyLog fails every read at its first offset with a server error.
type stallingDecoyLog struct {
	fakeDecoyLog
	failOffset int64
}

type failingRow struct{}

func (failingRow) Scan(...any) error { return &pgconn.PgError{Code: "XX000", Message: "unreadable"} }

func (f *stallingDecoyLog) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if args[1].(int64) == f.failOffset {
		f.reads++
		return failingRow{}
	}
	return f.fakeDecoyLog.QueryRow(ctx, sql, args...)
}

// N0183: a chunk the server keeps refusing at one offset is skipped after a few
// reads instead of holding the cursor forever.
func TestN0183RepeatedServerErrorAtOneOffsetAdvancesTheCursor(t *testing.T) {
	log := decoyRefusalLine("decoy_admin")
	fake := &stallingDecoyLog{fakeDecoyLog: fakeDecoyLog{files: map[string]string{"log/pg.json": log}}}
	roles := map[string]bool{"decoy_admin": true}
	var stalls decoyStallTracker
	cursor := DecoyLogCursor{}
	for i := 0; i < decoyStallLimit-1; i++ {
		_, next, err := drainDecoyAuthLogTracked(t.Context(), fake, "log/pg.json", cursor, roles, &stalls)
		if err == nil || next.Offset != 0 {
			t.Fatalf("read %d: err %v offset %d, want the error and an unmoved cursor", i, err, next.Offset)
		}
	}
	_, next, err := drainDecoyAuthLogTracked(t.Context(), fake, "log/pg.json", cursor, roles, &stalls)
	if err != nil || next.Offset == 0 {
		t.Fatalf("after %d failures: err %v offset %d, want the chunk skipped", decoyStallLimit, err, next.Offset)
	}
}

// C0489: a reused, truncated log file name (offset past its end) is read from the
// start instead of leaving the cursor stuck beyond the data.
func TestC0489OffsetPastEndOfReusedFileResetsToStart(t *testing.T) {
	fresh := decoyRefusalLine("decoy_admin")
	fake := &fakeDecoyLog{files: map[string]string{"log/pg.json": fresh}}
	found, cursor, err := drainDecoyAuthLog(t.Context(), fake, "log/pg.json",
		DecoyLogCursor{File: "log/pg.json", Offset: int64(len(fresh)) + 5000}, map[string]bool{"decoy_admin": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || cursor.Offset != int64(len(fresh)) {
		t.Fatalf("found %d, cursor %+v; want the refusal and the file's end", len(found), cursor)
	}
	// At exactly the end nothing is replayed.
	found, cursor, err = drainDecoyAuthLog(t.Context(), fake, "log/pg.json", cursor, map[string]bool{"decoy_admin": true})
	if err != nil || len(found) != 0 || cursor.Offset != int64(len(fresh)) {
		t.Fatalf("at end: found %d, cursor %+v, err %v", len(found), cursor, err)
	}
}

// C0489: a call that stops short of the log's end marks the cursor Behind; one
// that reaches the end clears it.
func TestC0489CursorSaysWhenTheReaderIsBehind(t *testing.T) {
	line := `{"user":"x","message":"` + strings.Repeat("y", 1000) + `"}` + "\n"
	big := strings.Repeat(line, (decoyAuthLogMaxChunks+4)*decoyAuthLogChunk/len(line))
	fake := &fakeDecoyLog{files: map[string]string{"log/pg.json": big}}
	_, cursor, err := drainDecoyAuthLog(t.Context(), fake, "log/pg.json", DecoyLogCursor{}, map[string]bool{"decoy_admin": true})
	if err != nil || !cursor.Behind {
		t.Fatalf("cursor %+v err %v; want Behind after the chunk budget", cursor, err)
	}
	for i := 0; i < 10 && cursor.Behind; i++ {
		_, cursor, err = drainDecoyAuthLog(t.Context(), fake, "log/pg.json", cursor, map[string]bool{"decoy_admin": true})
		if err != nil {
			t.Fatal(err)
		}
	}
	if cursor.Behind {
		t.Fatalf("cursor %+v still Behind after reading to the end", cursor)
	}
}
