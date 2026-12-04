// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"testing"
	"time"
)

// N0064: a later collection dates a new connection from the previous read, not
// from the start of the whole lookback.
func TestN0064MySQLSignInEarliestNarrowsToPreviousRead(t *testing.T) {
	since := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if got := mysqlSignInEarliest(since, time.Time{}); !got.Equal(since) {
		t.Fatalf("first read earliest %s, want the lookback start", got)
	}
	last := since.Add(50 * time.Minute)
	if got := mysqlSignInEarliest(since, last); !got.Equal(last) {
		t.Fatalf("later read earliest %s, want the previous read %s", got, last)
	}
}

// n0064Driver answers the performance_schema query with one managed
// connection, so ReadSignIns runs without a MySQL server.
type n0064Driver struct{}

func (n0064Driver) Open(string) (driver.Conn, error) { return n0064Conn{}, nil }

type n0064Conn struct{}

func (n0064Conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (n0064Conn) Close() error                        { return nil }
func (n0064Conn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (n0064Conn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (n0064Conn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &n0064Rows{}, nil
}

type n0064Rows struct{ done bool }

func (*n0064Rows) Columns() []string { return []string{"user", "host", "id", "booted"} }
func (*n0064Rows) Close() error      { return nil }
func (r *n0064Rows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, []driver.Value{"app_account", "10.0.0.5:4000", "42", "2026-12-01T00:00:00Z"})
	return nil
}

func init() { sql.Register("n0064fake", n0064Driver{}) }

// N0064: the previous read time comes from the persisted cursor on a fresh
// backend, as after a restart, and the new read time is handed back to be saved.
func TestN0064MySQLSignInUsesPersistedCursorAfterRestart(t *testing.T) {
	db, err := sql.Open("n0064fake", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	newBackend := func() *MySQLBackend {
		b, err := NewMySQLBackend(db, MySQLConfig{Database: "app", Addr: "db.example.test:3306", AccountHost: "%", AllowWildcardAccountHost: true})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	since := time.Now().UTC().Add(-time.Hour)
	previous := time.Now().UTC().Add(-5 * time.Minute)
	cursor := NewSignInCursor(previous)
	got, _, err := newBackend().ReadSignIns(WithSignInCursor(t.Context(), cursor), []string{"app_account"}, since)
	if err != nil || len(got) != 1 {
		t.Fatalf("read = %v, %v", got, err)
	}
	if !got[0].Earliest.Equal(previous) {
		t.Fatalf("earliest %s, want the persisted previous read %s", got[0].Earliest, previous)
	}
	if cursor.Next().IsZero() || !cursor.Next().After(previous) {
		t.Fatalf("next cursor %s was not advanced", cursor.Next())
	}
	// Without a cursor a fresh backend falls back to the whole lookback.
	got, _, err = newBackend().ReadSignIns(t.Context(), []string{"app_account"}, since)
	if err != nil || len(got) != 1 || !got[0].Earliest.Equal(since) {
		t.Fatalf("fresh backend without a cursor: %v, %v", got, err)
	}
}
