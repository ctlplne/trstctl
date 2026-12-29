// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// A certificate request makes a dozen small reads, one after the other, in code that knows
// nothing of each other. Each is a transaction of its own (tenantQuery), and the begin, the
// tenant and the commit around it cost more than the row. A flow that knows its reads names
// them (WithUpcomingReads); the first one that is made then brings the others along, and
// they are answered without another round trip. The functions that read stay as they are.
//
// An answer is what the read would have found when the first of them was made. It is given
// only while the flow has written nothing since, for a second at most, and never under a
// key-state admission, whose reads carry a proof of their own.

// upcomingReadsReuse is how long an answer is given.
const upcomingReadsReuse = time.Second

// TenantRead is one SELECT of a tenant, exactly as the function that makes it sends it.
type TenantRead struct {
	sql  string
	args []any
	uses int
}

// Times says that the flow makes the read n times.
func (r TenantRead) Times(n int) TenantRead {
	r.uses = n
	return r
}

type upcomingReadsKey struct{}

type upcomingReads struct {
	store    *Store
	tenantID string
	parent   *upcomingReads

	mu     sync.Mutex
	reads  []*upcomingRead
	readAt time.Time
	failed bool
}

type upcomingRead struct {
	TenantRead
	answer *bufferedRows
}

// WithUpcomingReads returns the context of a flow that is going to make these reads of the
// tenant. A read that is not made costs its rows and nothing else; one that is not named is
// made as always.
func (s *Store) WithUpcomingReads(ctx context.Context, tenantID string, reads ...TenantRead) context.Context {
	if s == nil || len(reads) == 0 {
		return ctx
	}
	parent, _ := ctx.Value(upcomingReadsKey{}).(*upcomingReads)
	upcoming := &upcomingReads{store: s, tenantID: tenantID, parent: parent}
	for _, read := range reads {
		if read.uses == 0 {
			read.uses = 1
		}
		upcoming.reads = append(upcoming.reads, &upcomingRead{TenantRead: read})
	}
	return context.WithValue(ctx, upcomingReadsKey{}, upcoming)
}

func (s *Store) upcomingReads(ctx context.Context, tenantID string) *upcomingReads {
	upcoming, _ := ctx.Value(upcomingReadsKey{}).(*upcomingReads)
	if upcoming == nil || upcoming.store != s || upcoming.tenantID != tenantID {
		return nil
	}
	return upcoming
}

// forgetUpcomingAnswers ends every answer that ctx could still give: its flow is about to
// write, and what it reads afterwards has to show that.
func forgetUpcomingAnswers(ctx context.Context) {
	upcoming, _ := ctx.Value(upcomingReadsKey{}).(*upcomingReads)
	for ; upcoming != nil; upcoming = upcoming.parent {
		upcoming.mu.Lock()
		for _, read := range upcoming.reads {
			read.answer = nil
		}
		upcoming.mu.Unlock()
	}
}

func (u *upcomingReads) find(sql string, args []any) *upcomingRead {
	for _, read := range u.reads {
		if read.uses > 0 && read.sql == sql && reflect.DeepEqual(read.args, args) {
			return read
		}
	}
	return nil
}

// answer returns the rows of a read that is already answered, or nil. along is what to send
// with the read otherwise; the read itself is among them when it was named.
func (u *upcomingReads) answer(sql string, args []any) (rows pgx.Rows, along []*upcomingRead) {
	if u == nil {
		return nil, nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if time.Since(u.readAt) >= upcomingReadsReuse {
		for _, read := range u.reads {
			read.answer = nil
		}
	}
	read := u.find(sql, args)
	if read != nil && read.answer != nil {
		read.uses--
		return read.answer.rows(), nil
	}
	if u.failed {
		return nil, nil
	}
	for _, other := range u.reads {
		if other.uses > 0 && other.answer == nil && other != read {
			along = append(along, other)
		}
	}
	if read != nil {
		read.uses--
		if read.uses > 0 {
			along = append(along, read) // it is made again
		}
	}
	return nil, along
}

// readAlong keeps the answers of the reads that were sent along.
func (u *upcomingReads) readAlong(results pgx.BatchResults, along []*upcomingRead) error {
	answers := make([]*bufferedRows, len(along))
	for i := range along {
		rows, err := results.Query()
		if err != nil {
			return err
		}
		if answers[i], err = bufferRows(rows); err != nil {
			return err
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for i, read := range along {
		read.answer = answers[i]
	}
	u.readAt = time.Now()
	return nil
}

// giveUp makes every further read on its own: one that was sent along failed, and whoever
// makes it has to see why.
func (u *upcomingReads) giveUp() {
	u.mu.Lock()
	u.failed = true
	u.mu.Unlock()
}

// bufferedRows is the whole result of a read, off the wire.
type bufferedRows struct {
	fields []pgconn.FieldDescription
	values [][][]byte
	tag    pgconn.CommandTag
}

func bufferRows(rows pgx.Rows) (*bufferedRows, error) {
	defer rows.Close()
	out := &bufferedRows{fields: append([]pgconn.FieldDescription(nil), rows.FieldDescriptions()...)}
	for rows.Next() {
		raw := rows.RawValues()
		values := make([][]byte, len(raw))
		for i, value := range raw {
			if value != nil {
				values[i] = append([]byte{}, value...)
			}
		}
		out.values = append(out.values, values)
	}
	rows.Close()
	out.tag = rows.CommandTag()
	return out, rows.Err()
}

func (b *bufferedRows) rows() pgx.Rows { return &bufferedCursor{bufferedRows: b, at: -1} }

// bufferedCursor reads bufferedRows as pgx reads the rows of a connection.
type bufferedCursor struct {
	*bufferedRows
	at  int
	err error
}

// scanMaps holds type maps for bufferedCursor: a map is not safe for two users at once.
var scanMaps = sync.Pool{New: func() any { return pgtype.NewMap() }}

func (c *bufferedCursor) Close()                                       { c.at = len(c.values) }
func (c *bufferedCursor) Err() error                                   { return c.err }
func (c *bufferedCursor) CommandTag() pgconn.CommandTag                { return c.tag }
func (c *bufferedCursor) FieldDescriptions() []pgconn.FieldDescription { return c.fields }
func (c *bufferedCursor) Conn() *pgx.Conn                              { return nil }
func (c *bufferedCursor) TypeMap() *pgtype.Map                         { return pgtype.NewMap() }

func (c *bufferedCursor) Next() bool {
	if c.at < len(c.values) {
		c.at++
	}
	return c.at < len(c.values)
}

func (c *bufferedCursor) RawValues() [][]byte {
	if c.at < 0 || c.at >= len(c.values) {
		return nil
	}
	return c.values[c.at]
}

func (c *bufferedCursor) Values() ([]any, error) {
	return nil, errors.New("store: an answer that came along is read with Scan")
}

func (c *bufferedCursor) Scan(dest ...any) error {
	values := c.RawValues()
	if values == nil {
		return c.fail(errors.New("store: Scan without a row"))
	}
	if len(dest) == 1 {
		if row, ok := dest[0].(pgx.RowScanner); ok {
			return c.fail(row.ScanRow(c))
		}
	}
	if len(dest) != len(values) {
		return c.fail(errors.New("store: the number of destinations is not the number of columns"))
	}
	types := scanMaps.Get().(*pgtype.Map)
	defer scanMaps.Put(types)
	for i, target := range dest {
		if err := types.Scan(c.fields[i].DataTypeOID, c.fields[i].Format, values[i], target); err != nil {
			return c.fail(pgx.ScanArgError{ColumnIndex: i, FieldName: c.fields[i].Name, Err: err})
		}
	}
	return nil
}

func (c *bufferedCursor) fail(err error) error {
	if err != nil {
		c.err = err
		c.Close()
	}
	return err
}
