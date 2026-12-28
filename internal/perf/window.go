// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// WindowContext is what surrounded one measured window. It is recorded for the reader of a
// failed gate, who has to tell a slow server from a slow machine; no threshold reads it.
type WindowContext struct {
	Host        *HostPressure   `json:"host,omitempty"`
	DatabaseLog *DatabaseLogUse `json:"database_log,omitempty"`
	Slowest     []SlowRequest   `json:"slowest,omitempty"`
}

// SlowRequest says when in the window a request began and how long it took. Slow requests that
// follow each other are one pause; scattered ones are the server's own work.
type SlowRequest struct {
	AfterMS float64 `json:"after_ms"`
	TookMS  float64 `json:"took_ms"`
}

const slowestKept = 5

// slowestRequests keeps the slowest requests, in the order in which they ran.
func slowestRequests(all []SlowRequest) []SlowRequest {
	kept := slices.Clone(all)
	slices.SortFunc(kept, func(a, b SlowRequest) int { return compareMS(b.TookMS, a.TookMS) })
	kept = kept[:min(len(kept), slowestKept)]
	slices.SortFunc(kept, func(a, b SlowRequest) int { return compareMS(a.AfterMS, b.AfterMS) })
	return kept
}

func compareMS(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// DatabaseLogUse is what PostgreSQL wrote to its write-ahead log during a window. A young
// database has no used file of it to take again, so it fills and syncs each new one while
// every commit waits.
type DatabaseLogUse struct {
	Bytes       int64  `json:"bytes"`
	FilesBegun  int64  `json:"files_begun"`
	Checkpoints int64  `json:"checkpoints"`
	Error       string `json:"error,omitempty"`
}

type databaseLogPosition struct {
	written, fileSize, checkpoints int64
	err                            error
}

func (from databaseLogPosition) to(until databaseLogPosition) *DatabaseLogUse {
	for _, position := range []databaseLogPosition{from, until} {
		if position.err != nil {
			return &DatabaseLogUse{Error: position.err.Error()}
		}
	}
	return &DatabaseLogUse{Bytes: until.written - from.written, FilesBegun: until.written/until.fileSize - from.written/from.fileSize,
		Checkpoints: until.checkpoints - from.checkpoints}
}

const databaseLogQuery = `SELECT (pg_current_wal_insert_lsn() - '0/0'::pg_lsn)::bigint, pg_size_bytes(current_setting('wal_segment_size')),
	(SELECT checkpoints_timed + checkpoints_req FROM pg_stat_bgwriter)`

// databaseLog reads the position over a connection of its own, between the windows.
type databaseLog struct {
	conn *pgx.Conn
	err  error
}

func openDatabaseLog(ctx context.Context, base *pgx.ConnConfig) *databaseLog {
	cfg := base.Copy()
	cfg.Tracer = nil
	conn, err := pgx.ConnectConfig(ctx, cfg)
	return &databaseLog{conn: conn, err: err}
}

func (l *databaseLog) position(ctx context.Context) databaseLogPosition {
	if l.err != nil {
		return databaseLogPosition{err: l.err}
	}
	var out databaseLogPosition
	out.err = l.conn.QueryRow(ctx, databaseLogQuery).Scan(&out.written, &out.fileSize, &out.checkpoints)
	return out
}

func (l *databaseLog) close(ctx context.Context) {
	if l.conn != nil {
		_ = l.conn.Close(context.WithoutCancel(ctx))
	}
}
