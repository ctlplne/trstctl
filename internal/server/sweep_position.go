// SPDX-License-Identifier: BUSL-1.1

package server

// A sweep reads a bounded page, oldest first. Some rows of it can never be finished
// (nothing to say yet, or a failure that repeats), so a sweep that always began at the
// oldest would not reach the rows behind them. Each goes on after the last row that it
// read, and begins again once it reaches the end. The position is in memory: a restart
// begins at the oldest again, which only repeats work that is idempotent.

// sweepPage reads the next page of the named sweep of one tenant.
func sweepPage[Row, Position any](s *Server, sweep, tenant string, limit int,
	list func(after *Position) ([]Row, error), positionOf func(Row) Position,
) ([]Row, error) {
	key := sweep + "\x00" + tenant
	var after *Position
	if held, ok := s.sweepPositions.Load(key); ok {
		position := held.(Position)
		after = &position
	}
	rows, err := list(after)
	if err == nil && len(rows) == 0 && after != nil {
		rows, err = list(nil)
	}
	if err != nil {
		return nil, err
	}
	if len(rows) < limit {
		s.sweepPositions.Delete(key)
		return rows, nil
	}
	s.sweepPositions.Store(key, positionOf(rows[len(rows)-1]))
	return rows, nil
}
