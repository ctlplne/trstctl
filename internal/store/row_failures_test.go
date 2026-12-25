// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/tenancy"
)

func TestRowFailuresGoOnUntilTheCauseConcernsEveryRow(t *testing.T) {
	odd := errors.New("this row is odd")
	var f RowFailures
	if f.Err() != nil {
		t.Fatal("no failure, and yet an error")
	}
	for i := range 25 {
		if stop := f.Keep(t.Context(), fmt.Sprintf("row %d", i), odd); stop != nil {
			t.Fatalf("one odd row ended the sweep: %v", stop)
		}
	}
	err := f.Err()
	if !errors.Is(err, odd) || !strings.Contains(err.Error(), "row 0: this row is odd") || !strings.Contains(err.Error(), "and 5 more") ||
		strings.Contains(err.Error(), "row 20") {
		t.Fatalf("report = %v", err)
	}

	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	for name, tc := range map[string]struct {
		ctx context.Context
		err error
	}{
		"the caller stopped":          {stopped, odd},
		"the tenant left service":     {t.Context(), fmt.Errorf("renew: %w", tenancy.ErrServiceUnavailable)},
		"the database is going down":  {t.Context(), &pgconn.PgError{Code: "57P01"}},
		"too many connections in use": {t.Context(), &pgconn.PgError{Code: "53300"}},
	} {
		var f RowFailures
		if stop := f.Keep(tc.ctx, "row", tc.err); !errors.Is(stop, tc.err) {
			t.Errorf("%s: the sweep went on: %v", name, stop)
		}
	}

	var slow RowFailures
	for i := range 3 {
		stop := slow.Keep(t.Context(), fmt.Sprintf("row %d", i), &pgconn.PgError{Code: "57014"})
		if (stop != nil) != (i == 2) {
			t.Errorf("row %d ran into the time limit: stop=%v", i, stop)
		}
	}
}
