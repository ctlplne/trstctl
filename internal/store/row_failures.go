// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/tenancy"
)

const (
	// rowFailuresNamed bounds how many rows one report names.
	rowFailuresNamed = 20
	// rowFailuresBusy is how many rows may run into the database's time limits before the
	// sweep takes the database, and not the rows, for the cause.
	rowFailuresBusy = 3
)

// RowFailures collects what went wrong with single rows while a sweep goes on to the next
// one. A sweep that ends at its first bad row leaves every row behind it undone, at every
// pass: for renewals and expiry warnings that is an outage of its own.
type RowFailures struct {
	named []error
	more  int
	busy  int
}

// Keep records err against one row and returns nil, so that the next row is tried. It
// returns an error when the sweep must end, because the cause concerns every row: the caller
// stopped it, the tenant is not in service, or the database is away.
func (f *RowFailures) Keep(ctx context.Context, row string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, tenancy.ErrServiceUnavailable) {
		return err
	}
	if len(f.named) < rowFailuresNamed {
		f.named = append(f.named, fmt.Errorf("%s: %w", row, err))
	} else {
		f.more++
	}
	if IsBusy(err) {
		f.busy++
	}
	if ctx.Err() != nil || IsUnavailable(err) || f.busy >= rowFailuresBusy {
		return f.Err()
	}
	return nil
}

// Err is nil when no row failed.
func (f *RowFailures) Err() error {
	if f.more == 0 {
		return errors.Join(f.named...)
	}
	return errors.Join(append(f.named[:len(f.named):len(f.named)], fmt.Errorf("and %d more", f.more))...)
}
