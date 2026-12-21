// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A datastore that cannot be reached, or is restarting, is told apart from a
// refused or unknown credential, and a lock timeout is retryable like a busy
// pool, so handlers answer 503 instead of 401 or 500.
func TestIsUnavailableAndIsBusyClassifyDatastoreFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := pgx.Connect(ctx, "postgres://nobody@127.0.0.1:1/none?connect_timeout=2&sslmode=disable")
	if err == nil {
		t.Fatal("a connection to a closed port succeeded")
	}
	if !IsUnavailable(err) || !IsUnavailable(fmt.Errorf("lookup api token: %w", err)) {
		t.Fatalf("a refused connection is not unavailable: %v", err)
	}
	for _, code := range []string{"08006", "08001", "57P01", "57P02", "57P03", "53300"} {
		if !IsUnavailable(&pgconn.PgError{Code: code}) {
			t.Errorf("SQLSTATE %s is not unavailable", code)
		}
	}
	for _, err := range []error{&pgconn.PgError{Code: "23505"}, &pgconn.PgError{Code: "42501"}, errors.New("api: unknown api token"), pgx.ErrNoRows} {
		if IsUnavailable(err) {
			t.Errorf("%v reads as an unavailable datastore", err)
		}
	}
	if !IsBusy(&pgconn.PgError{Code: "55P03"}) || !IsBusy(&pgconn.PgError{Code: "57014"}) || IsBusy(&pgconn.PgError{Code: "40001"}) {
		t.Fatal("lock and statement timeouts must be busy; a serialization failure is not")
	}
}
