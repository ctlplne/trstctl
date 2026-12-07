// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// The datastore's own refusals of a value the caller supplied. A handler that
// passes an identifier or reference straight into a query can meet them; they
// are the caller's mistake, and they must never reach the client as the
// datastore's words (constraint names, SQLSTATE, the column), so each is
// answered with a fixed sentence here, once, for every route.
const (
	sqlStateInvalidTextRepresentation = "22P02" // a value that is not valid for its column type, such as a non-UUID id
	sqlStateForeignKeyViolation       = "23503" // the row is referenced by, or references, another row
)

func pgErrorCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// invalidInputDetail answers a 22P02. PostgreSQL's message names the type the
// value failed to parse as; only that type is read, never the value.
func invalidInputDetail(err error) (string, bool) {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != sqlStateInvalidTextRepresentation {
		return "", false
	}
	if strings.HasPrefix(pgErr.Message, "invalid input syntax for type uuid") {
		return "an identifier in the request is not a valid UUID", true
	}
	return "a value in the request is not in the expected format", true
}

// isForeignKeyViolation reports a 23503 that reached a handler unclassified:
// a change blocked by, or dependent on, another record.
func isForeignKeyViolation(err error) bool {
	return pgErrorCode(err) == sqlStateForeignKeyViolation
}

func invalidInputMatches(err error) bool {
	_, ok := invalidInputDetail(err)
	return ok
}
