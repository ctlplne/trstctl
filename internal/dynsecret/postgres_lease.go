// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"errors"
	"time"
)

// PostgreSQL stores timestamptz at microsecond precision. Retain all six
// digits so workers can compare the prior grant exactly on retries.
func postgresLeaseDeadline(at time.Time) string {
	return at.UTC().Format("2006-01-02 15:04:05.000000Z07:00")
}

// RenewLeaseDeadline moves only the password deadline of the named lease.
// A retry after a lost commit reply accepts the exact requested deadline.
// A different deadline requires reconciliation, including on an older role
// created before the server distinguished the ceiling from the grant.
func (b *PostgresBackend) RenewLeaseDeadline(ctx context.Context, req GenerateRequest, ref string, previous, until time.Time) error {
	if req.Static || req.Role == DecoyRole || req.LeaseID == "" || req.TenantEpoch == "" ||
		previous.IsZero() || !until.After(previous) || !until.Equal(until.Truncate(time.Microsecond)) {
		return errors.New("dynsecret postgres: invalid renewal request")
	}
	if _, err := b.access.leaseAccess("postgres", req.Role); err != nil {
		return err
	}
	name, err := scopedNameForRequest(b.usernamePrefix, req, 63, "_")
	if err != nil || name != ref {
		return errors.New("dynsecret postgres: lease role does not match the existing grant")
	}
	conn, err := connectPostgresAdmin(ctx, b.dsn.Bytes(), b.transport)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return errors.New("dynsecret postgres: cannot begin renewal")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	read := func() (time.Time, error) {
		var expiry time.Time
		err := tx.QueryRow(ctx, `SELECT rolvaliduntil FROM pg_catalog.pg_roles
			WHERE rolname=$1 AND rolcanlogin AND rolvaliduntil > clock_timestamp()`, name).Scan(&expiry)
		if err != nil {
			return time.Time{}, errors.New("dynsecret postgres: cannot confirm a live lease role")
		}
		return expiry, nil
	}
	current, err := read()
	if err != nil {
		return err
	}
	if current.Equal(until) {
		return nil
	}
	if !current.Equal(previous) || !time.Now().Before(previous) {
		return errors.New("dynsecret postgres: prior password deadline changed or elapsed")
	}
	// VALID UNTIL is a utility statement. Its only inputs are the checked
	// lease name and the UTC timestamp, both quoted for their SQL positions.
	if _, err := tx.Exec(ctx, "ALTER ROLE "+pgQuoteIdent(name)+" VALID UNTIL "+pgQuoteLiteral(postgresLeaseDeadline(until))); err != nil {
		return errors.New("dynsecret postgres: could not update lease deadline")
	}
	if actual, err := read(); err != nil || !actual.Equal(until) || !time.Now().Before(previous) {
		return errors.New("dynsecret postgres: cannot verify renewal before expiry")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("dynsecret postgres: renewal commit is unconfirmed")
	}
	return nil
}
