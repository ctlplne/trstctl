// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The backup is taken before an upgrade as often as after one, so the program
// reads databases of older releases too. It records the schema version that it
// read, so that whoever restores the set knows which release it came from.

// LastPlainStreamSchema is the schema version of the last release that reads
// only a set whose event history and database rows are not encrypted and whose
// manifest has no cut time (0.7.5). A database at or below it is backed up in
// that form, so that the release which runs on it can restore the set.
const LastPlainStreamSchema = 624

// stateTablesAddedIn names the tables of the independent PostgreSQL state that
// an older database does not have yet, with the migration that creates each. A
// set from such a database leaves them out, and a restore accepts that.
var stateTablesAddedIn = map[string]int64{
	"own_ca_certificates":      640,
	"projection_held_erasures": 686,
}

// extensionStateTables are the state tables that an extension migrates itself.
var extensionStateTables []string

// RegisterStateTables adds an extension's tables to the independent PostgreSQL
// state: a set carries them from a database that has them. It is called from an
// init.
func RegisterStateTables(tables ...string) {
	for _, table := range tables {
		extensionStateTables = append(extensionStateTables, table)
		stateTablesAddedIn[table] = extensionMigrations
	}
}

// extensionMigrations marks a table that no Core schema version brings.
const extensionMigrations = 1<<63 - 1

// databaseSchemaArtifact is a manifest entry that captures no file. It carries
// the schema version in a form that every release of the manifest reader
// accepts, because a new manifest field would make 0.7.5 refuse the whole set.
const databaseSchemaArtifact = "database-schema"

// DatabaseSchemaArtifact records the schema version of the database that a set
// was read from.
func DatabaseSchemaArtifact(version int64) Artifact {
	return Artifact{Name: databaseSchemaArtifact, Role: databaseSchemaArtifact, SourcePath: strconv.FormatInt(version, 10), Exists: true}
}

// DatabaseSchema is the schema version a set was read from, or zero for a set
// made before manifests recorded it.
func (m FullManifest) DatabaseSchema() int64 {
	for _, a := range m.Artifacts {
		if a.Name == databaseSchemaArtifact {
			version, err := strconv.ParseInt(a.SourcePath, 10, 64)
			if err != nil {
				return 0
			}
			return version
		}
	}
	return 0
}

// presentStateTables is the state tables that this database has. A table that
// an older schema cannot have yet is left out; any other missing table fails the
// export when it is read.
func presentStateTables(ctx context.Context, tx pgx.Tx) ([]string, error) {
	var out []string
	for _, table := range postgresStateTables() {
		if _, later := stateTablesAddedIn[table]; later {
			var present bool
			//trstctl:system-query — cross-tenant by design: reads only whether PostgreSQL's catalog holds the table, never a row.
			if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&present); err != nil {
				return nil, fmt.Errorf("backup: look for table %s: %w", table, err)
			}
			if !present {
				continue
			}
		}
		out = append(out, table)
	}
	return out, nil
}

// restoredColumns is the column list that an import writes: the columns of the
// table that the rows carry. A column added after the backup was taken keeps its
// default instead of receiving NULL, which a NOT NULL column refuses.
func restoredColumns(ctx context.Context, tx pgx.Tx, table string, rows []json.RawMessage) (string, error) {
	carried := map[string]bool{}
	for index, raw := range rows {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return "", fmt.Errorf("backup: read %s row %d: %w", table, index+1, err)
		}
		for name := range fields {
			carried[name] = true
		}
	}
	//trstctl:system-query — cross-tenant by design: reads only the column names of one classified table from PostgreSQL's catalog, never a row.
	found, err := tx.Query(ctx, `SELECT attname::text FROM pg_attribute
		WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped ORDER BY attnum`, table)
	if err != nil {
		return "", fmt.Errorf("backup: read the columns of %s: %w", table, err)
	}
	defer found.Close()
	var columns []string
	for found.Next() {
		var name string
		if err := found.Scan(&name); err != nil {
			return "", fmt.Errorf("backup: read the columns of %s: %w", table, err)
		}
		if carried[name] {
			columns = append(columns, pgx.Identifier{name}.Sanitize())
		}
	}
	if err := found.Err(); err != nil {
		return "", fmt.Errorf("backup: read the columns of %s: %w", table, err)
	}
	if len(columns) == 0 {
		return "", fmt.Errorf("backup: no column of %s is named by its rows", table)
	}
	return strings.Join(columns, ", "), nil
}
