//go:build !trstctl_core

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// Somebody decided, for every text and JSON column of every table and every text field of every
// event, what an erasure of a person does with it. A new one fails here until it is decided:
//
//   - a column in the registry of the erasure (internal/store/privacy_person_columns.go), in the
//     privacy catalog or in the store's erasure code is rewritten;
//   - a column in the reviewed list is kept, with its reason;
//   - any other column is listed in testdata/columns_without_a_person.txt, which says that it
//     never holds a person;
//   - an event field is listed in testdata/event_fields.txt with what its rule does: identity_exact,
//     subject_token, free_text_clear and json_identity_values rewrite it, opaque_exact keeps
//     it unread, and "none" says that it never holds a person.
//
// Run with TRSTCTL_UPDATE_PERSON_DECISIONS=1 after deciding, and read the difference.
func TestEveryColumnAndEventFieldHasAnErasureDecision(t *testing.T) {
	ctx := context.Background()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().Version(embeddedpostgres.V16).
		Port(uint32(port)).RuntimePath(dir + "/rt").DataPath(dir + "/data").BinariesPath(dir + "/bin"). // #nosec G115 -- a TCP port fits (CWE-190)
		Logger(io.Discard).StartTimeout(90 * time.Second))
	if err := pg.Start(); err != nil {
		t.Fatalf("start PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = pg.Stop() })
	st, err := store.Open(ctx, "postgres://postgres:postgres@127.0.0.1:"+strconv.Itoa(port)+"/postgres")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	for _, migrations := range extraMigrationSources() {
		st.WithExtraMigrations(migrations)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	// Every family and edition attaches as the program does it, with its events and columns.
	deps := &server.Deps{Store: st, Log: log}
	if err := attachAll(ctx, &config.Config{}, nil, commercialLicense(t, license.TierProvider), deps); err != nil {
		t.Fatal(err)
	}
	// An extension can name an existing column but register its type
	// incorrectly. Execute the erasure queries on the installed schema too.
	t.Run("registry SQL", func(t *testing.T) {
		const tenantID = "4c2d2437-6001-4d37-8ee9-b543d2fcd597"
		orch := orchestrator.NewOrchestrator(log, st, nil)
		if err := orch.RegisterTenant(ctx, tenantID, "registry check", "registry-check"); err != nil {
			t.Fatal(err)
		}
		if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return st.CheckPrivacyPersonColumnsTx(ctx, tx, tenantID)
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("columns", func(t *testing.T) { checkColumnDecisions(t, st) })
	t.Run("event fields", checkEventFieldDecisions)
}

func checkColumnDecisions(t *testing.T, st *store.Store) {
	rows, err := st.SystemPool().Query(t.Context(), `
		SELECT c.table_name, c.column_name
		  FROM information_schema.columns c
		  JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		 WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
		   AND c.data_type IN ('text', 'character varying', 'character', 'json', 'jsonb', 'ARRAY', 'USER-DEFINED')
		 ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	decided := rewrittenColumns(t)
	var without []string
	seen := map[string]bool{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		key := table + "." + column
		seen[key] = true
		if !decided(table, column) {
			without = append(without, key)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for key, reason := range store.PrivacyReviewedColumns() {
		if reason == "" {
			t.Errorf("%s is kept without a reason", key)
		}
	}
	compareDecisions(t, filepath.Join("testdata", "columns_without_a_person.txt"), without)
}

// rewrittenColumns says which columns the erasure rewrites or keeps with a reason.
func rewrittenColumns(t *testing.T) func(table, column string) bool {
	named := map[string]bool{}
	for _, entry := range privacy.Catalog() {
		table := ""
		for _, token := range strings.FieldsFunc(entry.Location, func(r rune) bool { return strings.ContainsRune(" ;,/", r) }) {
			if tableName, column, ok := strings.Cut(token, "."); ok {
				table, token = tableName, column
			}
			named[table+"."+strings.Trim(token, "`")] = true
		}
	}
	var source strings.Builder
	files, err := filepath.Glob(filepath.Join("..", "..", "internal", "store", "*privacy*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || strings.HasSuffix(file, "privacy_person_columns.go") {
			continue
		}
		data, err := os.ReadFile(file) // #nosec G304 -- the repository's own source files (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		source.Write(data)
	}
	text := source.String()
	updates := func(table, column string) bool {
		// A statement of the erasure code that writes this column of this table.
		statement := regexp.MustCompile(`(?s)UPDATE\s+` + regexp.QuoteMeta(table) + `\b[^` + "`" + `]*?\b` + regexp.QuoteMeta(column) + `\s*=`)
		return statement.MatchString(text)
	}
	return func(table, column string) bool {
		key := table + "." + column
		return store.PrivacyPersonColumns()[key] != "" || store.PrivacyReviewedColumns()[key] != "" || named[key] || updates(table, column)
	}
}

func checkEventFieldDecisions(t *testing.T) {
	lines := map[string]map[string]bool{}
	for _, field := range events.PrivacyPayloadFields() {
		if !field.Text {
			continue
		}
		mode := string(field.Mode)
		if mode == "" {
			mode = "none"
		}
		key := fmt.Sprintf("%s v%d", field.EventType, field.SchemaVersion)
		if lines[key] == nil {
			lines[key] = map[string]bool{}
		}
		lines[key][field.Path+"="+mode] = true
	}
	var out []string
	for key, fields := range lines {
		sorted := make([]string, 0, len(fields))
		for field := range fields {
			sorted = append(sorted, field)
		}
		sort.Strings(sorted)
		out = append(out, key+": "+strings.Join(sorted, " "))
	}
	compareDecisions(t, filepath.Join("testdata", "event_fields.txt"), out)
}

// compareDecisions checks that the recorded decisions are exactly the ones the code has.
func compareDecisions(t *testing.T, path string, current []string) {
	t.Helper()
	sort.Strings(current)
	if os.Getenv("TRSTCTL_UPDATE_PERSON_DECISIONS") == "1" {
		if err := os.WriteFile(path, []byte(strings.Join(current, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the test's own recorded decisions (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	recorded := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, line := range current {
		if !slices.Contains(recorded, line) {
			t.Errorf("not decided: %s", line)
		}
	}
	for _, line := range recorded {
		if !slices.Contains(current, line) {
			t.Errorf("decided, but no longer there: %s", line)
		}
	}
}
