// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// A column whose name says that it holds a person, their mail address or display name, or free
// text about one, must be in the
// registry of the erasure (internal/store/privacy_person_columns.go), be named by the privacy
// catalog or by the store's other erasure code, or be a reviewed exception with its reason. A new
// column of that kind fails here until it is in one of them.
var personColumnName = regexp.MustCompile(`(_by|^subject|_subject|reason|(^|_)actor|^requester|^approver|email|display_name|user_name)$`)

// catalogColumns reads the "table.column/column; table.column" locations of the privacy catalog
// into the set "table.column".
func catalogColumns() map[string]bool {
	named := map[string]bool{}
	for _, entry := range privacy.Catalog() {
		table := ""
		for _, token := range strings.FieldsFunc(strings.NewReplacer(";", " ", ",", " ", " / ", " ").Replace(entry.Location), func(r rune) bool { return r == ' ' || r == '/' }) {
			if tableName, column, ok := strings.Cut(token, "."); ok {
				table, token = tableName, column
			}
			named[table+"."+strings.Trim(token, "`")] = true
		}
	}
	return named
}

// erasureSources is the text of the files of the store that erase or count personal data.
func erasureSources(t *testing.T) string {
	t.Helper()
	var text strings.Builder
	for _, pattern := range []string{"privacy*.go", "*_privacy.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") || file == "privacy_person_columns.go" {
				continue
			}
			data, err := os.ReadFile(file) // #nosec G304 -- the store's own source files, found by a fixed pattern (CWE-22)
			if err != nil {
				t.Fatal(err)
			}
			text.Write(data)
		}
	}
	return text.String()
}

func TestPersonColumnsAreErasedOrReviewed(t *testing.T) {
	s := newStore(t)
	rows, err := s.SystemPool().Query(t.Context(), `
		SELECT c.table_name, c.column_name
		  FROM information_schema.columns c
		  JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		 WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
		 ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	named, source := catalogColumns(), erasureSources(t)
	word := func(name string) bool {
		return regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(source)
	}
	var unhandled []string
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		key := table + "." + column
		if !personColumnName.MatchString(column) || store.PrivacyReviewedColumns()[key] != "" || store.PrivacyPersonColumns()[key] != "" {
			continue
		}
		if named[key] || word(table) && word(column) {
			continue
		}
		unhandled = append(unhandled, key)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(unhandled)
	if len(unhandled) > 0 {
		t.Errorf("%d columns look like a person or free text about one and are erased by nothing: add each to the registry in internal/store/privacy_person_columns.go, or review it with its reason:\n%s",
			len(unhandled), strings.Join(unhandled, "\n"))
	}
	for key := range store.PrivacyReviewedColumns() {
		if named[key] {
			t.Errorf("%s is in the privacy catalog: take it off the reviewed list", key)
		}
	}
}
