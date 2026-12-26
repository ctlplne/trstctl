// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"fmt"
	"strings"
	"testing"
)

// Unknown column names are compared with the known ones once for a file, and only when they are
// short enough to be a misspelling, however many rows the file has.
func TestUnknownColumnNamesAreComparedOncePerFile(t *testing.T) {
	compared := 0
	defer func(prior func(a, b string) int) { fieldDistance = prior }(fieldDistance)
	fieldDistance = func(a, b string) int {
		compared++
		return editDistance(a, b)
	}
	export := func(names ...string) []byte {
		row := strings.Repeat(",1", len(names))
		return []byte("common_name," + strings.Join(names, ",") + "\n" + strings.Repeat("a"+row+"\n", 3000))
	}
	var short, long []string
	for _, letter := range "abcdefgh" {
		short = append(short, "extra_"+string(letter))
		long = append(long, strings.Repeat("z", 95)+string(letter))
	}
	for name, tc := range map[string]struct {
		names []string
		most  int
	}{
		"short names": {short, len(short) * len(Fields)},
		"long names":  {long, 0},
	} {
		compared = 0
		rows, err := Parse(export(tc.names...), nil)
		if err != nil {
			t.Fatal(err)
		}
		report := Map(rows, nil, now)
		if len(report.Items) != 3000 || len(report.Items[0].Gaps) == 0 || report.Items[0].Gaps[0] != report.Items[2999].Gaps[0] {
			t.Fatalf("%s: every row should carry the same note about the unknown columns", name)
		}
		if compared > tc.most {
			t.Errorf("%s: %d comparisons for 3000 rows, want at most %d", name, compared, tc.most)
		}
	}
}

// The rows of a JSON export can each name other fields. Only the first hundred
// different names of a file are compared with the known columns.
func TestOtherUnknownFieldsInEveryRowAreComparedOnlyForTheFirstNames(t *testing.T) {
	compared := 0
	defer func(prior func(a, b string) int) { fieldDistance = prior }(fieldDistance)
	fieldDistance = func(a, b string) int {
		compared++
		return editDistance(a, b)
	}
	var export strings.Builder
	export.WriteString("[")
	for row := range 3000 {
		if row > 0 {
			export.WriteString(",")
		}
		fmt.Fprintf(&export, `{"common_name":"a","extra_%d_a":1,"extra_%d_b":1}`, row, row)
	}
	export.WriteString("]")
	rows, err := Parse([]byte(export.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	report := Map(rows, nil, now)
	if len(report.Items) != 3000 || len(report.Items[2999].Gaps) == 0 || !strings.Contains(report.Items[2999].Gaps[0], `"extra_2999_a"`) {
		t.Fatal("every row should still name its unknown fields")
	}
	if most := maxComparedColumnNames * len(Fields); compared == 0 || compared > most {
		t.Errorf("%d comparisons for 6000 names, want at most %d", compared, most)
	}
}
