// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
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
