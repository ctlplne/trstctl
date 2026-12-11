// SPDX-License-Identifier: BUSL-1.1
package switchkit

import (
	"strings"
	"testing"
	"time"
)

func TestInventoryOnlySurvivesDuplicateRowsAndInvalidMetadata(t *testing.T) {
	const fp = "aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd"
	for _, input := range []string{
		`[{"fingerprint_sha256":"FP"},{"fingerprint_sha256":"FP","inventory_only":true}]`,
		`[{"fingerprint_sha256":"FP","inventory_only":true,"inventory_only":false},{"fingerprint_sha256":"FP"}]`,
		`[{"fingerprint_sha256":"FP"},{"cutover_approval_required":"unknown","inventory_only":{"vendor":true},"fingerprint_sha256":"FP"}]`,
	} {
		rows, err := Parse([]byte(strings.ReplaceAll(input, "FP", fp)), nil)
		if err != nil {
			t.Fatal(err)
		}
		report := Map(rows, nil, time.Now())
		if r := report.Items[0]; r.Outcome != OutcomeMappedWithGaps || r.SourceRoute == nil || !r.SourceRoute.InventoryOnly {
			t.Fatal("a duplicate removed the watch-only transfer restriction")
		}
	}
}
