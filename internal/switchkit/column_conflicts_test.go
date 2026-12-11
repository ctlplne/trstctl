// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"fmt"
	"strings"
	"testing"
)

func TestImportReportsConflictingOwnershipColumnsWithoutApplyingTheRow(t *testing.T) {
	fp := fingerprintOf(1)
	for _, tc := range []struct{ name, data string }{
		{"csv", "fingerprint_sha256,owner_email,Certificate Owner\n" + fp + ",ops@example.test,billing@example.test\n"},
		{"json aliases", fmt.Sprintf(`[{"fingerprint_sha256":%q,"owner_email":"ops@example.test","Certificate Owner":"billing@example.test"}]`, fp)},
		{"json repeated field", fmt.Sprintf(`[{"fingerprint_sha256":%q,"owner_email":"ops@example.test","owner_email":"billing@example.test"}]`, fp)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := Parse([]byte(tc.data), map[string]string{"Certificate Owner": "owner_email"})
			if err != nil {
				t.Fatal(err)
			}
			report := Map(rows, nil, now)
			got := report.Items[0]
			if got.Outcome != OutcomeUnparseable || !strings.Contains(got.Reason, "owner_email") || got.OwnerEmail != "" || len(report.Owners) != 0 {
				t.Fatalf("ambiguous owner: outcome=%s reason=%q owners=%d", got.Outcome, got.Reason, len(report.Owners))
			}
		})
	}
}

func TestImportKeepsRowsWithUnsupportedValueShapesOutOfInventory(t *testing.T) {
	fp := fingerprintOf(1)
	for _, tc := range []struct{ data, reason string }{
		{"fingerprint_sha256,owner_email\n" + fp + ",one@example.test,extra\n", "more columns"},
		{fmt.Sprintf(`[{"fingerprint_sha256":%q,"owner_email":{"address":"one@example.test"}}]`, fp), "owner_email"},
		{fmt.Sprintf(`[{"fingerprint_sha256":%q,"sans":["first.example.test",{"dns":"second.example.test"}]}]`, fp), "sans"},
	} {
		rows, err := Parse([]byte(tc.data), nil)
		if err != nil {
			t.Fatal(err)
		}
		got := Map(rows, nil, now).Items[0]
		if got.Outcome != OutcomeUnparseable || !strings.Contains(got.Reason, tc.reason) || got.Fingerprint != "" {
			t.Fatalf("outcome %q, reason %q, fingerprint %q", got.Outcome, got.Reason, got.Fingerprint)
		}
	}
}

func TestImportPreservesExactJSONIntegerSerial(t *testing.T) {
	const serial = "9007199254740993"
	export := fmt.Sprintf(`[{"fingerprint_sha256":%q,"serial":%s,"owner_email":null,"renewal_window_days":3e1}]`, fingerprintOf(1), serial)
	rows, err := Parse([]byte(export), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := Map(rows, nil, now).Items[0]
	if got.Serial != serial {
		t.Fatalf("imported serial %q, want %q", got.Serial, serial)
	}
	if got.RenewalDays != 30 {
		t.Fatalf("imported renewal window %d, want 30 days", got.RenewalDays)
	}
}

func TestUnmappedExportColumnsAreVisibleWithoutTheirValues(t *testing.T) {
	for _, data := range []string{
		"fingerprint_sha256,Approval team,Deployment route,Empty\n" + fingerprintOf(1) + ",private-example-value,internal-target-id,\n",
		fmt.Sprintf(`[{"fingerprint_sha256":%q,"Approval team":{"name":"private-example-value"},"Deployment route":"internal-target-id","Empty":null}]`, fingerprintOf(1)),
	} {
		rows, err := Parse([]byte(data), nil)
		if err != nil {
			t.Fatal(err)
		}
		report := Map(rows, nil, now)
		item := report.Items[0]
		if item.Outcome != OutcomeMappedWithGaps || item.UnmappedCount != 2 || strings.Join(item.UnmappedColumns, ",") != "Approval team,Deployment route" {
			t.Fatalf("unmapped preview = %+v", item)
		}
		if strings.Contains(fmt.Sprint(item), "private-example-value") || strings.Contains(fmt.Sprint(item), "internal-target-id") || report.GapCounts["export fields have no destination in the column map"] != 1 {
			t.Fatal("unsupported values retained or missing row warning")
		}
	}
}

func TestEquivalentMappingsDoNotDiscardRepeatedValues(t *testing.T) {
	const owner = "team@example.test"
	data := "fingerprint_sha256,owner_email,Owner\n" + fingerprintOf(1) + "," + owner + "," + owner + "\n" + fingerprintOf(2) + "," + owner + ",\n"
	rows, err := Parse([]byte(data), map[string]string{"Owner": "owner_email"})
	if err != nil {
		t.Fatal(err)
	}
	report := Map(rows, nil, now)
	if len(report.Owners) != 1 || report.Owners[0].Email != owner || report.Owners[0].Rows != 2 {
		t.Fatal("equivalent owner columns failed to reconcile")
	}
}
