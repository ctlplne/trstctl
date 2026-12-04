// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ownership"
)

// TestC0339OwnershipImportRowsAreCapped proves one import cannot append an
// unbounded number of permanent events.
func TestC0339OwnershipImportRowsAreCapped(t *testing.T) {
	records := make([]ownership.Record, maxOwnershipImportRows+1)
	for i := range records {
		records[i] = ownership.Record{OwnerName: "nobody", SourceRef: "row"}
	}
	if _, planned, err := planOwnershipImport(records, nil, time.Now()); err == nil || len(planned) != 0 {
		t.Fatalf("an import of %d rows was planned (err=%v)", len(records), err)
	}
	if _, _, err := planOwnershipImport(records[:maxOwnershipImportRows], nil, time.Now()); err != nil {
		t.Fatalf("an import at the cap was refused: %v", err)
	}
}

// TestC0339OwnershipImportListsBoundedConflicts: a response lists at most the
// cap and says how many it left out.
func TestC0339OwnershipImportListsBoundedConflicts(t *testing.T) {
	records := make([]ownership.Record, maxOwnershipImportListedConflicts+50)
	for i := range records {
		records[i] = ownership.Record{OwnerName: "nobody", SourceRef: "row"}
	}
	out, _, err := planOwnershipImport(records, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Conflicts) != maxOwnershipImportListedConflicts || !strings.Contains(out.Detail, "50 more conflicts") {
		t.Fatalf("listed %d conflicts, detail %q", len(out.Conflicts), out.Detail)
	}
}
