// SPDX-License-Identifier: BUSL-1.1

package api

import (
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
