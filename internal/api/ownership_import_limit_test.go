// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ownership"
	"trstctl.com/trstctl/internal/store"
)

func TestOwnershipImportPlansBoundedResponseBeforeWrites(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	owner := store.Owner{ID: "owner-1", Name: "team", ApplicationID: strings.Repeat("a", 5<<20), OwnershipVerifiedAt: &now}
	records := []ownership.Record{{OwnerName: "team", ApplicationID: "new", SourceRef: "line:2"}}
	_, events, err := planOwnershipImport(records, []store.Owner{owner}, now)
	if err == nil || len(events) != 0 {
		t.Fatalf("plan error=%v events=%d", err, len(events))
	}
}
