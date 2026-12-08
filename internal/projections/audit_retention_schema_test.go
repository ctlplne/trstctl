// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

func TestAuditArchivedSchemaVersionFailsClosed(t *testing.T) {
	known := events.Event{
		Type: audit.EventTypeArchived, SchemaVersion: audit.ArchivedEventSchemaVersion,
	}
	if err := projections.ValidateSchemaVersion(known); err != nil {
		t.Fatalf("audit.archived v%d: %v", audit.ArchivedEventSchemaVersion, err)
	}
	// C0543: version 3 names the boundary by the tenant's keyed reference.
	ref := events.Event{Type: audit.EventTypeArchived, SchemaVersion: audit.ArchivedEventRefSchemaVersion}
	if err := projections.ValidateSchemaVersion(ref); err != nil {
		t.Fatalf("audit.archived v%d: %v", audit.ArchivedEventRefSchemaVersion, err)
	}
	if version, ok := projections.StreamRefVersionOf(audit.EventTypeArchived); !ok || version != audit.ArchivedEventRefSchemaVersion {
		t.Fatalf("audit.archived reference version = (%d, %v), want %d", version, ok, audit.ArchivedEventRefSchemaVersion)
	}
	legacy := events.Event{Type: audit.EventTypeArchived, SchemaVersion: 1}
	if err := projections.ValidateSchemaVersion(legacy); !errors.Is(err, projections.ErrUnknownSchemaVersion) {
		t.Fatalf("audit.archived v1 error = %v, want ErrUnknownSchemaVersion", err)
	}
}
