// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/tenancy"
)

// M0082: a live backup record's subject must match its envelope's type.
func TestM0082BackupLiveRecordSubjectMustMatchEnvelopeType(t *testing.T) {
	stored, err := json.Marshal(storedEvent{
		ID: "evt-m0082", Type: "certificate.recorded", TenantID: "tenant-a", Time: time.Unix(1, 0).UTC(),
		SchemaVersion: DefaultSchemaVersion, Data: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	record := BackupHistoryRecord{
		Sequence: 1, Subject: "events.certificate.recorded", MessageID: "evt-m0082", Stored: stored,
	}
	if err := validateBackupLiveRecord(record); err != nil {
		t.Fatalf("matching subject refused: %v", err)
	}
	record.Subject = "events.secret.read"
	if err := validateBackupLiveRecord(record); err == nil {
		t.Fatal("subject for another event type accepted")
	}
}

type m0082LaneRouter struct{ tenancy.PooledRouter }

func (m0082LaneRouter) TargetsFor(context.Context, string) (tenancy.Targets, error) {
	return tenancy.Targets{Model: tenancy.IsolationPooled}, nil
}

func (m0082LaneRouter) SubjectLaneBelongsTo(tenantID, lane string) bool {
	return strings.HasSuffix(lane, "-"+tenantID)
}

// M0082: a laned subject must carry exactly one well-formed lane between the
// prefix and the type, and that lane must belong to the envelope's tenant when
// the installed router can tell.
func TestM0082BackupLiveRecordSubjectLaneMustBelongToEnvelopeTenant(t *testing.T) {
	stored, err := json.Marshal(storedEvent{
		ID: "evt-m0082-lane", Type: "certificate.recorded", TenantID: "tenant-a", Time: time.Unix(1, 0).UTC(),
		SchemaVersion: DefaultSchemaVersion, Data: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(subject string) error {
		return validateBackupLiveRecord(BackupHistoryRecord{
			Sequence: 1, Subject: subject, MessageID: "evt-m0082-lane", Stored: stored,
		})
	}
	for _, subject := range []string{
		"events..certificate.recorded",
		"events.bad lane.certificate.recorded",
		"events.a*.certificate.recorded",
		"events.>.certificate.recorded",
		"eventsX.certificate.recorded",
	} {
		if err := check(subject); err == nil {
			t.Errorf("malformed subject %q accepted", subject)
		}
	}
	if err := check("events.t-tenant-b.certificate.recorded"); err != nil {
		t.Fatalf("a well-formed lane refused with no lane-owning router: %v", err)
	}

	tenancy.SetRouter(m0082LaneRouter{})
	t.Cleanup(func() { tenancy.SetRouter(nil) })
	if err := check("events.t-acme-tenant-a.certificate.recorded"); err != nil {
		t.Fatalf("the tenant's own lane refused: %v", err)
	}
	if err := check("events.t-acme-tenant-b.certificate.recorded"); err == nil {
		t.Fatal("another tenant's lane accepted")
	}
	if err := check("events.certificate.recorded"); err != nil {
		t.Fatalf("the unlaned subject refused: %v", err)
	}
}
