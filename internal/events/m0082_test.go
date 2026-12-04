// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"encoding/json"
	"testing"
	"time"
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
