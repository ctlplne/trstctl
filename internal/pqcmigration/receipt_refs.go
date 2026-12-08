// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"encoding/json"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

// Host receipt job references (C0543, M0067). The five signed host receipts below
// name the agent job they answer. The job is an outbox row, a counter every
// tenant shares, and the receipt statement the agent signed already carries the
// tenant's own scrambled number. From ReceiptJobRefSchemaVersion the event holds
// the tenant's keyed reference in job_id; version 1 events keep the raw row ID and
// still resolve. The progress response masks the resolved row per tenant as before.
const ReceiptJobRefSchemaVersion = 2

// newestReceiptVersion is the newest schema version this build decodes for each
// event type that names a job. A newer one is refused, never read past: an
// older replica that read a reference as a raw row ID would bind the receipt to
// another tenant's job.
var newestReceiptVersion = map[string]int{
	EventTLSFindingCompleted:          ReceiptJobRefSchemaVersion,
	EventTLSFindingRollbackCompleted:  ReceiptJobRefSchemaVersion,
	EventCertificateFindingApplied:    ReceiptJobRefSchemaVersion,
	EventCertificateFindingRenewed:    ReceiptJobRefSchemaVersion,
	EventCertificateFindingRolledBack: ReceiptJobRefSchemaVersion,
}

// checkReceiptVersion refuses a known receipt type stored at a version newer than
// this build decodes (eventspec.ErrUnknownSchemaVersion).
func checkReceiptVersion(ev eventspec.Event) error {
	return checkReceiptVersionIn(ev, newestReceiptVersion)
}

func checkReceiptVersionIn(ev eventspec.Event, newest map[string]int) error {
	if known, ok := newest[ev.Type]; ok && ev.SchemaVersion > known {
		return &eventspec.UnknownSchemaVersionError{Family: "pqcmigration", Type: ev.Type, Version: ev.SchemaVersion, Known: known}
	}
	return nil
}

// decodeReceipt decodes a host receipt payload after the version check.
func decodeReceipt(ev eventspec.Event, out any) error {
	if err := checkReceiptVersion(ev); err != nil {
		return err
	}
	return json.Unmarshal(ev.Data, out)
}

// receiptJobRow resolves a receipt's job field to the raw outbox row under the
// strict shape rule: a reference at or above ReceiptJobRefSchemaVersion, a raw ID
// below it. ok is false for a value of the wrong shape or one this deployment did
// not make for the tenant.
func receiptJobRow(tenantID string, schemaVersion int, value int64) (int64, bool) {
	if schemaVersion == 0 {
		schemaVersion = eventspec.DefaultSchemaVersion
	}
	if (schemaVersion >= ReceiptJobRefSchemaVersion) != tenantview.IsRef(value) {
		return 0, false
	}
	return projections.OutboxRowID(tenantID, value)
}

// receiptJobRef is the value a new receipt carries for outbox row row.
func receiptJobRef(tenantID string, row int64) int64 {
	return projections.EventOutboxRef(tenantID, row)
}

// Job is the raw outbox row ID of the job the receipt names, resolved under the
// strict shape rule of the event's schema version.
func (c TLSFindingCompleted) Job(tenantID string, schemaVersion int) (int64, bool) {
	return receiptJobRow(tenantID, schemaVersion, c.JobRef)
}

// Job is the raw outbox row ID of the job the rollback receipt names.
func (c TLSFindingRollbackCompleted) Job(tenantID string, schemaVersion int) (int64, bool) {
	return receiptJobRow(tenantID, schemaVersion, c.JobRef)
}

// Job is the raw outbox row ID of the job the applied receipt names.
func (c CertificateFindingApplied) Job(tenantID string, schemaVersion int) (int64, bool) {
	return receiptJobRow(tenantID, schemaVersion, c.JobRef)
}

// Job is the raw outbox row ID of the job the renewal receipt names.
func (c CertificateFindingRenewed) Job(tenantID string, schemaVersion int) (int64, bool) {
	return receiptJobRow(tenantID, schemaVersion, c.JobRef)
}

// Job is the raw outbox row ID of the job the rollback receipt names.
func (c CertificateFindingRolledBack) Job(tenantID string, schemaVersion int) (int64, bool) {
	return receiptJobRow(tenantID, schemaVersion, c.JobRef)
}
