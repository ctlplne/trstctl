// SPDX-License-Identifier: BUSL-1.1
package projections

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/servicedependents"
)

const EventServiceDependentHostSaved = "pam.service_dependents.host_saved"
const EventServiceDependentScanQueued = "pam.service_dependents.scan_queued"
const EventServiceDependentScanObserved = "pam.service_dependents.scan_observed"
const EventServiceDependentScanFailed = "pam.service_dependents.scan_failed"

type ServiceDependentHostSaved struct {
	Account servicedependents.AccountBinding `json:"account"`
	AgentID string                           `json:"agent_id"`
	Enabled bool                             `json:"enabled"`
	Actor   string                           `json:"actor"`
	At      time.Time                        `json:"at"`
}
type ServiceDependentScanQueued struct {
	Intent servicedependents.InventoryIntent `json:"intent"`
	Actor  string                            `json:"actor"`
	At     time.Time                         `json:"at"`
}

func init() {
	knownSchemaVersions[EventServiceDependentScanObserved][ServiceDependentScanObservedRefSchemaVersion] = true
	knownSchemaVersions[EventServiceDependentScanFailed][ServiceDependentScanFailedRefSchemaVersion] = true
}

// Job is the raw outbox row ID of the job the observation names, resolved under
// the strict shape rule of the event's schema version (C0543).
func (v ServiceDependentScanObserved) Job(tenantID string, schemaVersion int) (int64, bool) {
	return OutboxRowAt(tenantID, EventServiceDependentScanObserved, schemaVersion, v.JobRef)
}

// Job is the raw outbox row ID of the job the failure names.
func (v ServiceDependentScanFailed) Job(tenantID string, schemaVersion int) (int64, bool) {
	return OutboxRowAt(tenantID, EventServiceDependentScanFailed, schemaVersion, v.JobRef)
}

type ServiceDependentScanObserved struct {
	// JobRef is the tenant's keyed reference for the outbox row of the job the
	// agent reported on (version 2), or that raw row ID (version 1). Resolve it
	// with Job (C0543).
	JobRef            int64                             `json:"job_id"`
	Attempt           int                               `json:"attempt"`
	Report            servicedependents.InventoryReport `json:"report"`
	EvidenceDigest    string                            `json:"evidence_digest"`
	ReceiptStatement  string                            `json:"receipt_statement"`
	ReceiptSignature  string                            `json:"receipt_signature_base64"`
	SignerFingerprint string                            `json:"signer_fingerprint"`
	At                time.Time                         `json:"at"`
}
type ServiceDependentScanFailed struct {
	RunID string `json:"run_id"`
	// JobRef is the job's outbox row by reference (version 2) or raw ID
	// (version 1). Resolve it with Job (C0543).
	JobRef            int64     `json:"job_id"`
	Attempt           int       `json:"attempt"`
	Reason            string    `json:"reason"`
	ReceiptStatement  string    `json:"receipt_statement"`
	ReceiptSignature  string    `json:"receipt_signature_base64"`
	SignerFingerprint string    `json:"signer_fingerprint"`
	At                time.Time `json:"at"`
}

func validateServiceDependentReceipt(jobID int64, attempt int, statement, signature, fingerprint string, at time.Time) error {
	raw, err := base64.StdEncoding.DecodeString(signature)
	if jobID <= 0 || attempt <= 0 || len(statement) == 0 || len(statement) > 32<<10 || err != nil || len(raw) == 0 || len(raw) > 16<<10 || !optionalSHA256Hex(fingerprint) || fingerprint == "" || at.IsZero() {
		return errors.New("service dependent receipt has incomplete signed peer evidence")
	}
	return nil
}

// ValidateNativeAgentReceipt shares the projector's receipt envelope check
// with producer admission. The server calls it before appending any native
// inventory or rotation result, so an accepted event remains replayable.
func ValidateNativeAgentReceipt(kind string, data []byte) error {
	switch kind {
	case EventServiceDependentScanObserved, EventServiceDependentScanFailed,
		EventServiceDependentStepObserved, EventWindowsLocalAccountScanObserved,
		EventWindowsLocalAccountScanFailed, EventWindowsLocalRotationObserved:
		var proof struct {
			JobID             int64     `json:"job_id"`
			Attempt           int       `json:"attempt"`
			ReceiptStatement  string    `json:"receipt_statement"`
			ReceiptSignature  string    `json:"receipt_signature_base64"`
			SignerFingerprint string    `json:"signer_fingerprint"`
			At                time.Time `json:"at"`
		}
		if err := json.Unmarshal(data, &proof); err != nil {
			return err
		}
		return validateServiceDependentReceipt(proof.JobID, proof.Attempt, proof.ReceiptStatement,
			proof.ReceiptSignature, proof.SignerFingerprint, proof.At)
	default:
		return nil
	}
}
func (p *Projector) applyServiceDependentsTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventServiceDependentHostSaved:
		var value ServiceDependentHostSaved
		if err := decode(e, &value); err != nil {
			return true, err
		}
		if value.Actor == "" || value.At.IsZero() {
			return true, errors.New("service dependent host needs an authenticated actor and time")
		}
		return true, p.store.ApplyServiceDependentHostSavedTx(ctx, tx, e.TenantID, value.Account, value.AgentID, value.Enabled, value.Actor, value.At, e.Sequence)
	case EventServiceDependentScanQueued:
		var value ServiceDependentScanQueued
		if err := decode(e, &value); err != nil {
			return true, err
		}
		if value.Actor == "" || value.At.IsZero() || e.ID != value.Intent.RunID {
			return true, errors.New("service dependent scan source identity differs")
		}
		return true, p.store.ApplyServiceDependentScanQueuedTx(ctx, tx, e.TenantID, e.ID, value.Intent, value.Actor, value.At)
	case EventServiceDependentScanObserved:
		var value ServiceDependentScanObserved
		if err := decode(e, &value); err != nil {
			return true, err
		}
		jobRow, jobOK := value.Job(e.TenantID, schemaVersionOf(e))
		if !jobOK {
			return true, errors.New("service dependent scan job is not an outbox row of this tenant")
		}
		if err := validateServiceDependentReceipt(jobRow, value.Attempt, value.ReceiptStatement, value.ReceiptSignature, value.SignerFingerprint, value.At); err != nil {
			return true, err
		}
		raw, err := json.Marshal(value.Report)
		if err != nil {
			return true, err
		}
		if value.EvidenceDigest != crypto.SHA256Hex(raw) {
			return true, errors.New("service dependent native metadata digest differs")
		}
		return true, p.store.ApplyServiceDependentScanObservedTx(ctx, tx, e.TenantID, jobRow, value.Attempt, value.Report, value.EvidenceDigest, value.ReceiptStatement, value.ReceiptSignature, value.SignerFingerprint, value.At, e.ID)
	case EventServiceDependentScanFailed:
		var value ServiceDependentScanFailed
		if err := decode(e, &value); err != nil {
			return true, err
		}
		jobRow, jobOK := value.Job(e.TenantID, schemaVersionOf(e))
		if !jobOK {
			return true, errors.New("service dependent scan job is not an outbox row of this tenant")
		}
		if err := validateServiceDependentReceipt(jobRow, value.Attempt, value.ReceiptStatement, value.ReceiptSignature, value.SignerFingerprint, value.At); err != nil {
			return true, err
		}
		if !canonicalUUID(value.RunID) {
			return true, errors.New("service dependent failed scan has no exact run")
		}
		switch value.Reason {
		case "agent_execution_failed", "invalid_native_report":
		default:
			return true, errors.New("service dependent failure reason is invalid")
		}
		return true, p.store.ApplyServiceDependentScanFailedTx(ctx, tx, e.TenantID, value.RunID, jobRow, value.Attempt, value.Reason, value.ReceiptStatement, value.ReceiptSignature, value.SignerFingerprint, value.At)
	default:
		return false, nil
	}
}
