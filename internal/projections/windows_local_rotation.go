// SPDX-License-Identifier: BUSL-1.1
package projections

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"slices"
	"time"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/hostaccounts"
	"trstctl.com/trstctl/internal/store"
)

const EventWindowsLocalRestoreQueued = "pam.windows_local_accounts.restore_queued"

type WindowsLocalRestoreQueued struct {
	TenantEpoch string                      `json:"tenant_epoch"`
	Intent      hostaccounts.RotationIntent `json:"intent"`
}

const EventWindowsLocalRotationObserved = "pam.windows_local_accounts.rotation_observed"

// WindowsLocalRotationObserved is the signed host receipt for a local account
// rotation. It names the job by the tenant's keyed reference (version 2) or by
// the raw outbox row ID (version 1); the read model keeps the resolved row in
// store.WindowsLocalRotationObservation (C0543).
type WindowsLocalRotationObserved struct {
	JobRef            int64                       `json:"job_id"`
	Attempt           int                         `json:"attempt"`
	Report            hostaccounts.RotationReport `json:"report"`
	EvidenceDigest    string                      `json:"evidence_digest"`
	ReceiptStatement  string                      `json:"receipt_statement"`
	ReceiptSignature  string                      `json:"receipt_signature_base64"`
	SignerFingerprint string                      `json:"signer_fingerprint"`
	At                time.Time                   `json:"at"`
}

func init() {
	knownSchemaVersions[EventWindowsLocalRotationObserved][WindowsLocalRotationObservedRefSchemaVersion] = true
}

// Job is the raw outbox row ID of the job the receipt names, resolved under the
// strict shape rule of the event's schema version.
func (v WindowsLocalRotationObserved) Job(tenantID string, schemaVersion int) (int64, bool) {
	return OutboxRowAt(tenantID, EventWindowsLocalRotationObserved, schemaVersion, v.JobRef)
}

// Observation is the read-model form of the receipt with its job resolved.
func (v WindowsLocalRotationObserved) Observation(tenantID string, schemaVersion int) (store.WindowsLocalRotationObservation, bool) {
	row, ok := v.Job(tenantID, schemaVersion)
	return store.WindowsLocalRotationObservation{JobID: row, Attempt: v.Attempt, Report: v.Report, EvidenceDigest: v.EvidenceDigest,
		ReceiptStatement: v.ReceiptStatement, ReceiptSignature: v.ReceiptSignature, SignerFingerprint: v.SignerFingerprint, At: v.At}, ok
}

func (p *Projector) applyWindowsLocalRotationTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type == EventWindowsLocalRestoreQueued {
		var v WindowsLocalRestoreQueued
		if err := decode(e, &v); err != nil {
			return true, err
		}
		return true, p.store.ApplyWindowsLocalRestoreQueuedTx(ctx, tx, e.TenantID, e.ID, v.TenantEpoch, v.Intent, e.Time)
	}
	if e.Type != EventWindowsLocalRotationObserved {
		return false, nil
	}
	var v WindowsLocalRotationObserved
	if err := decode(e, &v); err != nil {
		return true, err
	}
	observation, jobOK := v.Observation(e.TenantID, schemaVersionOf(e))
	if !jobOK {
		return true, errors.New("native local rotation job is not an outbox row of this tenant")
	}
	if err := validateServiceDependentReceipt(observation.JobID, v.Attempt, v.ReceiptStatement, v.ReceiptSignature, v.SignerFingerprint, v.At); err != nil {
		return true, err
	}
	raw, err := json.Marshal(v.Report)
	if err != nil || crypto.SHA256Hex(raw) != v.EvidenceDigest {
		return true, errors.New("native local rotation evidence digest differs")
	}
	return true, p.store.ApplyWindowsLocalRotationObservedTx(ctx, tx, e.TenantID, e.ID, observation)
}
func addWindowsLocalRotationPrivacyPolicies(p map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	exact := events.PrivacyFieldOpaqueExact
	p[privacyEventPolicyKey{EventWindowsLocalRestoreQueued, 1}] = privacyRules(privacyRule("/tenant_epoch", exact), privacyRule("/intent", exact))
	p[privacyEventPolicyKey{EventWindowsLocalRotationObserved, 1}] = privacyRules(privacyRule("/job_id", exact), privacyRule("/attempt", exact), privacyRule("/report", exact), privacyRule("/evidence_digest", exact), privacyRule("/receipt_statement", exact), privacyRule("/receipt_signature_base64", exact), privacyRule("/signer_fingerprint", exact), privacyRule("/at", exact))
}
func addWindowsLocalRotationPrivacyShapes(p map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	p[privacyEventPolicyKey{EventWindowsLocalRestoreQueued, 1}] = privacyPayloadShape[WindowsLocalRestoreQueued]()
	p[privacyEventPolicyKey{EventWindowsLocalRotationObserved, 1}] = privacyPayloadShape[WindowsLocalRotationObserved]()
}

// CanonicalWindowsLocalRotation reopens retained source for every native claim,
// credential release and publication proof. Cache rows never grant authority.
func CanonicalWindowsLocalRotation(ctx context.Context, s *store.Store, log *events.Log, tenantID, id string) (store.WindowsLocalRotation, store.SecretStaticRotationCommand, error) {
	var cmd store.SecretStaticRotationCommand
	v, err := s.GetWindowsLocalRotation(ctx, tenantID, id)
	if err != nil {
		return v, cmd, err
	}
	fail := errors.New("native local rotation differs from retained source")
	if log == nil {
		return v, cmd, fail
	}
	if v.Intent.ForwardReceiptID != "" {
		if v.Intent.PredecessorGenerationID == id {
			return v, cmd, fail
		}
		parent, err := s.GetWindowsLocalRotation(ctx, tenantID, v.Intent.PredecessorGenerationID)
		if err != nil {
			return v, cmd, err
		}
		if parent.Intent.ForwardReceiptID != "" {
			return v, cmd, fail
		}
		parent, cmd, err = CanonicalWindowsLocalRotation(ctx, s, log, tenantID, parent.Intent.RotationID)
		if err != nil {
			return v, cmd, err
		}
		expected, err := hostaccounts.NewRestoreIntent(parent.Intent, parent.ObservedEventID)
		if err != nil || parent.Observation == nil || parent.Observation.Report.Status != "succeeded" || expected != v.Intent || expected.RotationID != id || v.PreparedEventID != id {
			return v, cmd, fail
		}
		queued, found, err := log.EventByID(ctx, id)
		if err != nil {
			return v, cmd, err
		}
		forward, ok, err := log.EventByID(ctx, parent.ObservedEventID)
		if err != nil {
			return v, cmd, err
		}
		var selected WindowsLocalRestoreQueued
		if !found || !ok || queued.TenantID != tenantID || queued.Type != EventWindowsLocalRestoreQueued || queued.SchemaVersion != 1 || queued.Sequence <= forward.Sequence ||
			json.Unmarshal(queued.Data, &selected) != nil || selected.Intent != expected || selected.TenantEpoch != cmd.TenantEpoch || !queued.Time.UTC().Truncate(time.Microsecond).Equal(v.PreparedAt) {
			return v, cmd, fail
		}
		return canonicalWindowsObservation(ctx, log, tenantID, v, cmd, queued.Sequence)
	}
	cmd, err = s.GetSecretStaticRotationCommand(ctx, tenantID, id)
	if err != nil {
		return v, cmd, err
	}
	epoch, err := s.ApplicationSecretTenantEpoch(ctx, tenantID)
	if err != nil {
		return v, cmd, err
	}
	if epoch != cmd.TenantEpoch {
		return v, cmd, fail
	}
	queued, found, err := log.EventByID(ctx, id)
	if err != nil {
		return v, cmd, err
	}
	var q SecretStaticRotationQueued
	if !found || queued.TenantID != tenantID || queued.Type != EventSecretStaticRotationQueued || queued.SchemaVersion != 1 || json.Unmarshal(queued.Data, &q) != nil || q.ID != id || q.TenantEpoch != cmd.TenantEpoch || q.Provider != cmd.Provider || q.Key != cmd.Key || q.OldRef != cmd.OldRef || q.ExpectedVersion != cmd.ExpectedVersion || q.ProviderBinding != cmd.ProviderBinding || q.RequestBinding != cmd.RequestBinding || !q.SinglePhaseAcknowledged || q.DependentChangeID != "" || q.CloudChangeID != "" || q.TTLSeconds != 0 || cmd.TTLSeconds != 0 || q.ScheduleID != cmd.ScheduleID || q.IdempotencyKeyDigest != cmd.IdempotencyKeyDigest || !slices.Equal(q.Consumers, cmd.Consumers) || q.RetireAfterSeconds != cmd.RetireAfterSeconds || q.RetireApprovedBy != cmd.RetireApprovedBy || !cmd.SinglePhaseAcknowledged {
		return v, cmd, fail
	}
	prepared, found, err := log.EventByID(ctx, v.PreparedEventID)
	if err != nil {
		return v, cmd, err
	}
	var p SecretStaticRotationAdvanced
	if !found || prepared.TenantID != tenantID || prepared.Type != EventSecretStaticRotationAdvanced || prepared.SchemaVersion != 2 || prepared.Sequence <= queued.Sequence || json.Unmarshal(prepared.Data, &p) != nil || p.ID != id || p.TenantEpoch != cmd.TenantEpoch || p.FromPhase != store.SecretStaticRotationQueued || p.Phase != store.SecretStaticRotationPrepared || p.WindowsLocalIntent == nil || *p.WindowsLocalIntent != v.Intent || v.Intent.TenantID != tenantID || v.Intent.RotationID != id || !prepared.Time.UTC().Truncate(time.Microsecond).Equal(v.PreparedAt) || !bytes.Equal(p.SealedPreparation, cmd.SealedPreparation) || !bytes.Equal(p.SealedOld, cmd.SealedOld) {
		return v, cmd, fail
	}
	return canonicalWindowsObservation(ctx, log, tenantID, v, cmd, prepared.Sequence)
}

func canonicalWindowsObservation(ctx context.Context, log *events.Log, tenantID string, v store.WindowsLocalRotation, cmd store.SecretStaticRotationCommand, preparedSequence uint64) (store.WindowsLocalRotation, store.SecretStaticRotationCommand, error) {
	fail := errors.New("native local rotation differs from retained observation")
	if v.ObservedEventID == "" {
		if v.Observation != nil {
			return v, cmd, fail
		}
		return v, cmd, nil
	}
	observed, found, err := log.EventByID(ctx, v.ObservedEventID)
	if err != nil {
		return v, cmd, err
	}
	var o WindowsLocalRotationObserved
	if !found || observed.TenantID != tenantID || observed.Type != EventWindowsLocalRotationObserved || observed.Sequence <= preparedSequence || json.Unmarshal(observed.Data, &o) != nil || o.Report.Validate(v.Intent) != nil || v.Observation == nil {
		return v, cmd, fail
	}
	resolved, jobOK := o.Observation(tenantID, schemaVersionOf(observed))
	if !jobOK || (observed.SchemaVersion != 1 && observed.SchemaVersion != WindowsLocalRotationObservedRefSchemaVersion) {
		return v, cmd, fail
	}
	a, _ := json.Marshal(resolved)
	b, _ := json.Marshal(v.Observation)
	raw, _ := json.Marshal(o.Report)
	if !bytes.Equal(a, b) || crypto.SHA256Hex(raw) != o.EvidenceDigest || validateServiceDependentReceipt(resolved.JobID, o.Attempt, o.ReceiptStatement, o.ReceiptSignature, o.SignerFingerprint, o.At) != nil {
		return v, cmd, fail
	}
	return v, cmd, nil
}

// Native proof timestamps are historical when a host replays a completed journal
// generation. The signed receipt time, not the old native observation, is current.
func ValidWindowsLocalRotationObservationTime(native, prepared, received time.Time) bool {
	return !native.Before(prepared.Add(-5*time.Minute)) && !native.After(received.Add(5*time.Minute))
}
