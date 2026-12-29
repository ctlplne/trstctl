// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// LegacyManagedCALeafEvidence distinguishes the historical hierarchy v2
// payload from the same-version responder-only payload. Hierarchy producers
// always included a subject field, even when the CSR subject was empty. The
// responder form has no subject and must retain its serial-only semantics.
func LegacyManagedCALeafEvidence(e events.Event) (bool, error) {
	if e.Type != EventCAEndEntityIssued || schemaVersionOf(e) != CAIssuedCertificateEvidenceSchemaVersion {
		return false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(e.Data, &fields); err != nil {
		return false, err
	}
	raw, present := fields["subject"]
	if !present {
		return false, nil
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return false, fmt.Errorf("projections: historical managed CA subject must be a string")
	}
	var subject string
	if err := json.Unmarshal(raw, &subject); err != nil {
		return false, err
	}
	return true, nil
}

// AuthenticatedExternalIssuer accepts only the external CA worker's exact
// deterministic certificate event and its authenticated request binding.
// Tenant-authored inventory source text alone is never issuer evidence.
func AuthenticatedExternalIssuer(e events.Event, fact CertificateRecorded) string {
	if e.Type != EventCertificateRecorded || !strings.HasPrefix(fact.Source, "external-ca:") {
		return ""
	}
	authorityID := strings.TrimPrefix(fact.Source, "external-ca:")
	if authorityID == "" || fact.IssuanceIdempotencyKey == "" || len(fact.IssuanceRequestBinding) != 64 {
		return ""
	}
	expected := uuid.NewSHA1(uuid.NameSpaceOID, []byte(e.TenantID+"\x00certificate.recorded\x00"+fact.IssuanceIdempotencyKey)).String()
	if e.ID != expected {
		return ""
	}
	return authorityID
}

// CertificateRecordingMaterial enumerates the event families that currently
// update certificate public material. Command recovery and projection share this
// list so edge reconciliation cannot bypass the same fingerprint fence.
func CertificateRecordingMaterial(e events.Event) (store.Certificate, bool, error) {
	if err := ValidateSchemaVersion(e); err != nil {
		return store.Certificate{}, false, err
	}
	switch e.Type {
	case EventCAIssuedCertificate:
		if schemaVersionOf(e) != CASecretInventorySchemaVersion {
			return store.Certificate{}, false, nil
		}
		var p CASecretCertificateInventoried
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{Fingerprint: p.Fingerprint, Source: "issued",
			CertificateDER: p.CertificateDER,
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CertificateDER}),
			KeyOrigin:      p.KeyOrigin}, true, nil
	case EventCAEndEntityIssued:
		if schemaVersionOf(e) == CAIssuedCertificateEvidenceSchemaVersion {
			managed, err := LegacyManagedCALeafEvidence(e)
			if err != nil || !managed {
				return store.Certificate{}, false, err
			}
			var p CAIssuedCertificate
			if err := json.Unmarshal(e.Data, &p); err != nil {
				return store.Certificate{}, true, err
			}
			return store.Certificate{Fingerprint: p.Fingerprint, Source: "issued",
				CertificateDER: p.CertificateDER,
				CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CertificateDER})}, true, nil
		}
		if !caevent.ManagedLeafInventoryVersion(schemaVersionOf(e)) {
			return store.Certificate{}, false, nil
		}
		var p CAEndEntityInventoried
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{Fingerprint: p.Fingerprint, Source: "issued",
			CertificateDER: p.CertificateDER, CertificatePEM: p.CertificatePEM}, true, nil
	case EventCAIntermediateCSRIssued:
		if !caevent.SignedIntermediateKeepsCertificate(e.Data) {
			return store.Certificate{}, false, nil
		}
		var p CAIntermediateSigned
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{Fingerprint: p.Fingerprint, Source: store.CertificateSourceCASigned,
			CertificateDER: p.CertificateDER,
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CertificateDER}),
			KeyOrigin:      string(custody.OriginRequester)}, true, nil
	case EventCACertificateInventoryRecovered:
		var p CACertificateInventoryRecovered
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{Fingerprint: p.Fingerprint, Source: "issued",
			CertificateDER: p.CertificateDER,
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CertificateDER})}, true, nil
	case EventCACertificateTakenBack:
		var p CACertificateTakenBack
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{Fingerprint: p.Fingerprint, Source: "issued",
			CertificateDER: p.CertificateDER,
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.CertificateDER})}, true, nil
	case EventCertificateRecorded:
		var p CertificateRecorded
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{
			Fingerprint: p.Fingerprint, ReplacesID: p.ReplacesID, Source: p.Source, ObservationOnly: p.ObservationOnly,
			Serial: p.Serial, EnrollmentProtocol: p.EnrollmentProtocol,
			NotBefore: p.NotBefore, NotAfter: p.NotAfter, ValidityAnchor: p.ValidityAnchor,
			CertificateDER: p.CertificateDER, CertificatePEM: p.CertificatePEM,
			IssuanceIdempotencyKey: p.IssuanceIdempotencyKey, IssuanceRequestBinding: p.IssuanceRequestBinding,
		}, true, nil
	case EventEdgeIssuanceReconciled:
		var p EdgeIssuanceReconciled
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return store.Certificate{}, true, err
		}
		return store.Certificate{
			Fingerprint: p.Fingerprint, Source: "edge-delegation",
			CertificateDER: p.CertificateDER, CertificatePEM: []byte(p.CertificatePEM),
		}, true, nil
	default:
		return store.Certificate{}, false, nil
	}
}

// Version two retained a signed public leaf but no inventory identifier. Its
// derived row identity must be stable across replay and upgrade. The event ID
// belongs to the original mint; rebuilding inventory never mints another leaf.
func LegacyManagedCAInventoryID(e events.Event) string {
	return caevent.LegacyManagedCAInventoryID(e)
}

// SecretPKIInventoryID is stable across replay of the exact issuance event.
// It never derives identity from a tenant-supplied name or a collidable serial.
func SecretPKIInventoryID(e events.Event) string {
	return caevent.SecretPKIInventoryID(e)
}

// ApplyTx takes the fingerprint fence before any approval row/fence lock. Both
// inline and tail projectors follow this order. An older already-projected
// recording cannot overwrite current import provenance or an immutable origin.
func (p *Projector) ApplyTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if err := ValidateSchemaVersion(e); err != nil {
		return err
	}
	admissionTenant := e.TenantID
	if e.Type == audit.EventTypeArchived {
		var err error
		admissionTenant, err = store.AuditCheckpointRLSID(e.TenantID)
		if err != nil {
			return err
		}
	}
	stagedDigest := p.store.StagedProjectionInTx(ctx, tx, e.TenantID, e.ID, e.Sequence)
	if stagedDigest == nil {
		var err error
		if stagedDigest, err = p.admitProjectionTx(ctx, tx, e, admissionTenant); err != nil {
			return err
		}
	}
	if stagedDigest != nil {
		currentDigest, err := p.stagedProjectionEventDigest(e)
		if err != nil {
			return err
		}
		defer secret.Wipe(currentDigest)
		if !bytes.Equal(stagedDigest, currentDigest) {
			return store.ErrProjectionStagedEventMismatch
		}
		return p.settleAppliedCommandProjection(ctx, tx, e.TenantID, e.ID)
	}
	if isKeyStateMutationEventType(e.Type) {
		if err := p.store.RequireKeyStateOwnerTx(ctx, tx, e.TenantID, store.KeyStateExclusive); err != nil {
			return err
		}
	}
	// All existing event families enter this transaction boundary. The narrow
	// certificate trigger records their actual sequence when they touch a leaf;
	// a later ownership/privacy/migration write cannot go unnoticed by recovery.
	projectionTenant := e.TenantID
	if e.Type == audit.EventTypeArchived {
		var err error
		projectionTenant, err = store.AuditCheckpointRLSID(e.TenantID)
		if err != nil {
			return err
		}
	}
	if err := p.store.WithCertificateProjectionOrderTx(ctx, tx, projectionTenant, e.Sequence, func() error {
		managed, err := LegacyManagedCALeafEvidence(e)
		if err != nil {
			return err
		}
		if (e.Type == EventCAIssuedCertificate && schemaVersionOf(e) != CASecretInventorySchemaVersion) ||
			(e.Type == EventCAEndEntityIssued && (schemaVersionOf(e) == 1 ||
				(schemaVersionOf(e) == CAIssuedCertificateEvidenceSchemaVersion && !managed))) {
			return p.store.WithResponderIssuanceReceiptTx(ctx, tx, e, func() error {
				return p.applyCoreEventTx(ctx, tx, e)
			}, func() (store.CertificateIssuanceReceipt, error) {
				return certificateIssuanceReceipt(e)
			})
		}
		dependent, err := CertificateMetadataEvent(e)
		if err != nil {
			return err
		}
		if dependent {
			return p.store.WithCertificateMetadataEventTx(ctx, tx, e, func() error {
				return p.applyCertificateOrderedEventTx(ctx, tx, e)
			}, func() (store.CertificateIssuanceReceipt, error) {
				return certificateIssuanceReceipt(e)
			})
		}
		return p.applyCertificateOrderedEventTx(ctx, tx, e)
	}); err != nil {
		return err
	}
	return p.settleAppliedCommandProjection(ctx, tx, projectionTenant, e.ID)
}

// admitProjectionTx decides whether this transaction may project e: no restore is
// running, no other command holds an unsettled projection of it, and e is the
// canonical event where that is in question. It returns the digest of a
// projection already staged for this exact event, or nil.
func (p *Projector) admitProjectionTx(ctx context.Context, tx pgx.Tx, e events.Event, admissionTenant string) ([]byte, error) {
	preview := ctx.Value(preappendPreviewContextKey{}) == true
	if admissionTenant == e.TenantID {
		admission, batched, err := p.store.AdmitProjectionTx(ctx, tx, e.TenantID, e.ID, e.Sequence)
		if err != nil {
			return nil, err
		}
		if batched && (!admission.CommandPending || preview) {
			return admission.StagedDigest, p.requireCanonicalUnderGateTx(ctx, tx, e, admission.Gate, admission.GateFound)
		}
	}
	// The event log is read between the first two checks and the last two, so
	// here they run one by one, after any the combined form already made.
	if err := p.store.RequireRestoreProjectionTx(ctx, tx, admissionTenant); err != nil {
		return nil, err
	}
	activityTenant := e.TenantID
	if _, err := uuid.Parse(activityTenant); err != nil {
		activityTenant = store.RestoreControlTenantID
	}
	needsCanonical, err := p.store.LockAndCheckCommandProjectionTx(ctx, tx, e.TenantID, e.ID)
	if err != nil {
		return nil, err
	}
	if activityTenant != admissionTenant {
		// A historical textual Provider audit scope uses the restore-control
		// partition for its activity token, but its checkpoint writes use the
		// mapped audit RLS partition. Restore the latter before applying.
		if err := p.store.SetTenantGUCTx(ctx, tx, admissionTenant); err != nil {
			return nil, err
		}
	}
	if needsCanonical && !preview {
		if err := p.requireCurrentCanonicalEvent(ctx, e); err != nil {
			return nil, err
		}
	}
	if err := p.requireCurrentCanonicalEventTx(ctx, tx, e); err != nil {
		return nil, err
	}
	digest, _, err := p.store.StagedProjectionEventReceiptTx(ctx, tx, e.TenantID, e.ID, e.Sequence)
	return digest, err
}

func (p *Projector) settleAppliedCommandProjection(ctx context.Context, tx pgx.Tx, tenantID, eventID string) error {
	// Staging runs before the broker acknowledgement. A refused extension
	// or a changed stream position settles the token on the restore session.
	// Updating it here would lock that row in the producer's open transaction.
	if ctx.Value(preappendPreviewContextKey{}) == true {
		return nil
	}
	return p.store.SettleCommandProjectionTx(ctx, tx, tenantID, eventID)
}

func (p *Projector) applyCertificateOrderedEventTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if err := ValidateSchemaVersion(e); err != nil {
		return err
	}
	material, recording, err := CertificateRecordingMaterial(e)
	if err != nil {
		return err
	}
	if !recording {
		return p.applyCoreEventTx(ctx, tx, e)
	}
	if err := p.store.CheckCertificateRecordingTx(ctx, tx, e.TenantID, material.Fingerprint, material.ReplacesID, e.ID, e.Sequence); err != nil {
		return err
	}
	// certificate.recorded carries the whole certificate, which the store checks
	// against the retained binding itself before it writes (ApplyCertificateRecordedTx).
	if e.Type != EventCertificateRecorded {
		if err := p.store.ValidateCertificateIssuanceBindingTx(ctx, tx, e.TenantID, material); err != nil {
			return err
		}
	}
	if err := p.applyCoreEventTx(ctx, tx, e); err != nil {
		return err
	}
	issued := len(material.CertificateDER) > 0 && len(material.CertificatePEM) > 0 &&
		((material.Source == "issued" &&
			((e.Type == EventCertificateRecorded && (strings.HasPrefix(material.IssuanceIdempotencyKey, "issue:transition:") ||
				agentSigningReceipt(e, material))) ||
				(e.Type == EventCAIssuedCertificate && schemaVersionOf(e) == CASecretInventorySchemaVersion) ||
				e.Type == EventCACertificateInventoryRecovered || e.Type == EventCACertificateTakenBack ||
				(e.Type == EventCAEndEntityIssued && (schemaVersionOf(e) == CAIssuedCertificateEvidenceSchemaVersion ||
					caevent.ManagedLeafInventoryVersion(schemaVersionOf(e)))))) ||
			(material.Source == store.CertificateSourceCASigned && e.Type == EventCAIntermediateCSRIssued &&
				caevent.SignedIntermediateKeepsCertificate(e.Data)))
	return p.store.ApplyCertificateRecordingHeadTx(ctx, tx, e.TenantID, material.Fingerprint, e.ID, e.Sequence, issued)
}

// An inventory observation alone cannot attest to signing. An agent result
// must carry the tenant's job key and the exact event recorded by the signer path.
func agentSigningReceipt(e events.Event, material store.Certificate) bool {
	if material.ObservationOnly || material.EnrollmentProtocol != "agent" {
		return false
	}
	if _, ok := store.AgentCSRJobID(e.TenantID, material.IssuanceIdempotencyKey); !ok {
		return false
	}
	return e.ID == LifecycleCertificateEventID(e.TenantID, material.Fingerprint, material.IssuanceIdempotencyKey)
}

// LifecycleCertificateEventID is shared by command creation and receipt verification.
func LifecycleCertificateEventID(tenantID, fingerprint, key string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("lifecycle-certificate-event\x00"+tenantID+"\x00"+fingerprint+"\x00"+key)).String()
}

// These events read or lock other rows before changing certificates. Admit the
// whole operation before those dependencies, including migration rollback's
// successor checks, mixed ownership batches and owner DELETE's FK checks.
// A statement trigger alone is too late for those operations. Commands that
// prelock rows before ApplyTx (revocation and migration updates) must also take
// this fence at command entry. Unrelated events keep their own domain ordering.
var certificateMetadataEventTypes = [...]string{
	EventCertificateRecorded, EventCAEndEntityIssued, EventCAIssuedCertificate, EventCACertificateInventoryRecovered,
	EventCACertificateTakenBack,
	EventCAIntermediateCSRIssued, EventEdgeIssuanceReconciled,
	EventCertificateCustodyAttested, EventCertificateCustodyDeviceAttested, EventCertificateRevoked, EventCertificateSuperseded,
	EventCertificateReprotectionCutover,
	EventCertificateRevocationBatchApplied, EventMigrationRunRecorded,
	EventMigrationLedRunStarted, EventMigrationLedRunAdvanced,
	EventOwnerDeleted, EventPrivacySubjectErased, EventPrivacyRetentionEnforced,
	EventEndpointVerified, EventOwnershipAssigned,
	// A215: recovered certificate bytes fill a row's empty DER.
	EventCertificateDERRecovered,
	// What a finished scan showed about certificates that the inventory holds.
	EventCertificatePresenceChanged,
	// A rollback or a repeated installation put a certificate back into service.
	EventCertificateInServiceAgain,
}

// CertificateMetadataEventTypes is the source subject set the command recovery
// path must inspect before it may append a new certificate recording. Keep the
// selector and CertificateMetadataEvent's domain classification on one list.
func CertificateMetadataEventTypes() []string {
	return slices.Clone(certificateMetadataEventTypes[:])
}

func CertificateMetadataEvent(e events.Event) (bool, error) {
	if err := ValidateSchemaVersion(e); err != nil {
		return false, err
	}
	switch e.Type {
	case EventCAEndEntityIssued:
		if schemaVersionOf(e) == CAIssuedCertificateEvidenceSchemaVersion {
			return LegacyManagedCALeafEvidence(e)
		}
		return caevent.ManagedLeafInventoryVersion(schemaVersionOf(e)), nil
	case EventCAIssuedCertificate:
		return schemaVersionOf(e) == CASecretInventorySchemaVersion, nil
	case EventCAIntermediateCSRIssued:
		return caevent.SignedIntermediateKeepsCertificate(e.Data), nil
	case EventOwnershipAssigned:
		var assignment OwnershipAssigned
		if err := decode(e, &assignment); err != nil {
			return false, err
		}
		for _, inventoryID := range assignment.InventoryIDs {
			if strings.HasPrefix(inventoryID, "certificate/") {
				return true, nil
			}
		}
	default:
		return slices.Contains(certificateMetadataEventTypes[:], e.Type), nil
	}
	return false, nil
}
