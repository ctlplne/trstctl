// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/codesigningref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

var codeSigningApprovalEventNamespace = uuid.MustParse("046f42f9-87a1-5f88-a8e1-f3804ea19091")

const (
	EventCodeSigningCommanded = "codesign.commanded"
	EventCodeSigningCompleted = "codesign.completed"
	// EventCodeSigningCompletedNotLogged is the same for a signature that no transparency
	// log gets. It has a name of its own: the last release refuses the name above without a
	// log to publish to, and skips this one.
	EventCodeSigningCompletedNotLogged = "codesign.completed_not_logged"
	EventCodeSigningFailed             = "codesign.failed"
	EventCodeSigningEphemeralDestroyed = "codesign.ephemeral.destroyed"
	// EventCodeSigningCertificateAttached records a key's certificate chain
	// attached through the API (P9-L1).
	EventCodeSigningCertificateAttached = "codesign.certificate_attached"
	// EventCodeSigningCertificateDetached removes a key's attached chain, so
	// the configured one (if any) is served again (C0374).
	EventCodeSigningCertificateDetached = "codesign.certificate_detached"
	// EventCodeSigningKeyDisabled and EventCodeSigningKeyEnabled switch a key
	// off and on again. A key that is off refuses to sign.
	EventCodeSigningKeyDisabled = "codesign.key_disabled"
	EventCodeSigningKeyEnabled  = "codesign.key_enabled"
	// EventCodeSigningKeyCreated records a key made through the API, in the signer.
	EventCodeSigningKeyCreated = "codesign.key_created"
	// EventCodeSigningKeyRetired closes a key that was exchanged for another: it signs
	// nothing again, and its certificate still verifies what it signed.
	EventCodeSigningKeyRetired = "codesign.key_retired"
	// EventCodeSigningCSRAuthorized consumes the single-use approval for one
	// certificate request of a key under dual control (C0374). It is recorded
	// before the key signs the request.
	EventCodeSigningCSRAuthorized = "codesign.csr_authorized"
	// EventCodeSigningCertificateRequestAuthorized is the same for the request with which
	// trstctl gets the key's certificate from a CA by itself. It has a name of its own: the
	// last release refuses every other approval under the name above, and skips this one.
	EventCodeSigningCertificateRequestAuthorized = "codesign.certificate_request_authorized"
	// EventCodeSigningTransparencyRecorded records the transparency log's
	// verified receipt for a signature (P9-L2).
	EventCodeSigningTransparencyRecorded = "codesign.transparency_recorded"

	// CodeSigningApprovalEventSchemaVersion adds the exact one-shot approval use
	// to codesign.commanded. Version 1 remains replayable for deployments where
	// dual control was not enabled.
	CodeSigningApprovalEventSchemaVersion = 2

	// CodeSigningPrivacySafeEventSchemaVersion replaces the raw mutation key with
	// its domain-separated one-way reference plus the full request binding. Both
	// approved and approval-disabled commands use this shape; v1/v2 stay replayable.
	CodeSigningPrivacySafeEventSchemaVersion = 3
)

type CodeSigningCommanded struct {
	OperationID       string                      `json:"operation_id"`
	IdempotencyKey    string                      `json:"idempotency_key,omitempty"` // v1/v2 only.
	IdempotencyKeyRef string                      `json:"idempotency_key_ref,omitempty"`
	RequestBinding    string                      `json:"request_binding,omitempty"`
	Mode              string                      `json:"mode"`
	RequestHash       string                      `json:"request_hash"`
	SealedCommand     []byte                      `json:"sealed_command"`
	Approval          *store.OperationApprovalUse `json:"approval,omitempty"`
}

type CodeSigningCommandReference struct {
	OperationID string `json:"operation_id"`
}

// CodeSigningCertificateAttached is a code-signing key's certificate chain,
// leaf first, checked against the key's public key and the codeSigning usage
// before it was recorded (P9-L1). Certificates are public material.
type CodeSigningCertificateAttached struct {
	KeyID           string    `json:"key_id"`
	ChainDER        [][]byte  `json:"chain_der"`
	LeafFingerprint string    `json:"leaf_fingerprint"`
	NotAfter        time.Time `json:"not_after"`
	AttachedBy      string    `json:"attached_by"`
	// Approval is the single-use approval this attachment consumes when dual
	// control is on (C0374).
	Approval *store.OperationApprovalUse `json:"approval,omitempty"`
}

// CodeSigningCertificateDetached removes the chain attached to a key. The
// fingerprint names the leaf that was served when the removal was asked for.
type CodeSigningCertificateDetached struct {
	KeyID           string                      `json:"key_id"`
	LeafFingerprint string                      `json:"leaf_fingerprint"`
	DetachedBy      string                      `json:"detached_by"`
	Approval        *store.OperationApprovalUse `json:"approval,omitempty"`
}

// CodeSigningKeyStateChanged switches a key off or on. The reason is the
// operator's, at most 500 characters.
type CodeSigningKeyStateChanged struct {
	KeyID     string                      `json:"key_id"`
	Reason    string                      `json:"reason"`
	ChangedBy string                      `json:"changed_by"`
	Approval  *store.OperationApprovalUse `json:"approval,omitempty"`
}

// CodeSigningCSRAuthorized records the approval one certificate request of a
// key consumed. SubjectSHA256 is the digest of the requested common name.
type CodeSigningCSRAuthorized struct {
	KeyID         string                     `json:"key_id"`
	SubjectSHA256 string                     `json:"subject_sha256"`
	RequestedBy   string                     `json:"requested_by"`
	Approval      store.OperationApprovalUse `json:"approval"`
}

// CodeSigningKeyAdminApprovalKind and the actions below name the approvals the
// key-administration routes consume (C0374).
const (
	CodeSigningKeyAdminApprovalKind = "code_signing"
	CodeSigningKeyActionCSR         = "csr"
	CodeSigningKeyActionAttach      = "attach_certificate"
	// CodeSigningKeyActionIssueCertificate covers the request the key signs, the CA's issuance
	// and the attachment as one approved command.
	CodeSigningKeyActionIssueCertificate = "issue_certificate"
	CodeSigningKeyActionDetach           = "detach_certificate"
	CodeSigningKeyActionDisable          = "disable_key"
	CodeSigningKeyActionEnable           = "enable_key"
	CodeSigningKeyActionCreate           = "create_key"
	// CodeSigningKeyActionExchange covers the new key, its certificate and the old key's end.
	CodeSigningKeyActionExchange = "exchange_key"
)

// CodeSigningKeyCreated names a key that the signer holds. Everything in it is public.
type CodeSigningKeyCreated struct {
	KeyID        string                      `json:"key_id"`
	Algorithm    string                      `json:"algorithm"`
	SignerHandle string                      `json:"signer_handle"`
	PublicKeyDER []byte                      `json:"public_key_der"`
	Replaces     string                      `json:"replaces,omitempty"`
	CreatedBy    string                      `json:"created_by,omitempty"`
	Approval     *store.OperationApprovalUse `json:"approval,omitempty"`
}

// CodeSigningKeyRetired closes a key for signing.
type CodeSigningKeyRetired struct {
	KeyID      string `json:"key_id"`
	ReplacedBy string `json:"replaced_by"`
	Reason     string `json:"reason,omitempty"`
	RetiredBy  string `json:"retired_by,omitempty"`
}

// consumeCodeSigningKeyApproval consumes a key-administration approval in the
// projector's transaction, after checking it is one for the expected action.
func (p *Projector) consumeCodeSigningKeyApproval(ctx context.Context, tx pgx.Tx, event events.Event, use *store.OperationApprovalUse, action string) error {
	if use == nil {
		return nil
	}
	if use.ResourceKind != CodeSigningKeyAdminApprovalKind || use.Action != action || use.RequestID == "" || use.IntentDigest == "" {
		return fmt.Errorf("projections: %s carries an approval for another action", event.Type)
	}
	return p.store.ConsumeOperationApprovalTx(ctx, tx, event.TenantID, *use, event.ID, event.Time)
}

// CodeSigningTransparencyRecorded is the Rekor entry a signature landed in,
// as the log returned it and the Rekor handler verified it (P9-L2): the
// logged body (base64 of the hashedrekord the log stored), its position and
// time, the log's identity and its signed entry timestamp. All of it is
// public transparency-log content.
type CodeSigningTransparencyRecorded struct {
	OperationID          string `json:"operation_id"`
	EntryUUID            string `json:"entry_uuid"`
	LogIndex             int64  `json:"log_index"`
	LogID                string `json:"log_id"`
	IntegratedTime       int64  `json:"integrated_time"`
	Body                 string `json:"body"`
	SignedEntryTimestamp []byte `json:"signed_entry_timestamp"`
}

// CodeSigningOperationID is the privacy-safe operation identity for a raw API
// mutation key. Only the one-way reference enters the UUID derivation.
func CodeSigningOperationID(tenantID, idempotencyKey string) string {
	return store.CodeSigningOperationID(tenantID, idempotencyKey)
}

// LegacyCodeSigningOperationID retains the v1/v2 raw-key derivation.
func LegacyCodeSigningOperationID(tenantID, idempotencyKey string) string {
	return store.LegacyCodeSigningOperationID(tenantID, idempotencyKey)
}

// CodeSigningApprovalEventID is the sole target event allowed to consume the
// approval for a commanded operation.
func CodeSigningApprovalEventID(tenantID, operationID string) string {
	return uuid.NewSHA1(codeSigningApprovalEventNamespace,
		[]byte(tenantID+"\x00"+EventCodeSigningCommanded+"\x00"+operationID)).String()
}

// CodeSigningRequestBinding is the privacy-safe first-command key. It binds the
// complete plaintext command digest and the caller's raw idempotency key without
// persisting either plaintext personal data or a reusable raw key.
func CodeSigningRequestBinding(tenantID, requestHash, idempotencyKey string) string {
	binding, _ := CodeSigningRequestBindingFromRef(
		requestHash, store.CodeSigningIdempotencyKeyRef(tenantID, idempotencyKey),
	)
	return binding
}

// CodeSigningRequestBindingFromRef reproduces the existing first-command
// binding without recovering the raw mutation key.
func CodeSigningRequestBindingFromRef(requestHash, keyRef string) (string, error) {
	if !store.IsCodeSigningIdempotencyKeyRef(keyRef) {
		return "", errors.New("projections: code-signing idempotency key reference is invalid")
	}
	return crypto.SHA256Hex([]byte("trstctl:approved-code-signing-request:v1\x00" +
		requestHash + "\x00" + strings.TrimPrefix(keyRef, "sha256:"))), nil
}

// CodeSigningCommandSemanticDigest includes the randomized ciphertext and every
// operational command field. Approved v2 commands use a versioned privacy-stable
// basis shared with their SQL projection: raw and operation-bound key forms have
// the same digest, and time uses PostgreSQL's durable microsecond precision. The
// historical v2 digest remains available below solely for one-way compatibility
// with fences and rows committed by an older release. V3 normalizes only fields
// the authorized erasure transform may rewrite; exact allowed privacy shapes are
// still checked separately against the durable fence.
func CodeSigningCommandSemanticDigest(event events.Event, payload CodeSigningCommanded) (string, error) {
	if schemaVersionOf(event) == CodeSigningApprovalEventSchemaVersion && payload.Approval != nil {
		if event.Type != EventCodeSigningCommanded {
			return "", errors.New("projections: legacy approved code-signing event type is invalid")
		}
		keyDigest := ""
		switch {
		case LegacyCodeSigningOperationID(event.TenantID, payload.IdempotencyKey) == payload.OperationID:
			keyDigest = store.CodeSigningIdempotencyKeyDigest(event.TenantID, payload.IdempotencyKey)
		default:
			var ok bool
			keyDigest, ok = store.LegacyCodeSigningStorageKeyDigest(payload.IdempotencyKey, payload.OperationID)
			if !ok {
				return "", errors.New("projections: legacy approved code-signing key identity is invalid")
			}
		}
		return codesigningref.LegacyApprovedCommandSemanticDigest(codesigningref.LegacyApprovedCommandSemanticBasis{
			EventID: event.ID, TenantID: event.TenantID, EventTime: event.Time,
			OperationID: payload.OperationID, KeyDigest: keyDigest, Mode: payload.Mode,
			RequestHash: payload.RequestHash, SealedCommand: payload.SealedCommand,
			ApprovalRequestID:    payload.Approval.RequestID,
			ApprovalIntentDigest: payload.Approval.IntentDigest,
		})
	}
	return codeSigningHistoricalSemanticDigest(event, payload)
}

// LegacyCodeSigningHistoricalSemanticDigest reproduces the pre-privacy v2
// semantic format byte-for-byte. Callers may use it only to prove that an older
// durable row or fence is the predecessor of the canonical digest above.
func LegacyCodeSigningHistoricalSemanticDigest(event events.Event, payload CodeSigningCommanded) (string, error) {
	if schemaVersionOf(event) != CodeSigningApprovalEventSchemaVersion || payload.Approval == nil {
		return "", errors.New("projections: historical code-signing semantic compatibility requires approved schema v2")
	}
	return codeSigningHistoricalSemanticDigest(event, payload)
}

func codeSigningHistoricalSemanticDigest(event events.Event, payload CodeSigningCommanded) (string, error) {
	normalized := payload
	if payload.Approval != nil {
		use := *payload.Approval
		use.Requester = ""
		use.Reason = ""
		use.EvidenceRefs = nil
		normalized.Approval = &use
	}
	var actor *events.Actor
	if event.Actor != nil {
		copyActor := *event.Actor
		copyActor.Subject = ""
		copyActor.Roles = append([]string(nil), event.Actor.Roles...)
		if schemaVersionOf(event) >= CodeSigningPrivacySafeEventSchemaVersion {
			for i := range copyActor.Roles {
				copyActor.Roles[i] = ""
			}
		}
		actor = &copyActor
	}
	domain := "trstctl:approved-code-signing-event:v1\x00"
	if schemaVersionOf(event) >= CodeSigningPrivacySafeEventSchemaVersion {
		if err := validatePrivacySafeCodeSigningCommand(payload); err != nil {
			return "", err
		}
		normalized.IdempotencyKey = ""
		domain = "trstctl:approved-code-signing-event:v2\x00"
	}
	basis := struct {
		ID            string               `json:"id"`
		Type          string               `json:"type"`
		TenantID      string               `json:"tenant_id"`
		Time          time.Time            `json:"time"`
		SchemaVersion int                  `json:"schema_version"`
		Actor         *events.Actor        `json:"actor,omitempty"`
		Payload       CodeSigningCommanded `json:"payload"`
	}{event.ID, event.Type, event.TenantID, event.Time.UTC(), schemaVersionOf(event), actor, normalized}
	raw, err := json.Marshal(basis)
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(append([]byte(domain), raw...)), nil
}

func validatePrivacySafeCodeSigningCommand(payload CodeSigningCommanded) error {
	if payload.IdempotencyKey != "" || !store.IsCodeSigningIdempotencyKeyRef(payload.IdempotencyKeyRef) {
		return errors.New("projections: privacy-safe code-signing command carries an invalid key reference")
	}
	expectedBinding, err := CodeSigningRequestBindingFromRef(payload.RequestHash, payload.IdempotencyKeyRef)
	if err != nil || payload.RequestBinding != expectedBinding {
		return errors.New("projections: privacy-safe code-signing command request binding differs")
	}
	return nil
}

// CodeSigningNotLogged is the transparency state of a signature made while
// transparency logging was off: it is in no log, by configuration.
const CodeSigningNotLogged = "not_logged"

type CodeSigningCompleted struct {
	OperationID      string          `json:"operation_id"`
	RequestHash      string          `json:"request_hash"`
	Response         json.RawMessage `json:"response"`
	RekorDestination string          `json:"rekor_destination"`
	RekorPayload     json.RawMessage `json:"rekor_payload,omitempty"`
	EphemeralHandle  string          `json:"ephemeral_handle,omitempty"`
	// Transparency is CodeSigningNotLogged when nothing is published; the
	// Rekor fields are then empty.
	Transparency string `json:"transparency,omitempty"`
}

type CodeSigningFailed struct {
	OperationID     string `json:"operation_id"`
	Error           string `json:"error"`
	EphemeralHandle string `json:"ephemeral_handle,omitempty"`
}

func init() {
	for _, eventType := range []string{
		EventCodeSigningCommanded,
		EventCodeSigningCompleted,
		EventCodeSigningCompletedNotLogged,
		EventCodeSigningFailed,
		EventCodeSigningEphemeralDestroyed,
		EventCodeSigningCertificateAttached,
		EventCodeSigningCertificateDetached,
		EventCodeSigningCSRAuthorized,
		EventCodeSigningCertificateRequestAuthorized,
		EventCodeSigningKeyDisabled,
		EventCodeSigningKeyEnabled,
		EventCodeSigningKeyCreated,
		EventCodeSigningKeyRetired,
		EventCodeSigningTransparencyRecorded,
	} {
		knownSchemaVersions[eventType] = map[int]bool{1: true}
	}
	knownSchemaVersions[EventCodeSigningCommanded][CodeSigningApprovalEventSchemaVersion] = true
	knownSchemaVersions[EventCodeSigningCommanded][CodeSigningPrivacySafeEventSchemaVersion] = true
}

func (p *Projector) resolveApprovedCodeSigningFenceUseTx(
	ctx context.Context,
	tx pgx.Tx,
	event events.Event,
	payload *CodeSigningCommanded,
) (string, error) {
	fence, currentUse, privacyRewritten, err := p.store.LockApprovedTargetFenceTx(ctx, tx,
		event.TenantID, store.ApprovedTargetCodeSigningCommand, payload.OperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	semantic, err := CodeSigningCommandSemanticDigest(event, *payload)
	if err != nil {
		return "", err
	}
	if semantic != fence.SemanticDigest {
		compatible := false
		if schemaVersionOf(event) == CodeSigningApprovalEventSchemaVersion {
			historical, historicalErr := LegacyCodeSigningHistoricalSemanticDigest(event, *payload)
			if historicalErr != nil {
				return "", historicalErr
			}
			compatible = historical == fence.SemanticDigest
		}
		if !compatible {
			return "", fmt.Errorf("%w: retained approved code-signing command differs from durable fence", store.ErrIdempotencyConflict)
		}
	}
	if !privacyRewritten {
		if !reflect.DeepEqual(event.Actor, fence.Actor) {
			return "", fmt.Errorf("%w: retained approved code-signing actor differs from durable fence", store.ErrIdempotencyConflict)
		}
		return fence.SemanticDigest, nil
	}
	var original CodeSigningCommanded
	if err := json.Unmarshal(fence.Payload, &original); err != nil {
		return "", fmt.Errorf("projections: decode approved code-signing fence: %w", err)
	}
	if original.Approval == nil || payload.Approval == nil {
		return "", fmt.Errorf("%w: approved code-signing privacy recovery lacks authority", store.ErrApprovalDrifted)
	}
	if err := store.ValidateApprovedTargetActorPrivacyRewrite(event.TenantID,
		fence.Actor, currentUse.Requester, event.Actor, original.Approval.Requester); err != nil {
		return "", fmt.Errorf("%w: approved code-signing actor privacy recovery differs", err)
	}
	if err := store.ValidateApprovedTargetPrivacyRewrite(event.TenantID,
		*original.Approval, currentUse, *payload.Approval); err != nil {
		return "", fmt.Errorf("%w: approved code-signing privacy recovery differs", err)
	}
	payload.Approval = &currentUse
	return fence.SemanticDigest, nil
}

func (p *Projector) applyCodeSigningTx(ctx context.Context, tx pgx.Tx, event events.Event) (bool, error) {
	switch event.Type {
	case EventCodeSigningCommanded:
		var payload CodeSigningCommanded
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		version := schemaVersionOf(event)
		if payload.OperationID == "" || payload.RequestHash == "" || len(payload.SealedCommand) == 0 || (payload.Mode != "key" && payload.Mode != "keyless") {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		privacySafe := version == CodeSigningPrivacySafeEventSchemaVersion
		if privacySafe {
			if err := validatePrivacySafeCodeSigningCommand(payload); err != nil {
				return true, err
			}
			if !event.Time.Equal(event.Time.UTC().Truncate(time.Microsecond)) {
				return true, fmt.Errorf("%w: privacy-safe code-signing event time is not PostgreSQL-exact", store.ErrIdempotencyConflict)
			}
		} else if payload.IdempotencyKey == "" || payload.IdempotencyKeyRef != "" || payload.RequestBinding != "" {
			return true, fmt.Errorf("projections: %s legacy payload key shape is invalid", event.Type)
		}
		if hasApproval := payload.Approval != nil; (version == 1 && hasApproval) ||
			(version == CodeSigningApprovalEventSchemaVersion && !hasApproval) {
			return true, fmt.Errorf("projections: %s approval payload/schema mismatch", event.Type)
		}
		approvedCommand := payload.Approval != nil
		var storedIdempotencyKey string
		expectedOperationID := payload.OperationID
		expectedResourceID := ""
		legacyRawKey := false
		if privacySafe {
			storedIdempotencyKey = payload.IdempotencyKeyRef
			expectedOperationID = store.CodeSigningOperationIDFromRef(event.TenantID, payload.IdempotencyKeyRef)
			var err error
			expectedResourceID, err = store.CodeSigningApprovalResourceIDFromRef(payload.RequestHash, payload.IdempotencyKeyRef)
			if err != nil {
				return true, err
			}
		} else if LegacyCodeSigningOperationID(event.TenantID, payload.IdempotencyKey) == payload.OperationID {
			legacyRawKey = true
			expectedResourceID = store.CodeSigningApprovalResourceID(event.TenantID, payload.RequestHash, payload.IdempotencyKey)
			storedIdempotencyKey = store.LegacyCodeSigningStorageKey(event.TenantID, payload.OperationID, payload.IdempotencyKey)
		} else if store.IsLegacyCodeSigningStorageKey(payload.IdempotencyKey, payload.OperationID) {
			// Privacy erasure may replace a subject-bearing v1/v2 API key only
			// with the exact historical operation-bound storage identity. The
			// operation UUID remains byte-identical, while rebuilt SQL never
			// needs to retain or serve the raw key.
			storedIdempotencyKey = payload.IdempotencyKey
			if payload.Approval != nil {
				var err error
				expectedResourceID, err = store.CodeSigningApprovalResourceIDForOperation(
					event.TenantID, payload.OperationID, payload.RequestHash,
					payload.IdempotencyKey, payload.Approval.ResourceID,
				)
				if err != nil {
					return true, err
				}
			}
		} else {
			return true, fmt.Errorf("%w: legacy code-signing command operation/key identity changed", store.ErrIdempotencyConflict)
		}
		if payload.OperationID != expectedOperationID {
			return true, fmt.Errorf("%w: code-signing command operation identity changed", store.ErrIdempotencyConflict)
		}
		fenceSemanticDigest := ""
		if approvedCommand {
			var fenceErr error
			fenceSemanticDigest, fenceErr = p.resolveApprovedCodeSigningFenceUseTx(ctx, tx, event, &payload)
			if fenceErr != nil {
				return true, fenceErr
			}
			if event.ID != CodeSigningApprovalEventID(event.TenantID, expectedOperationID) ||
				payload.Approval.ResourceKind != "code_signing" || payload.Approval.ResourceID != expectedResourceID ||
				payload.Approval.Action != "sign" || payload.Approval.FromState != "" ||
				payload.Approval.ToState != "" || payload.Approval.TargetVersion != 0 || payload.Approval.Issuance != nil {
				return true, fmt.Errorf("%w: code-signing approved command identity changed", store.ErrApprovalDrifted)
			}
		}
		command, err := json.Marshal(CodeSigningCommandReference{OperationID: payload.OperationID})
		if err != nil {
			return true, err
		}
		semanticDigest := ""
		historicalSemanticDigest := ""
		sourceEventID := ""
		if approvedCommand {
			semanticDigest, err = CodeSigningCommandSemanticDigest(event, payload)
			if err != nil {
				return true, err
			}
			if version == CodeSigningApprovalEventSchemaVersion && legacyRawKey {
				historicalSemanticDigest, err = LegacyCodeSigningHistoricalSemanticDigest(event, payload)
				if err != nil {
					return true, err
				}
			}
			sourceEventID = event.ID
		}
		if err := p.store.ApplyCodeSigningIntentTx(ctx, tx, store.CodeSigningOperation{
			TenantID: event.TenantID, OperationID: payload.OperationID,
			IdempotencyKey: storedIdempotencyKey, Mode: payload.Mode,
			RequestHash: payload.RequestHash, SealedCommand: payload.SealedCommand,
			Status: "queued", CreatedAt: event.Time, UpdatedAt: event.Time,
			Approval: payload.Approval, SourceEventID: sourceEventID,
			SemanticDigest: semanticDigest, HistoricalSemanticDigest: historicalSemanticDigest,
		}, command); err != nil {
			return true, err
		}
		if approvedCommand {
			if fenceSemanticDigest == "" {
				fenceSemanticDigest = semanticDigest
			}
			return true, p.store.CompleteApprovedTargetFenceTx(ctx, tx, event.TenantID,
				store.ApprovedTargetCodeSigningCommand, payload.OperationID,
				event.ID, event.Type, schemaVersionOf(event), event.Time, []byte(fenceSemanticDigest))
		}
		return true, nil
	case EventCodeSigningCompleted, EventCodeSigningCompletedNotLogged:
		var payload CodeSigningCompleted
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		publishes := payload.RekorDestination != "" && len(payload.RekorPayload) != 0
		notLogged := payload.Transparency == CodeSigningNotLogged && payload.RekorDestination == "" && len(payload.RekorPayload) == 0
		if payload.OperationID == "" || payload.RequestHash == "" || len(payload.Response) == 0 || publishes == notLogged ||
			event.Type == EventCodeSigningCompletedNotLogged && publishes {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		return true, p.store.ApplyCodeSigningCompletedTx(ctx, tx, event.TenantID,
			payload.OperationID, payload.RequestHash, payload.Response,
			payload.RekorDestination, payload.RekorPayload, payload.EphemeralHandle,
			event.Time)
	case EventCodeSigningFailed:
		var payload CodeSigningFailed
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if payload.OperationID == "" || payload.Error == "" {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		return true, p.store.ApplyCodeSigningFailedTx(ctx, tx, event.TenantID,
			payload.OperationID, payload.Error, payload.EphemeralHandle, event.Time)
	case EventCodeSigningEphemeralDestroyed:
		var payload CodeSigningCommandReference
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if payload.OperationID == "" {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		return true, p.store.ApplyCodeSigningCleanupCompletedTx(ctx, tx, event.TenantID,
			payload.OperationID, event.Time)
	case EventCodeSigningCertificateAttached:
		var payload CodeSigningCertificateAttached
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if strings.TrimSpace(payload.KeyID) == "" || len(payload.ChainDER) == 0 || len(payload.ChainDER) > 10 ||
			len(payload.LeafFingerprint) != 64 || payload.NotAfter.IsZero() {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := p.consumeCodeSigningKeyApproval(ctx, tx, event, payload.Approval, CodeSigningKeyActionAttach); err != nil {
			return true, err
		}
		return true, p.store.ApplyCodeSigningKeyCertificateAttachedTx(ctx, tx, store.CodeSigningKeyCertificate{
			TenantID: event.TenantID, KeyID: payload.KeyID, ChainDER: payload.ChainDER,
			LeafFingerprint: strings.ToLower(payload.LeafFingerprint), NotAfter: payload.NotAfter,
			AttachedBy: payload.AttachedBy, AttachedAt: event.Time,
		}, event.Sequence)
	case EventCodeSigningCertificateDetached:
		var payload CodeSigningCertificateDetached
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if strings.TrimSpace(payload.KeyID) == "" || len(payload.LeafFingerprint) != 64 {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		if err := p.consumeCodeSigningKeyApproval(ctx, tx, event, payload.Approval, CodeSigningKeyActionDetach); err != nil {
			return true, err
		}
		return true, p.store.ApplyCodeSigningKeyCertificateDetachedTx(ctx, tx, event.TenantID, payload.KeyID,
			strings.ToLower(payload.LeafFingerprint), payload.DetachedBy, event.Time, event.Sequence)
	case EventCodeSigningKeyDisabled, EventCodeSigningKeyEnabled:
		var payload CodeSigningKeyStateChanged
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if strings.TrimSpace(payload.KeyID) == "" || len(payload.Reason) > 500 {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		action, disabled := CodeSigningKeyActionEnable, false
		if event.Type == EventCodeSigningKeyDisabled {
			action, disabled = CodeSigningKeyActionDisable, true
		}
		if err := p.consumeCodeSigningKeyApproval(ctx, tx, event, payload.Approval, action); err != nil {
			return true, err
		}
		return true, p.store.ApplyCodeSigningKeyStateTx(ctx, tx, store.CodeSigningKeyState{
			TenantID: event.TenantID, KeyID: payload.KeyID, Disabled: disabled, Reason: payload.Reason,
			ChangedBy: payload.ChangedBy, ChangedAt: event.Time,
		}, event.Sequence)
	case EventCodeSigningKeyCreated:
		return true, p.applyCodeSigningKeyCreatedTx(ctx, tx, event)
	case EventCodeSigningKeyRetired:
		var payload CodeSigningKeyRetired
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if strings.TrimSpace(payload.KeyID) == "" || strings.TrimSpace(payload.ReplacedBy) == "" || len(payload.Reason) > 500 {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		return true, p.store.ApplyCodeSigningKeyRetiredTx(ctx, tx, store.CodeSigningKey{
			TenantID: event.TenantID, KeyID: payload.KeyID, RetiredAt: &event.Time, RetiredBy: payload.RetiredBy,
			RetiredReason: payload.Reason, ReplacedBy: payload.ReplacedBy,
		}, event.Sequence)
	case EventCodeSigningCSRAuthorized, EventCodeSigningCertificateRequestAuthorized:
		var payload CodeSigningCSRAuthorized
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if strings.TrimSpace(payload.KeyID) == "" || len(payload.SubjectSHA256) != 64 {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		action := CodeSigningKeyActionCSR
		if event.Type == EventCodeSigningCertificateRequestAuthorized {
			action = CodeSigningKeyActionIssueCertificate
		}
		return true, p.consumeCodeSigningKeyApproval(ctx, tx, event, &payload.Approval, action)
	case EventCodeSigningTransparencyRecorded:
		var payload CodeSigningTransparencyRecorded
		if err := decode(event, &payload); err != nil {
			return true, err
		}
		if strings.TrimSpace(payload.OperationID) == "" || strings.TrimSpace(payload.EntryUUID) == "" || payload.LogIndex < 0 ||
			payload.IntegratedTime <= 0 || strings.TrimSpace(payload.LogID) == "" || payload.Body == "" || len(payload.SignedEntryTimestamp) == 0 {
			return true, fmt.Errorf("projections: %s payload is incomplete", event.Type)
		}
		return true, p.store.ApplyCodeSigningTransparencyRecordedTx(ctx, tx, store.CodeSigningTransparencyEntry{
			TenantID: event.TenantID, OperationID: payload.OperationID, EntryUUID: strings.ToLower(payload.EntryUUID),
			LogIndex: payload.LogIndex, LogID: strings.ToLower(payload.LogID), IntegratedTime: payload.IntegratedTime,
			Body: payload.Body, SignedEntryTimestamp: payload.SignedEntryTimestamp, RecordedAt: event.Time,
		}, event.Sequence)
	default:
		return false, nil
	}
}

func (p *Projector) applyCodeSigningKeyCreatedTx(ctx context.Context, tx pgx.Tx, event events.Event) error {
	var payload CodeSigningKeyCreated
	if err := decode(event, &payload); err != nil {
		return err
	}
	if strings.TrimSpace(payload.KeyID) == "" || strings.TrimSpace(payload.SignerHandle) == "" ||
		payload.Algorithm == "" || len(payload.PublicKeyDER) == 0 {
		return fmt.Errorf("projections: %s payload is incomplete", event.Type)
	}
	action := CodeSigningKeyActionCreate
	if payload.Replaces != "" {
		action = CodeSigningKeyActionExchange
	}
	if err := p.consumeCodeSigningKeyApproval(ctx, tx, event, payload.Approval, action); err != nil {
		return err
	}
	return p.store.ApplyCodeSigningKeyCreatedTx(ctx, tx, store.CodeSigningKey{
		TenantID: event.TenantID, KeyID: payload.KeyID, Algorithm: payload.Algorithm, SignerHandle: payload.SignerHandle,
		PublicKeyDER: payload.PublicKeyDER, CreatedBy: payload.CreatedBy, CreatedAt: &event.Time, Replaces: payload.Replaces,
	}, event.Sequence)
}
