// SPDX-License-Identifier: BUSL-1.1

package eventprivacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
)

const (
	EventRequested = "tenant.event_protection.requested"
	EventActivated = "tenant.event_protection.activated"
	EventDestroyed = "tenant.event_protection.key_destroyed"
)

var ErrSource = errors.New("event privacy: invalid retained protection authority")

type Requested struct {
	RegistrationIdentity string `json:"registration_identity"`
	OperationID          string `json:"operation_id"`
	KeyID                string `json:"key_id"`
	RetentionNanos       int64  `json:"retention_ns"`
}

// Activation schema versions (C0543, M0067). Version 1 names the retained
// request by its raw stream position as well as its event ID. That position is a
// deployment-wide counter inside a plaintext event a tenant can read, so version
// 2 omits it: the request is found by its event ID and its position is read from
// the log itself. Version 1 stays valid forever (retained history).
const (
	ActivatedSchemaV1 = 1
	ActivatedSchemaV2 = 2
	// ActivatedSchemaVersion is the version writers emit.
	ActivatedSchemaVersion = ActivatedSchemaV2
)

// ControlSchemaVersionKnown reports whether a control event of eventType may be
// stored at schemaVersion: every control is version 1, and an activation may
// also be version 2.
func ControlSchemaVersionKnown(eventType string, schemaVersion int) bool {
	return schemaVersion == 1 || (eventType == EventActivated && schemaVersion == ActivatedSchemaV2)
}

// Activated is the decoded activation. SchemaVersion (not part of the wire
// bytes) selects the closed encoding: version 1 requires RequestedSequence,
// version 2 forbids it. The zero value of SchemaVersion encodes as version 1.
type Activated struct {
	RegistrationIdentity string                           `json:"registration_identity"`
	OperationID          string                           `json:"operation_id"`
	KeyID                string                           `json:"key_id"`
	RetentionNanos       int64                            `json:"retention_ns"`
	RequestedEventID     string                           `json:"requested_event_id"`
	RequestedSequence    uint64                           `json:"requested_sequence"`
	RequestedAt          time.Time                        `json:"requested_at"`
	Creation             eventprotect.KeyCreationEvidence `json:"creation"`
	SchemaVersion        int                              `json:"-"`
}

// ActivatedV2 is the wire shape of activation schema version 2: no stream
// position of any kind.
type ActivatedV2 struct {
	RegistrationIdentity string                           `json:"registration_identity"`
	OperationID          string                           `json:"operation_id"`
	KeyID                string                           `json:"key_id"`
	RetentionNanos       int64                            `json:"retention_ns"`
	RequestedEventID     string                           `json:"requested_event_id"`
	RequestedAt          time.Time                        `json:"requested_at"`
	Creation             eventprotect.KeyCreationEvidence `json:"creation"`
}

// Wire returns the closed canonical bytes of the activation at its version.
func (activation Activated) Wire() ([]byte, error) {
	switch activation.SchemaVersion {
	case 0, ActivatedSchemaV1:
		if activation.RequestedSequence == 0 {
			return nil, ErrSource
		}
		return json.Marshal(activation)
	case ActivatedSchemaV2:
		if activation.RequestedSequence != 0 {
			return nil, ErrSource
		}
		return json.Marshal(ActivatedV2{
			RegistrationIdentity: activation.RegistrationIdentity, OperationID: activation.OperationID, KeyID: activation.KeyID,
			RetentionNanos: activation.RetentionNanos, RequestedEventID: activation.RequestedEventID,
			RequestedAt: activation.RequestedAt, Creation: activation.Creation,
		})
	default:
		return nil, ErrSource
	}
}

// NamesRequest reports whether the activation binds exactly the retained
// request event: the same event ID and time and, at version 1, the same raw
// position. A version 2 activation takes the position from the retained event,
// so it carries none to compare. The caller still proves the request precedes
// the activation in the log.
func (activation Activated) NamesRequest(request events.EnvelopeMetadata) bool {
	if request.Type != EventRequested || request.Sequence == 0 || activation.RequestedEventID != request.ID || !activation.RequestedAt.Equal(request.Time) {
		return false
	}
	if activation.SchemaVersion == ActivatedSchemaV2 {
		return activation.RequestedSequence == 0
	}
	return activation.RequestedSequence == request.Sequence
}

func decodeActivated(version int, wire []byte) (Activated, error) {
	switch version {
	case ActivatedSchemaV1:
		var activation Activated
		if decodeControl(wire, &activation) != nil {
			return Activated{}, ErrSource
		}
		activation.SchemaVersion = ActivatedSchemaV1
		return activation, nil
	case ActivatedSchemaV2:
		// Unknown fields (a raw requested_sequence among them) change the
		// canonical re-encoding, so decodeControl refuses them.
		var body ActivatedV2
		if decodeControl(wire, &body) != nil {
			return Activated{}, ErrSource
		}
		return Activated{
			RegistrationIdentity: body.RegistrationIdentity, OperationID: body.OperationID, KeyID: body.KeyID,
			RetentionNanos: body.RetentionNanos, RequestedEventID: body.RequestedEventID,
			RequestedAt: body.RequestedAt, Creation: body.Creation, SchemaVersion: ActivatedSchemaV2,
		}, nil
	default:
		return Activated{}, ErrSource
	}
}

type Destroyed struct {
	JWS string `json:"jws"`
}

func validIdentity(identity string) bool {
	return identity != "" && len(identity) <= 512 && utf8.ValidString(identity) &&
		strings.TrimSpace(identity) == identity && !strings.ContainsFunc(identity, unicode.IsControl)
}

func NewRequested(tenantID, registration string, retention time.Duration) (Requested, error) {
	tenant, err := uuid.Parse(tenantID)
	if err != nil || tenant == uuid.Nil || !validIdentity(registration) || retention <= 0 {
		return Requested{}, ErrSource
	}
	tenantID = tenant.String()
	operation := crypto.UUIDv5OID([]byte("trstctl.event-protection.v1\x00" + tenantID + "\x00" + registration))
	return Requested{RegistrationIdentity: registration, OperationID: operation, KeyID: operation, RetentionNanos: int64(retention)}, nil
}

func RequestedEventID(request Requested) string { return request.OperationID + ":requested" }

// Control records have one closed canonical encoding and contain no private
// key, subject or user-supplied diagnostic. This decoder validates syntax;
// retained parent events and independent key readback still grant authority.
func decodeControl(wire []byte, target any) error {
	if len(wire) == 0 || len(wire) > 16<<10 || json.Unmarshal(wire, target) != nil {
		return ErrSource
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(wire, canonical) {
		return ErrSource
	}
	return nil
}

func ParseRequested(tenantID string, wire []byte) (Requested, error) {
	var request Requested
	if decodeControl(wire, &request) != nil {
		return Requested{}, ErrSource
	}
	expected, err := NewRequested(tenantID, request.RegistrationIdentity, time.Duration(request.RetentionNanos))
	if err != nil || expected != request {
		return Requested{}, ErrSource
	}
	return request, nil
}

func (activation Activated) Requested() Requested {
	return Requested{RegistrationIdentity: activation.RegistrationIdentity, OperationID: activation.OperationID, KeyID: activation.KeyID, RetentionNanos: activation.RetentionNanos}
}

func ParseActivated(event eventspec.Event) (Activated, error) {
	return parseActivated(event, true)
}

func parseActivated(event eventspec.Event, retained bool) (Activated, error) {
	if event.Type == EventActivated && event.SchemaVersion > ActivatedSchemaV2 {
		// A newer binary wrote a shape this one cannot judge: refuse it by type
		// so a caller can tell it from a malformed activation, never read it.
		return Activated{}, fmt.Errorf("%w: %w", ErrSource, &eventspec.UnknownSchemaVersionError{
			Family: "eventprivacy", Type: EventActivated, Version: event.SchemaVersion, Known: ActivatedSchemaV2})
	}
	if event.Type != EventActivated || !ControlSchemaVersionKnown(EventActivated, event.SchemaVersion) || event.Actor != nil || event.Protection != nil || event.SensitiveErased {
		return Activated{}, ErrSource
	}
	activation, err := decodeActivated(event.SchemaVersion, event.Data)
	if err != nil {
		return Activated{}, ErrSource
	}
	tenant, err := uuid.Parse(event.TenantID)
	if err != nil || tenant == uuid.Nil {
		return Activated{}, ErrSource
	}
	event.TenantID = tenant.String()
	expected, err := NewRequested(event.TenantID, activation.RegistrationIdentity, time.Duration(activation.RetentionNanos))
	if err != nil || expected != activation.Requested() || event.ID != activation.KeyID ||
		activation.RequestedEventID != RequestedEventID(expected) ||
		(activation.SchemaVersion == ActivatedSchemaV1 && activation.RequestedSequence == 0) ||
		(retained && (event.Sequence == 0 || (activation.SchemaVersion == ActivatedSchemaV1 && activation.RequestedSequence >= event.Sequence))) || activation.RequestedAt.IsZero() ||
		activation.Creation.Ref.TenantID != event.TenantID || activation.Creation.Ref.ID != activation.KeyID ||
		activation.Creation.Digest() == "" || activation.Creation.CreatedAt.Before(activation.RequestedAt) ||
		event.Time.Before(activation.Creation.CreatedAt) {
		return Activated{}, ErrSource
	}
	return activation, nil
}

func ParseDestroyed(event eventspec.Event) (Destroyed, error) {
	var destroyed Destroyed
	if event.Type != EventDestroyed || event.SchemaVersion != 1 || event.Actor != nil || event.Protection != nil || event.SensitiveErased ||
		decodeControl(event.Data, &destroyed) != nil || len(destroyed.JWS) == 0 || len(destroyed.JWS) > 12<<10 {
		return Destroyed{}, ErrSource
	}
	return destroyed, nil
}
