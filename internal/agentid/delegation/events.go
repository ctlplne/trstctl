// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"encoding/json"
	"fmt"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
)

// Ledger event types for the AGID delegation lifecycle, carried on the AN-2 event
// log. Dotted-lowercase per repo convention (cf. "issuer.created"). This card defines
// the event TYPES and their versioned encode/decode only; the issuance / attestation
// / refusal / revocation projections and their DDL land in AGID-02.
const (
	// TypeRootAnchorRegistered is the immutable first-writer trust tuple that
	// rebuilds the tenant registry after PostgreSQL read-model loss.
	TypeRootAnchorRegistered = "agent.root_anchor.registered"
	// TypeRootAnchorUnprovisioned retains a pre-event SQL trust tuple whose
	// isolated signer explicitly reported absent. It is historical evidence and
	// a first-writer fence, never a grant of signer authority.
	TypeRootAnchorUnprovisioned               = "agent.root_anchor.unprovisioned"
	RootAnchorUnprovisionedReasonSignerAbsent = "signer_absent"
	// TypeAttestorRegistered is the immutable first-writer binding of a tenant's
	// attestor key ID to its public key and attestation method. It rebuilds the
	// tenant attestor registry after PostgreSQL read-model loss.
	TypeAttestorRegistered = "agent.attestor.registered"
	// TypeDelegationRecorded records that a signed delegation record was appended to
	// a chain (the delegator conferred a no-broader authority set on a delegate).
	TypeDelegationRecorded = "agent.delegation.recorded"
	// TypeIssuanceRecorded records that an agent credential was issued for a subject,
	// binding a digest of the verified delegation chain. (Issuance itself, and the
	// in-signer verification that precedes it, is AGID-04; this is the ledger fact.)
	TypeIssuanceRecorded = "agent.issuance.recorded"
	// TypeIssuanceReserved is written before the signer is asked to mint
	// (C0278, C0279): the issuance and a digest of what the signer is given.
	// A reservation with no agent.issuance.recorded after it is a mint that
	// may have happened and was not recorded.
	TypeIssuanceReserved = "agent.issuance.reserved"
	// TypeRefusalRecorded records a signer's signed refusal of an issuance, naming the
	// failed check (INV-A1's signed refusal artifact is produced in AGID-04; this is
	// its ledger event type).
	TypeRefusalRecorded = "agent.refusal.recorded"
	// TypeRevocationDirective records a revocation directive against a subject and the
	// watermark of the determining projection (the cascade itself is AGID-10/11).
	TypeRevocationDirective = "agent.revocation.directive"
)

// Baseline (v1) payload-shape versions for each type (SCHEMA-001). Bump the
// producer's version when a type's payload shape changes; Decode dispatches on
// (Type, SchemaVersion). An unknown event TYPE decodes to Unknown (a forward-
// compatible skip). A known type at a newer-than-known version is REJECTED with
// eventspec.ErrUnknownSchemaVersion: a revocation directive or a delegation edge
// that an older replica skipped would fail open, so it must stop instead.
const (
	RootAnchorRegisteredSchemaV1    = 1
	RootAnchorUnprovisionedSchemaV1 = 1
	AttestorRegisteredSchemaV1      = 1
	DelegationRecordedSchemaV1      = 1
	IssuanceRecordedSchemaV1        = 1
	IssuanceReservedSchemaV1        = 1
	RefusalRecordedSchemaV1         = 1
	RevocationDirectiveSchemaV1     = 1
	// RevocationDirectiveSchemaV2 names the determining watermark by the
	// tenant's keyed stream reference instead of the raw event sequence (C0543).
	RevocationDirectiveSchemaV2 = 2
)

// Payload is a decoded, typed delegation-lifecycle event payload.
type Payload interface{ isDelegationPayload() }

// RootAnchorRegisteredV1 carries public trust material only. The signer keeps
// private keys outside the control plane and independently verifies this tuple.
type RootAnchorRegisteredV1 struct {
	TenantID  string `json:"tenant_id"`
	KeyID     string `json:"key_id"`
	PublicDER []byte `json:"public_der"`
	AuthRef   string `json:"auth_ref"`
}

func (RootAnchorRegisteredV1) isDelegationPayload() {}

// RootAnchorUnprovisionedV1 preserves an old public tuple after an exact
// signer NotFound. It cannot authorize issuance until a new explicit operator
// registration confirms the matching tuple in the isolated signer after local
// operator provisioning.
type RootAnchorUnprovisionedV1 struct {
	TenantID  string `json:"tenant_id"`
	KeyID     string `json:"key_id"`
	PublicDER []byte `json:"public_der"`
	AuthRef   string `json:"auth_ref"`
	Reason    string `json:"reason"`
}

func (RootAnchorUnprovisionedV1) isDelegationPayload() {}

// RootAnchorEventID fixes one event identity per tenant/key slot. A retry with
// changed trust bytes must encounter the existing event and be refused.
func RootAnchorEventID(tenantID, keyID string) string {
	return crypto.UUIDv5OID([]byte("agent.root_anchor.registered.v1\x00" + tenantID + "\x00" + keyID))
}

// RootAnchorUnprovisionedEventID fences one historical observation per
// tenant/key. A retry with different bytes must not rewrite the record.
func RootAnchorUnprovisionedEventID(tenantID, keyID string) string {
	return crypto.UUIDv5OID([]byte("agent.root_anchor.unprovisioned.v1\x00" + tenantID + "\x00" + keyID))
}

// AttestorRegisteredV1 carries a tenant attestor's public key and the attestation
// method it vouches for. The attestor's private key stays with the attestation
// service that signs evidence; the signer only verifies against this public half.
type AttestorRegisteredV1 struct {
	TenantID  string `json:"tenant_id"`
	KeyID     string `json:"key_id"`
	Method    string `json:"method"`
	PublicDER []byte `json:"public_der"`
}

func (AttestorRegisteredV1) isDelegationPayload() {}

// AttestorEventID fixes one event identity per tenant/attestor key slot, so a retry
// with a changed key or method meets the existing event and is refused.
func AttestorEventID(tenantID, keyID string) string {
	return crypto.UUIDv5OID([]byte("agent.attestor.registered.v1\x00" + tenantID + "\x00" + keyID))
}

// DelegationRecordedV1 is the ledger announcement of an appended delegation record.
// RecordDigest is an opaque reference to the record (Record.Digest); the record's
// full structure and the authority set live in the record itself, not the event.
type DelegationRecordedV1 struct {
	TenantID       string `json:"tenant_id"`
	RecordDigest   []byte `json:"record_digest,omitempty"`
	DelegatorID    string `json:"delegator_id"`
	DelegateID     string `json:"delegate_id"`
	ParentDigest   []byte `json:"parent_digest,omitempty"`
	RootAnchor     bool   `json:"root_anchor,omitempty"`
	DepthRemaining uint32 `json:"depth_remaining"`
}

func (DelegationRecordedV1) isDelegationPayload() {}

// IssuanceRecordedV1 records issuance of an agent credential bound to a chain digest.
type IssuanceRecordedV1 struct {
	TenantID         string `json:"tenant_id"`
	IssuanceID       string `json:"issuance_id,omitempty"`
	CredentialID     string `json:"credential_id,omitempty"`
	CredentialDigest []byte `json:"credential_digest,omitempty"`
	SubjectID        string `json:"subject_id"`
	ChainDigest      []byte `json:"chain_digest,omitempty"`
}

// IssuanceReceiptEventID binds a queued receipt to exactly one issued credential.
// Length prefixes keep tenant and receipt boundaries unambiguous in the event index.
func IssuanceReceiptEventID(tenantID, issuanceID string) string {
	return fmt.Sprintf("agentid:issuance:%d:%s:%d:%s", len(tenantID), tenantID, len(issuanceID), issuanceID)
}

func (IssuanceRecordedV1) isDelegationPayload() {}

// IssuanceReservedV1 names an issuance the signer is about to be asked for.
// RequestDigest covers everything the signer verifies and binds (the chain
// and its preconditions, the agent-stack representation and the attestation),
// not the validity window, which a retry derives again.
type IssuanceReservedV1 struct {
	TenantID      string `json:"tenant_id"`
	IssuanceID    string `json:"issuance_id"`
	SubjectID     string `json:"subject_id"`
	RequestDigest []byte `json:"request_digest"`
	ReservedAt    int64  `json:"reserved_at"`
}

func (IssuanceReservedV1) isDelegationPayload() {}

// IssuanceReservationEventID is the one event ID of an issuance's reservation.
func IssuanceReservationEventID(tenantID, issuanceID string) string {
	return fmt.Sprintf("agentid:issuance-reserved:%d:%s:%d:%s", len(tenantID), tenantID, len(issuanceID), issuanceID)
}

// RefusalRecordedV1 records a signer's signed refusal naming the failed check.
type RefusalRecordedV1 struct {
	TenantID      string `json:"tenant_id"`
	SubjectID     string `json:"subject_id"`
	FailedCheck   string `json:"failed_check"`
	RequestDigest []byte `json:"request_digest,omitempty"`
	Signature     []byte `json:"signature,omitempty"`
}

func (RefusalRecordedV1) isDelegationPayload() {}

// RevocationDirectiveV1 records a revocation directive and the determining watermark.
type RevocationDirectiveV1 struct {
	TenantID  string `json:"tenant_id"`
	SubjectID string `json:"subject_id"`
	Reason    string `json:"reason,omitempty"`
	Watermark uint64 `json:"watermark"`
}

func (RevocationDirectiveV1) isDelegationPayload() {}

// RevocationDirectiveV2 is RevocationDirectiveV1 with the watermark carried as
// the tenant's keyed stream reference (C0543, M0067). The JSON field keeps its
// name; its meaning changed with the version: the raw watermark is a position
// in the event stream every tenant shares, so it counts everyone's activity and
// the tenant reads this event. This package cannot resolve the reference (the
// key lives with the control plane, which the signer must not link); the
// reader resolves it with projections.SequenceAt before it compares anything
// and passes the raw value to the fold. The revocation job rows and the signed
// aggregate evidence keep the raw watermark: they are not this event.
type RevocationDirectiveV2 struct {
	TenantID     string `json:"tenant_id"`
	SubjectID    string `json:"subject_id"`
	Reason       string `json:"reason,omitempty"`
	WatermarkRef uint64 `json:"watermark"`
}

func (RevocationDirectiveV2) isDelegationPayload() {}

// Unknown is returned for an event whose type is not a delegation type. It carries
// no projection effect; a projector skips it. The raw payload is preserved (Raw)
// so a newer producer's new event type cannot break replay. A known type at a
// newer schema version is not Unknown: Decode returns an error for it.
type Unknown struct {
	Type    string
	Version int
	Raw     []byte
}

func (Unknown) isDelegationPayload() {}

// Encode marshals a typed payload into an AN-2 event envelope, stamping the type and
// baseline schema version and propagating the tenant (AN-1). ID, Time, and Sequence
// are assigned by events.Log.Append.
func Encode(p Payload) (eventspec.Event, error) {
	switch v := p.(type) {
	case RootAnchorRegisteredV1:
		return marshalEvent(TypeRootAnchorRegistered, RootAnchorRegisteredSchemaV1, v.TenantID, v)
	case RootAnchorUnprovisionedV1:
		return marshalEvent(TypeRootAnchorUnprovisioned, RootAnchorUnprovisionedSchemaV1, v.TenantID, v)
	case AttestorRegisteredV1:
		return marshalEvent(TypeAttestorRegistered, AttestorRegisteredSchemaV1, v.TenantID, v)
	case DelegationRecordedV1:
		return marshalEvent(TypeDelegationRecorded, DelegationRecordedSchemaV1, v.TenantID, v)
	case IssuanceRecordedV1:
		return marshalEvent(TypeIssuanceRecorded, IssuanceRecordedSchemaV1, v.TenantID, v)
	case IssuanceReservedV1:
		return marshalEvent(TypeIssuanceReserved, IssuanceReservedSchemaV1, v.TenantID, v)
	case RefusalRecordedV1:
		return marshalEvent(TypeRefusalRecorded, RefusalRecordedSchemaV1, v.TenantID, v)
	case RevocationDirectiveV1:
		return marshalEvent(TypeRevocationDirective, RevocationDirectiveSchemaV1, v.TenantID, v)
	case RevocationDirectiveV2:
		return marshalEvent(TypeRevocationDirective, RevocationDirectiveSchemaV2, v.TenantID, v)
	default:
		return eventspec.Event{}, fmt.Errorf("delegation: cannot encode payload of type %T", p)
	}
}

func marshalEvent(typ string, ver int, tenant string, v any) (eventspec.Event, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return eventspec.Event{}, fmt.Errorf("delegation: marshal %s: %w", typ, err)
	}
	return eventspec.Event{Type: typ, TenantID: tenant, SchemaVersion: ver, Data: data}, nil
}

// newestVersion is the newest payload-shape version this build decodes for each
// known event type. Decode refuses anything newer (eventspec.ErrUnknownSchemaVersion).
// A type absent from it is unknown to this build and decodes to Unknown.
var newestVersion = map[string]int{
	TypeRootAnchorRegistered:    RootAnchorRegisteredSchemaV1,
	TypeRootAnchorUnprovisioned: RootAnchorUnprovisionedSchemaV1,
	TypeAttestorRegistered:      AttestorRegisteredSchemaV1,
	TypeDelegationRecorded:      DelegationRecordedSchemaV1,
	TypeIssuanceRecorded:        IssuanceRecordedSchemaV1,
	TypeIssuanceReserved:        IssuanceReservedSchemaV1,
	TypeRefusalRecorded:         RefusalRecordedSchemaV1,
	TypeRevocationDirective:     RevocationDirectiveSchemaV2,
}

// Decode returns the typed payload for an AN-2 event. Unknown event types decode
// to Unknown (skip/carry), never an error and never a panic. A known type at a
// schema version newer than this build knows is an error that satisfies
// errors.Is(err, eventspec.ErrUnknownSchemaVersion): the caller must stop or
// confine the tenant, never read past it. A malformed payload of a known
// type+version is an error.
func Decode(e eventspec.Event) (Payload, error) { return decode(e, newestVersion) }

// decode is Decode against a table of newest known versions, so a test can state
// what an earlier release's table refuses.
func decode(e eventspec.Event, newest map[string]int) (Payload, error) {
	ver := e.SchemaVersion
	if ver == 0 {
		ver = eventspec.DefaultSchemaVersion
	}
	if known, ok := newest[e.Type]; ok && ver > known {
		return nil, unknownSchemaVersion(e.Type, ver, known)
	}
	switch e.Type {
	case TypeRootAnchorRegistered:
		var p RootAnchorRegisteredV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeRootAnchorUnprovisioned:
		var p RootAnchorUnprovisionedV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeAttestorRegistered:
		var p AttestorRegisteredV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeDelegationRecorded:
		var p DelegationRecordedV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeIssuanceRecorded:
		var p IssuanceRecordedV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeIssuanceReserved:
		var p IssuanceReservedV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeRefusalRecorded:
		var p RefusalRecordedV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	case TypeRevocationDirective:
		if ver == RevocationDirectiveSchemaV2 {
			var p RevocationDirectiveV2
			if err := json.Unmarshal(e.Data, &p); err != nil {
				return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
			}
			return p, nil
		}
		var p RevocationDirectiveV1
		if err := json.Unmarshal(e.Data, &p); err != nil {
			return nil, fmt.Errorf("delegation: decode %s v%d: %w", e.Type, ver, err)
		}
		return p, nil
	default:
		return Unknown{Type: e.Type, Version: ver, Raw: e.Data}, nil
	}
}

// MemSink is an in-memory, ordered AN-2 event sink. It is NOT a durable store (the
// RLS serving copy and projections are AGID-02); it exists so a delegation-lifecycle
// event sequence can be asserted by deterministic replay in tests and offline tooling
// (mirrors the succession MemSink precedent).
type MemSink struct{ evs []eventspec.Event }

// Append records e at the tail of the sink.
func (m *MemSink) Append(e eventspec.Event) { m.evs = append(m.evs, e) }

// Events returns a copy of the recorded events, in append order.
func (m *MemSink) Events() []eventspec.Event {
	out := make([]eventspec.Event, len(m.evs))
	copy(out, m.evs)
	return out
}

// unknownSchemaVersion is the refusal for a known type at a newer version.
func unknownSchemaVersion(typ string, ver, known int) error {
	return &eventspec.UnknownSchemaVersionError{Family: "delegation", Type: typ, Version: ver, Known: known}
}
