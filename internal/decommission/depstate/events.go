// SPDX-License-Identifier: BUSL-1.1

package depstate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/eventspec"
)

const (
	TypeDependencyRegistered        = "dependency.registered"
	TypeDependencyReleased          = "dependency.released"
	TypeDependencyErasureDesignated = "dependency.erasure_designated"
	TypeReprotectionCompleted       = "reprotection.completed"
	TypeRevocationCompleted         = "revocation.completed"
)

const (
	SchemaV1 = 1
	SchemaV2 = 2
	SchemaV3 = 3
	// SchemaV4 is dependency.released without a stream position (C0543): the
	// release names its mint and revocation events by event ID only.
	SchemaV4 = 4
	// ReleaseReasonExpiredRequesterCustody is deliberately a bounded reason
	// code. Free text inside a custodian-approved immutable purpose would make
	// subject erasure change the approval binding on replay.
	ReleaseReasonExpiredRequesterCustody = "expired-requester-custody-external-use-risk-accepted"
	// ReleaseReasonRevokedUnservedHostCustody covers a host-held certificate
	// whose exact local-issuer revocation is durable but whose external use
	// cannot be disproved. Two custodians must accept that residual risk.
	ReleaseReasonRevokedUnservedHostCustody = "revoked-unserved-host-custody-external-use-risk-accepted"
)

type DependentClass string

const (
	DependentCiphertext   DependentClass = "ciphertext"
	DependentWrappedKey   DependentClass = "wrapped_key"
	DependentCredential   DependentClass = "credential"
	DependentLeasedSecret DependentClass = "leased_secret"
	DependentDataSet      DependentClass = "data_set"
)

type RegistrationOrigin string

const (
	RegistrationOriginIssued    RegistrationOrigin = "issued"
	RegistrationOriginDiscovery RegistrationOrigin = "discovery"
	RegistrationOriginImported  RegistrationOrigin = "imported"
)

type Dependent struct {
	Class DependentClass `json:"class"`
	ID    string         `json:"id"`
}

func (d Dependent) key() string {
	return string(d.Class) + "\x00" + d.ID
}

type Payload interface{ isDepStatePayload() }

type DependencyRegisteredV1 struct {
	TenantID  string             `json:"tenant_id"`
	KeyID     string             `json:"key_id"`
	Dependent Dependent          `json:"dependent"`
	Origin    RegistrationOrigin `json:"origin,omitempty"`
}

func (DependencyRegisteredV1) isDepStatePayload() {}

type DependencyReleasedV1 struct {
	TenantID  string    `json:"tenant_id"`
	KeyID     string    `json:"key_id"`
	Dependent Dependent `json:"dependent"`
	Reason    string    `json:"reason,omitempty"`
}

func (DependencyReleasedV1) isDepStatePayload() {}

// DependencyReleasedV2 binds a custodian-approved disposition to the immutable
// managed-CA leaf that registered the exact dependent. An expiry date alone
// cannot establish that a certificate was never used outside this product.
// Historical v1 events retain their original replay behavior; new release
// producers must emit this source-bound version.
type DependencyReleasedV2 struct {
	TenantID          string    `json:"tenant_id"`
	KeyID             string    `json:"key_id"`
	Dependent         Dependent `json:"dependent"`
	SourceEventID     string    `json:"source_event_id"`
	SourceSequence    uint64    `json:"source_sequence"`
	Serial            string    `json:"serial"`
	CertificateSHA256 string    `json:"certificate_sha256"`
	CeremonyID        string    `json:"ceremony_id"`
	Actor             string    `json:"actor"`
	ApprovalEventIDs  []string  `json:"approval_event_ids"`
	Reason            string    `json:"reason"`
	RiskAccepted      bool      `json:"risk_accepted"`
}

func (DependencyReleasedV2) isDepStatePayload() {}

// DependencyReleasedV3 additionally binds a revoked host-held leaf to the
// immutable revocation event. Its embedded v2 fields preserve the exact mint,
// ceremony, and approval identities without changing historical v2 events.
type DependencyReleasedV3 struct {
	DependencyReleasedV2
	RevocationEventID  string `json:"revocation_event_id"`
	RevocationSequence uint64 `json:"revocation_sequence"`
}

func (DependencyReleasedV3) isDepStatePayload() {}

// DependencyReleasedV4 is the managed-CA leaf release that carries no event
// stream position (C0543, M0067). Versions 2 and 3 carry source_sequence and
// revocation_sequence, positions in the stream every tenant shares, in bytes the
// tenant reads. Version 4 names the immutable mint (and, for a revoked leaf,
// the revocation) by event ID alone. A reader that must order them resolves the
// raw sequences itself from the retained events it finds by ID and checks that
// the revocation follows the mint and the release follows both.
//
// RevocationEventID is present exactly when Reason is
// ReleaseReasonRevokedUnservedHostCustody. The decoder refuses a payload that
// carries any other field, so a version 4 event cannot also carry a position.
type DependencyReleasedV4 struct {
	TenantID          string    `json:"tenant_id"`
	KeyID             string    `json:"key_id"`
	Dependent         Dependent `json:"dependent"`
	SourceEventID     string    `json:"source_event_id"`
	Serial            string    `json:"serial"`
	CertificateSHA256 string    `json:"certificate_sha256"`
	RevocationEventID string    `json:"revocation_event_id,omitempty"`
	CeremonyID        string    `json:"ceremony_id"`
	Actor             string    `json:"actor"`
	ApprovalEventIDs  []string  `json:"approval_event_ids"`
	Reason            string    `json:"reason"`
	RiskAccepted      bool      `json:"risk_accepted"`
}

func (DependencyReleasedV4) isDepStatePayload() {}

// ReleasePurposeV4 is the ceremony purpose of a release whose mint and
// revocation are named by event ID only. It is a new string for new ceremonies:
// a ceremony opened with a version 2 or 3 purpose keeps that purpose for its
// whole life and completes with the matching release event version.
func ReleasePurposeV4(v DependencyReleasedV4) string {
	public := struct {
		TenantID          string    `json:"tenant_id"`
		KeyID             string    `json:"key_id"`
		Dependent         Dependent `json:"dependent"`
		SourceEventID     string    `json:"source_event_id"`
		Serial            string    `json:"serial"`
		CertificateSHA256 string    `json:"certificate_sha256"`
		RevocationEventID string    `json:"revocation_event_id,omitempty"`
		Reason            string    `json:"reason"`
		RiskAccepted      bool      `json:"risk_accepted"`
	}{v.TenantID, v.KeyID, v.Dependent, v.SourceEventID, v.Serial, v.CertificateSHA256,
		v.RevocationEventID, strings.TrimSpace(v.Reason), v.RiskAccepted}
	raw, _ := json.Marshal(public) // fixed scalar structure cannot fail to marshal
	return releasePurposePrefixV4 + string(raw)
}

// ParseReleasePurposeV4 reads a version 4 purpose. relevant is false for any
// other purpose. A text that carries a field outside the purpose (a position)
// or is not the canonical rendering is an error.
func ParseReleasePurposeV4(purpose string) (DependencyReleasedV4, bool, error) {
	if !strings.HasPrefix(purpose, releasePurposePrefixV4) {
		return DependencyReleasedV4{}, false, nil
	}
	var review DependencyReleasedV4
	dec := json.NewDecoder(strings.NewReader(strings.TrimPrefix(purpose, releasePurposePrefixV4)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&review); err != nil {
		return DependencyReleasedV4{}, true, err
	}
	if ReleasePurposeV4(review) != purpose {
		return DependencyReleasedV4{}, true, fmt.Errorf("depstate: reference release ceremony purpose is not canonical")
	}
	return review, true, nil
}

func ReleasePurposeV3(v DependencyReleasedV3) string {
	public := struct {
		TenantID           string    `json:"tenant_id"`
		KeyID              string    `json:"key_id"`
		Dependent          Dependent `json:"dependent"`
		SourceEventID      string    `json:"source_event_id"`
		SourceSequence     uint64    `json:"source_sequence"`
		Serial             string    `json:"serial"`
		CertificateSHA256  string    `json:"certificate_sha256"`
		RevocationEventID  string    `json:"revocation_event_id"`
		RevocationSequence uint64    `json:"revocation_sequence"`
		Reason             string    `json:"reason"`
		RiskAccepted       bool      `json:"risk_accepted"`
	}{v.TenantID, v.KeyID, v.Dependent, v.SourceEventID, v.SourceSequence,
		v.Serial, v.CertificateSHA256, v.RevocationEventID, v.RevocationSequence,
		strings.TrimSpace(v.Reason), v.RiskAccepted}
	raw, _ := json.Marshal(public)
	return "release-managed-ca-leaf-v3:" + string(raw)
}

func ParseReleasePurposeV3(purpose string) (DependencyReleasedV3, bool, error) {
	const prefix = "release-managed-ca-leaf-v3:"
	if !strings.HasPrefix(purpose, prefix) {
		return DependencyReleasedV3{}, false, nil
	}
	var review DependencyReleasedV3
	if err := json.Unmarshal([]byte(strings.TrimPrefix(purpose, prefix)), &review); err != nil {
		return DependencyReleasedV3{}, true, err
	}
	if ReleasePurposeV3(review) != purpose {
		return DependencyReleasedV3{}, true, fmt.Errorf("depstate: revoked release ceremony purpose is not canonical")
	}
	return review, true, nil
}

// ReleasePurposeV2 is the human-readable, canonical ceremony purpose. The
// custodians approve these public facts and the risk decision, rather than an
// opaque digest whose underlying certificate or reason they cannot inspect.
// Ceremony ID, actor and approval IDs are intentionally excluded because they
// do not exist when the operator previews the approval request.
func ReleasePurposeV2(v DependencyReleasedV2) string {
	public := struct {
		TenantID          string    `json:"tenant_id"`
		KeyID             string    `json:"key_id"`
		Dependent         Dependent `json:"dependent"`
		SourceEventID     string    `json:"source_event_id"`
		SourceSequence    uint64    `json:"source_sequence"`
		Serial            string    `json:"serial"`
		CertificateSHA256 string    `json:"certificate_sha256"`
		Reason            string    `json:"reason"`
		RiskAccepted      bool      `json:"risk_accepted"`
	}{v.TenantID, v.KeyID, v.Dependent, v.SourceEventID, v.SourceSequence, v.Serial,
		v.CertificateSHA256, strings.TrimSpace(v.Reason), v.RiskAccepted}
	raw, _ := json.Marshal(public) // fixed scalar structure cannot fail to marshal
	return "release-managed-ca-leaf-v2:" + string(raw)
}

func ParseReleasePurposeV2(purpose string) (DependencyReleasedV2, bool, error) {
	if !strings.HasPrefix(purpose, "release-managed-ca-leaf-v2:") {
		return DependencyReleasedV2{}, false, nil
	}
	var review DependencyReleasedV2
	if err := json.Unmarshal([]byte(strings.TrimPrefix(purpose, "release-managed-ca-leaf-v2:")), &review); err != nil {
		return DependencyReleasedV2{}, true, err
	}
	if ReleasePurposeV2(review) != purpose {
		return DependencyReleasedV2{}, true, fmt.Errorf("depstate: release ceremony purpose is not canonical")
	}
	return review, true, nil
}

type DependencyErasureDesignatedV1 struct {
	TenantID       string    `json:"tenant_id"`
	KeyID          string    `json:"key_id"`
	Dependent      Dependent `json:"dependent"`
	DesignationRef string    `json:"designation_ref,omitempty"`
}

func (DependencyErasureDesignatedV1) isDepStatePayload() {}

type ReprotectionCompletedV1 struct {
	TenantID               string                    `json:"tenant_id"`
	KeyID                  string                    `json:"key_id"`
	JobID                  string                    `json:"job_id"`
	Dependent              Dependent                 `json:"dependent"`
	SuccessorKeyID         string                    `json:"successor_key_id,omitempty"`
	CredentialSupersession *CredentialSupersessionV1 `json:"credential_supersession,omitempty"`
}

func (ReprotectionCompletedV1) isDepStatePayload() {}

type CredentialSupersessionV1 struct {
	OldCredentialID string `json:"old_credential_id"`
	NewCredentialID string `json:"new_credential_id"`
}

type RevocationCompletedV1 struct {
	TenantID    string    `json:"tenant_id"`
	KeyID       string    `json:"key_id"`
	JobID       string    `json:"job_id"`
	Dependent   Dependent `json:"dependent"`
	Destination string    `json:"destination,omitempty"`
}

func (RevocationCompletedV1) isDepStatePayload() {}

type Unknown struct {
	Type    string
	Version int
	Raw     []byte
}

func (Unknown) isDepStatePayload() {}

func Encode(p Payload) (eventspec.Event, error) {
	switch v := p.(type) {
	case DependencyRegisteredV1:
		return marshalEvent(TypeDependencyRegistered, SchemaV1, v.TenantID, v)
	case DependencyReleasedV1:
		return marshalEvent(TypeDependencyReleased, SchemaV1, v.TenantID, v)
	case DependencyReleasedV2:
		return marshalEvent(TypeDependencyReleased, SchemaV2, v.TenantID, v)
	case DependencyReleasedV3:
		return marshalEvent(TypeDependencyReleased, SchemaV3, v.TenantID, v)
	case DependencyReleasedV4:
		return marshalEvent(TypeDependencyReleased, SchemaV4, v.TenantID, v)
	case DependencyErasureDesignatedV1:
		return marshalEvent(TypeDependencyErasureDesignated, SchemaV1, v.TenantID, v)
	case ReprotectionCompletedV1:
		return marshalEvent(TypeReprotectionCompleted, SchemaV1, v.TenantID, v)
	case RevocationCompletedV1:
		return marshalEvent(TypeRevocationCompleted, SchemaV1, v.TenantID, v)
	default:
		return eventspec.Event{}, fmt.Errorf("depstate: cannot encode payload of type %T", p)
	}
}

func marshalEvent(typ string, ver int, tenantID string, v any) (eventspec.Event, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return eventspec.Event{}, fmt.Errorf("depstate: marshal %s: %w", typ, err)
	}
	return eventspec.Event{Type: typ, TenantID: tenantID, SchemaVersion: ver, Data: data}, nil
}

func Decode(e eventspec.Event) (Payload, error) {
	ver := e.SchemaVersion
	if ver == 0 {
		ver = eventspec.DefaultSchemaVersion
	}
	switch e.Type {
	case TypeDependencyRegistered:
		return decodeKnown[DependencyRegisteredV1](e, ver)
	case TypeDependencyReleased:
		if ver > SchemaV4 {
			// A release changes what a key's retirement may do. A reader that
			// does not know the version refuses it rather than skip it, so an
			// older replica cannot read past a release it cannot judge.
			return nil, &eventspec.UnknownSchemaVersionError{Family: "depstate", Type: e.Type, Version: ver, Known: SchemaV4}
		}
		if ver == SchemaV4 {
			var p DependencyReleasedV4
			dec := json.NewDecoder(bytes.NewReader(e.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				return nil, fmt.Errorf("depstate: decode %s v%d: %w", e.Type, ver, err)
			}
			return p, nil
		}
		if ver == SchemaV3 {
			return decodeVersion[DependencyReleasedV3](e, ver, SchemaV3)
		}
		if ver == SchemaV2 {
			return decodeVersion[DependencyReleasedV2](e, ver, SchemaV2)
		}
		return decodeKnown[DependencyReleasedV1](e, ver)
	case TypeDependencyErasureDesignated:
		return decodeKnown[DependencyErasureDesignatedV1](e, ver)
	case TypeReprotectionCompleted:
		return decodeKnown[ReprotectionCompletedV1](e, ver)
	case TypeRevocationCompleted:
		return decodeKnown[RevocationCompletedV1](e, ver)
	default:
		return Unknown{Type: e.Type, Version: ver, Raw: e.Data}, nil
	}
}

func decodeKnown[T Payload](e eventspec.Event, ver int) (Payload, error) {
	return decodeVersion[T](e, ver, SchemaV1)
}

func decodeVersion[T Payload](e eventspec.Event, ver, want int) (Payload, error) {
	if ver != want {
		return Unknown{Type: e.Type, Version: ver, Raw: e.Data}, nil
	}
	var p T
	if err := json.Unmarshal(e.Data, &p); err != nil {
		return nil, fmt.Errorf("depstate: decode %s v%d: %w", e.Type, ver, err)
	}
	return p, nil
}
