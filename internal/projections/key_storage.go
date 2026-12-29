// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

const (
	// EventKeyStorageRead records where a device said that the key in use of a
	// destination lives.
	EventKeyStorageRead = "connector.key_storage_read"
	// EventSoftwareKeyAllowed records that an administrator allowed a software
	// key for a destination whose device does not tell. The actor is that
	// administrator.
	EventSoftwareKeyAllowed = "connector.software_key_allowed"
	// EventSoftwareKeyWithdrawn records that the permission was withdrawn.
	EventSoftwareKeyWithdrawn = "connector.software_key_withdrawn"
)

// KeyStorageRead is the payload of EventKeyStorageRead.
type KeyStorageRead struct {
	TargetID string `json:"target_id"`
	Storage  string `json:"storage"`
	Said     string `json:"said,omitempty"`
	Why      string `json:"why,omitempty"`
	Device   string `json:"device,omitempty"`
	Binding  string `json:"binding,omitempty"`
	Object   string `json:"object,omitempty"`
	// Source says what asked: a destination test or a stopped delivery.
	Source string `json:"source"`
}

// Reading is the connector's form of the payload.
func (r KeyStorageRead) Reading() connector.KeyReading {
	return connector.KeyReading{Storage: connector.KeyStorage(r.Storage), Said: r.Said, Why: r.Why,
		Device: r.Device, Binding: r.Binding, Object: r.Object}
}

// SoftwareKeyAllowed is the payload of EventSoftwareKeyAllowed.
type SoftwareKeyAllowed struct {
	TargetID      string   `json:"target_id"`
	AddressSHA256 string   `json:"address_sha256"`
	Reason        string   `json:"reason"`
	AllowedBy     string   `json:"allowed_by"`
	ApprovedBy    []string `json:"approved_by,omitempty"`
}

// SoftwareKeyWithdrawn is the payload of EventSoftwareKeyWithdrawn.
type SoftwareKeyWithdrawn struct {
	TargetID string `json:"target_id"`
}

func init() {
	knownSchemaVersions[EventKeyStorageRead] = map[int]bool{1: true}
	knownSchemaVersions[EventSoftwareKeyAllowed] = map[int]bool{1: true}
	knownSchemaVersions[EventSoftwareKeyWithdrawn] = map[int]bool{1: true}
}

func (p *Projector) applyKeyStorageTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventKeyStorageRead:
		var pl KeyStorageRead
		if err := json.Unmarshal(e.Data, &pl); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if pl.TargetID == "" || !pl.Reading().Valid() {
			return true, fmt.Errorf("projections: %s needs a destination and a reading", e.Type)
		}
		return true, p.store.ApplyTargetKeyStorageReadTx(ctx, tx, e.TenantID, pl.TargetID, pl.Reading(), e.Time)
	case EventSoftwareKeyAllowed:
		var pl SoftwareKeyAllowed
		if err := json.Unmarshal(e.Data, &pl); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if pl.TargetID == "" || len(pl.AddressSHA256) != 64 || pl.AllowedBy == "" {
			return true, fmt.Errorf("projections: %s needs a destination, its address and a person", e.Type)
		}
		return true, p.store.ApplySoftwareKeyAllowedTx(ctx, tx, e.TenantID, pl.TargetID, pl.AddressSHA256, store.SoftwareKeyPermission{
			AllowedBy: pl.AllowedBy, ApprovedBy: strings.Join(pl.ApprovedBy, ", "), Reason: pl.Reason, AllowedAt: e.Time})
	case EventSoftwareKeyWithdrawn:
		var pl SoftwareKeyWithdrawn
		if err := json.Unmarshal(e.Data, &pl); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if pl.TargetID == "" {
			return true, fmt.Errorf("projections: %s needs a destination", e.Type)
		}
		return true, p.store.ApplySoftwareKeyWithdrawnTx(ctx, tx, e.TenantID, pl.TargetID)
	}
	return false, nil
}

// The person and the reason can be erased without changing what was allowed.
func addKeyStoragePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const opaque = events.PrivacyFieldOpaqueExact
	const exact = events.PrivacyFieldIdentityExact
	policies[privacyEventPolicyKey{EventKeyStorageRead, 1}] = privacyRules(
		privacyRule("/target_id", opaque), privacyRule("/storage", opaque), privacyRule("/said", opaque),
		privacyRule("/why", opaque), privacyRule("/device", events.PrivacyFieldSubjectToken),
		privacyRule("/binding", events.PrivacyFieldSubjectToken), privacyRule("/object", events.PrivacyFieldSubjectToken),
		privacyRule("/source", opaque))
	policies[privacyEventPolicyKey{EventSoftwareKeyAllowed, 1}] = privacyRules(
		privacyRule("/target_id", opaque), privacyRule("/address_sha256", opaque),
		privacyRule("/reason", events.PrivacyFieldFreeTextClear), privacyRule("/allowed_by", exact),
		privacyRule("/approved_by/*", exact))
	policies[privacyEventPolicyKey{EventSoftwareKeyWithdrawn, 1}] = privacyRules(privacyRule("/target_id", opaque))
}

func addKeyStoragePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventKeyStorageRead, 1}] = privacyPayloadShape[KeyStorageRead]()
	shapes[privacyEventPolicyKey{EventSoftwareKeyAllowed, 1}] = privacyPayloadShape[SoftwareKeyAllowed]()
	shapes[privacyEventPolicyKey{EventSoftwareKeyWithdrawn, 1}] = privacyPayloadShape[SoftwareKeyWithdrawn]()
}
