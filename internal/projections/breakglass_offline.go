// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventBreakglassOfflineRecorded says who asked for a reconciled offline emergency
// certificate and which certificate it is. It is a type of its own, so that an earlier
// release reads breakglass.issued as before.
const EventBreakglassOfflineRecorded = "breakglass.offline.recorded"

// EventBreakglassOfflineRevocationRequested says that a person wants a reconciled emergency
// certificate on the list of the emergency CA, which only its custodians can sign.
const EventBreakglassOfflineRevocationRequested = "breakglass.offline.revocation_requested"

// BreakglassOfflineRevocationRequested is the payload of that event.
type BreakglassOfflineRevocationRequested struct {
	RequestID string `json:"request_id"`
	Note      string `json:"note"`
}

// BreakglassOfflineRecorded is the payload of breakglass.offline.recorded.
type BreakglassOfflineRecorded struct {
	RequestID      string    `json:"request_id"`
	Subject        string    `json:"subject"`
	Reason         string    `json:"reason"`
	Requester      string    `json:"requester,omitempty"`
	RequesterNamed bool      `json:"requester_named"`
	Approvals      []string  `json:"approvers"`
	Fingerprint    string    `json:"fingerprint"`
	IssuedAt       time.Time `json:"issued_at"`
	NotAfter       time.Time `json:"not_after"`
	// Serial is absent on an event that an earlier release recorded.
	Serial string `json:"serial,omitempty"`
}

func init() {
	knownSchemaVersions[EventBreakglassOfflineRecorded] = map[int]bool{1: true}
	knownSchemaVersions[EventBreakglassOfflineRevocationRequested] = map[int]bool{1: true}
}

func (p *Projector) applyBreakglassOfflineTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type == EventBreakglassOfflineRevocationRequested {
		var asked BreakglassOfflineRevocationRequested
		if err := json.Unmarshal(e.Data, &asked); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		return true, p.store.ApplyBreakglassOfflineRevocationRequestTx(ctx, tx, e.TenantID, asked.RequestID, actorSubject(e), asked.Note, e.Time)
	}
	if e.Type != EventBreakglassOfflineRecorded {
		return false, nil
	}
	var r BreakglassOfflineRecorded
	if err := json.Unmarshal(e.Data, &r); err != nil {
		return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	if r.RequestID == "" || r.Fingerprint == "" {
		return true, errors.New("projections: an offline emergency certificate needs its request and fingerprint")
	}
	return true, p.store.ApplyBreakglassOfflineReceiptTx(ctx, tx, e.TenantID, store.BreakglassOfflineReceipt{RequestID: r.RequestID,
		Subject: r.Subject, Reason: r.Reason, Requester: r.Requester, RequesterNamed: r.RequesterNamed, Approvals: r.Approvals,
		Fingerprint: r.Fingerprint, Serial: r.Serial, IssuedAt: r.IssuedAt, NotAfter: r.NotAfter}, e.Sequence)
}

func addBreakglassOfflinePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	policies[privacyEventPolicyKey{EventBreakglassOfflineRecorded, 1}] = privacyRules(
		privacyRule("/request_id", events.PrivacyFieldOpaqueExact), privacyRule("/subject", events.PrivacyFieldFreeTextClear),
		privacyRule("/reason", events.PrivacyFieldFreeTextClear), privacyRule("/requester", events.PrivacyFieldIdentityExact),
		privacyRule("/requester_named", events.PrivacyFieldOpaqueExact), privacyRule("/approvers/*", events.PrivacyFieldIdentityExact),
		privacyRule("/fingerprint", events.PrivacyFieldOpaqueExact), privacyRule("/issued_at", events.PrivacyFieldOpaqueExact),
		privacyRule("/not_after", events.PrivacyFieldOpaqueExact), privacyRule("/serial", events.PrivacyFieldOpaqueExact))
	policies[privacyEventPolicyKey{EventBreakglassOfflineRevocationRequested, 1}] = privacyRules(
		privacyRule("/request_id", events.PrivacyFieldOpaqueExact), privacyRule("/note", events.PrivacyFieldFreeTextClear))
}

func addBreakglassOfflinePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventBreakglassOfflineRecorded, 1}] = privacyPayloadShape[BreakglassOfflineRecorded]()
	shapes[privacyEventPolicyKey{EventBreakglassOfflineRevocationRequested, 1}] = privacyPayloadShape[BreakglassOfflineRevocationRequested]()
}
