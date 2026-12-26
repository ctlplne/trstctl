// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// A move of every certificate that one authority issued: the reviewed sites, and what
// creating each site's endpoint binding answered.
const (
	EventIssuerMoveStarted      = "issuer.move.started"
	EventIssuerMoveSiteRecorded = "issuer.move.site_recorded"
)

// IssuerMoveStarted is the payload of issuer.move.started.
type IssuerMoveStarted struct {
	MoveID     string                 `json:"move_id"`
	Authority  string                 `json:"authority"`
	IssuerName string                 `json:"issuer_name"`
	CreatedBy  string                 `json:"created_by"`
	Sites      []store.IssuerMoveSite `json:"sites"`
}

// IssuerMoveSiteRecorded is the payload of issuer.move.site_recorded.
type IssuerMoveSiteRecorded struct {
	MoveID            string `json:"move_id"`
	Ordinal           int    `json:"ordinal"`
	IdentityID        string `json:"identity_id"`
	TargetID          string `json:"target_id"`
	Outcome           string `json:"outcome"`
	Detail            string `json:"detail"`
	ApprovalRequestID string `json:"approval_request_id"`
}

func init() {
	knownSchemaVersions[EventIssuerMoveStarted] = map[int]bool{1: true}
	knownSchemaVersions[EventIssuerMoveSiteRecorded] = map[int]bool{1: true}
}

func (p *Projector) applyIssuerMoveTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventIssuerMoveStarted:
		var d IssuerMoveStarted
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		return true, p.store.ApplyIssuerMoveStartedTx(ctx, tx, e.TenantID, store.IssuerMove{ID: d.MoveID, Authority: d.Authority,
			IssuerName: d.IssuerName, CreatedBy: d.CreatedBy, CreatedAt: e.Time, Sites: d.Sites}, e.Sequence)
	case EventIssuerMoveSiteRecorded:
		var d IssuerMoveSiteRecorded
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		return true, p.store.ApplyIssuerMoveSiteRecordedTx(ctx, tx, e.TenantID, d.MoveID, d.Ordinal,
			d.IdentityID, d.TargetID, d.Outcome, d.Detail, d.ApprovalRequestID, e.Sequence)
	}
	return false, nil
}

func addIssuerMovePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		exact  = events.PrivacyFieldIdentityExact
		jsonID = events.PrivacyFieldJSONIdentityValues
		opaque = events.PrivacyFieldOpaqueExact
		text   = events.PrivacyFieldFreeTextClear
	)
	policies[privacyEventPolicyKey{EventIssuerMoveStarted, 1}] = privacyRules(
		privacyRule("/move_id", opaque), privacyRule("/authority", opaque), privacyRule("/issuer_name", text),
		privacyRule("/created_by", exact), privacyRule("/sites/*/ordinal", opaque), privacyRule("/sites/*/key", opaque),
		privacyRule("/sites/*/name", opaque), privacyRule("/sites/*/place", text), privacyRule("/sites/*/request", jsonID),
		privacyRule("/sites/*/current_key", opaque), privacyRule("/sites/*/new_key", opaque),
		privacyRule("/sites/*/identity_id", opaque), privacyRule("/sites/*/target_id", opaque),
		privacyRule("/sites/*/outcome", opaque), privacyRule("/sites/*/detail", text),
		privacyRule("/sites/*/approval_request_id", opaque))
	policies[privacyEventPolicyKey{EventIssuerMoveSiteRecorded, 1}] = privacyRules(
		privacyRule("/move_id", opaque), privacyRule("/ordinal", opaque), privacyRule("/identity_id", opaque),
		privacyRule("/target_id", opaque), privacyRule("/outcome", opaque), privacyRule("/detail", text),
		privacyRule("/approval_request_id", opaque))
}

func addIssuerMovePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventIssuerMoveStarted, 1}] = privacyPayloadShape[IssuerMoveStarted]()
	shapes[privacyEventPolicyKey{EventIssuerMoveSiteRecorded, 1}] = privacyPayloadShape[IssuerMoveSiteRecorded]()
}
