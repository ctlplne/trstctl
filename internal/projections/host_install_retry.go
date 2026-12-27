// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantview"
)

// EventInstallationRetryRequested records that a person asked for another try of a first
// installation that had ended.
const EventInstallationRetryRequested = "identity.installation_retry_requested"

// InstallationRetryRequested is its payload. OutboxRef is the tenant's reference to the
// failed job.
type InstallationRetryRequested struct {
	IdentityID string `json:"identity_id"`
	OutboxRef  int64  `json:"outbox_id"`
	Reason     string `json:"reason"`
}

func init() { knownSchemaVersions[EventInstallationRetryRequested] = map[int]bool{1: true} }

func (p *Projector) applyInstallationRetryTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventInstallationRetryRequested {
		return false, nil
	}
	var pl InstallationRetryRequested
	if err := json.Unmarshal(e.Data, &pl); err != nil {
		return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	id, ok := tenantview.DecodeRef(e.TenantID, tenantview.OutboxID, pl.OutboxRef)
	if !ok || pl.IdentityID == "" {
		return true, fmt.Errorf("projections: %s needs an identity and its failed job", e.Type)
	}
	return true, p.store.ApplyHostInstallRetryTx(ctx, tx, e.TenantID, id, pl.IdentityID, e.Time)
}

func addInstallationRetryPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const opaque = events.PrivacyFieldOpaqueExact
	policies[privacyEventPolicyKey{EventInstallationRetryRequested, 1}] = privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/outbox_id", opaque), privacyRule("/reason", events.PrivacyFieldSubjectToken))
}

func addInstallationRetryPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventInstallationRetryRequested, 1}] = privacyPayloadShape[InstallationRetryRequested]()
}
