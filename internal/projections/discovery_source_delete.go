// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// EventDiscoverySourceDeleted takes a discovery source out of use. What it found stays,
// with a note, or goes with it, as the person asked.
const EventDiscoverySourceDeleted = "discovery.source.deleted"

// DiscoverySourceDeleted is the payload of discovery.source.deleted.
type DiscoverySourceDeleted struct {
	ID           string `json:"id"`
	KeepFindings bool   `json:"keep_findings"`
	DeletedBy    string `json:"deleted_by"`
}

func (p *Projector) applyDiscoverySourceDeletedTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var pl DiscoverySourceDeleted
	if err := decode(e, &pl); err != nil {
		return err
	}
	if pl.ID == "" || e.Time.IsZero() {
		return fmt.Errorf("projections: %s is incomplete", e.Type)
	}
	return p.store.ApplyDiscoverySourceDeletedTx(ctx, tx, e.TenantID, pl.ID, pl.KeepFindings, e.Time)
}

func addDiscoverySourceDeletedPrivacy(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	policies[privacyEventPolicyKey{EventDiscoverySourceDeleted, 1}] = privacyRules(
		privacyRule("/id", events.PrivacyFieldOpaqueExact), privacyRule("/keep_findings", events.PrivacyFieldOpaqueExact),
		privacyRule("/deleted_by", events.PrivacyFieldIdentityExact))
}
