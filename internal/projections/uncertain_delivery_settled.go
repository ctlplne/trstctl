// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventOutboxUncertainDeliverySettled records that the control plane's own
// records say how a certificate request ended, so the unanswered attempts of its
// delivery need nobody to release them: a replica stopped during an attempt, and
// a later one finished the work. It is a type of its own because a release names
// the people who decided, and here nobody had to.
const EventOutboxUncertainDeliverySettled = "outbox.uncertain_delivery.settled"

// OutboxUncertainDeliverySettled is the payload. OutboxRef is the tenant's
// reference for the row, Markers the unanswered attempts that were cleared and
// Because the record that settles them.
type OutboxUncertainDeliverySettled struct {
	OutboxRef   int64    `json:"outbox_ref"`
	Destination string   `json:"destination"`
	Markers     []string `json:"markers"`
	Because     string   `json:"because"`
}

// SettledBecauseRecorded says that the certificate of the request is on record.
const SettledBecauseRecorded = "certificate_recorded"

func (p *Projector) applyUncertainDeliverySettledTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventOutboxUncertainDeliverySettled {
		return false, nil
	}
	var settled OutboxUncertainDeliverySettled
	if err := decode(e, &settled); err != nil {
		return true, err
	}
	if settled.Destination == "" || settled.Because == "" || len(settled.Markers) == 0 {
		return true, errors.New("a settled delivery needs a destination, the markers and the record that settles them")
	}
	row, ok := OutboxRowAt(e.TenantID, e.Type, e.SchemaVersion, settled.OutboxRef)
	if !ok {
		return true, errors.New("settled delivery names a row this deployment did not make a reference for")
	}
	return true, p.store.ApplyUncertainDeliveryReleasedTx(ctx, tx, store.UncertainDeliveryRelease{
		TenantID: e.TenantID, ReleaseID: e.ID, OutboxID: row, Destination: settled.Destination,
		Markers: settled.Markers, At: e.Time,
	})
}
