// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// DestinationExternalCARevokeRefused asks a CA to revoke a certificate it
// issued that the certificate rule refuses. trstctl never records such a
// certificate, so this is its only revocation.
const DestinationExternalCARevokeRefused = "external-ca.revoke-refused"

// ExternalCARevokeRefused is that command's payload. It holds public material.
type ExternalCARevokeRefused struct {
	AuthorityID    string `json:"authority_id"`
	OperationKey   string `json:"operation_key"`
	Serial         string `json:"serial"`
	CertificatePEM []byte `json:"certificate_pem"`
}

func externalCAEvent(tenantID, typ string, payload any, parts ...string) (events.Event, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return events.Event{}, err
	}
	name := "external-ca\x00" + tenantID + "\x00" + typ
	for _, part := range parts {
		name += "\x00" + part
	}
	return events.Event{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(name)).String(), Type: typ, TenantID: tenantID, Data: data}, nil
}

func (o *Orchestrator) recordExternalCAEvent(ctx context.Context, tenantID, typ string, payload any, parts ...string) error {
	ev, err := externalCAEvent(tenantID, typ, payload, parts...)
	if err != nil {
		return err
	}
	_, err = o.emitPrepared(ctx, ev)
	return err
}

// recordExternalCAEventTx appends an external CA event once and projects it in
// the caller's command transaction.
func (o *Orchestrator) recordExternalCAEventTx(ctx context.Context, tx pgx.Tx, ev events.Event) (events.Event, error) {
	retained, found, err := o.log.EventByID(ctx, ev.ID)
	if err != nil {
		return events.Event{}, err
	}
	if !found {
		if retained, err = o.log.Append(ctx, ev); err != nil {
			return events.Event{}, err
		}
	}
	if retained.TenantID != ev.TenantID || retained.Type != ev.Type {
		return events.Event{}, fmt.Errorf("%w: external CA record changed", store.ErrIdempotencyConflict)
	}
	return retained, o.proj.ApplyTx(ctx, tx, retained)
}

// RecordExternalCAOrderNoted keeps what a CA answered to one order. The same
// answer recorded twice is one event. revoke, when set, queues the refused
// certificate's revocation in the same transaction as the note.
func (o *Orchestrator) RecordExternalCAOrderNoted(ctx context.Context, tenantID string, note projections.ExternalCAOrderNoted, revoke *ExternalCARevokeRefused) error {
	if err := projections.ValidateExternalCAOrderNoted(note); err != nil {
		return err
	}
	ev, err := externalCAEvent(tenantID, projections.EventExternalCAOrderNoted, note,
		note.OperationKey, strconv.Itoa(note.Generation), note.Kind, note.Detail)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := o.recordExternalCAEventTx(ctx, tx, ev); err != nil {
			return err
		}
		if revoke == nil {
			return nil
		}
		payload, err := json.Marshal(revoke)
		if err != nil {
			return fmt.Errorf("orchestrator: encode refused certificate revocation: %w", err)
		}
		_, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: DestinationExternalCARevokeRefused,
			IdempotencyKey: DestinationExternalCARevokeRefused + ":" + revoke.OperationKey + ":" + revoke.Serial, Payload: payload,
			EffectLane: DestinationExternalCARevokeRefused + ":authority:" + revoke.AuthorityID})
		return err
	})
}

// RecordExternalCARefusedRevoked records the CA's revocation of a refused
// certificate.
func (o *Orchestrator) RecordExternalCARefusedRevoked(ctx context.Context, tenantID string, done projections.ExternalCARefusedRevoked) error {
	return o.recordExternalCAEvent(ctx, tenantID, projections.EventExternalCARefusedRevoked, done, done.OperationKey, done.Serial)
}

// RecordExternalCARetryAllowed lets one more order be made after a refused
// certificate. The grant names the commands that are failed now; a repeat of the
// same request applies the retained grant and grants nothing more.
func (o *Orchestrator) RecordExternalCARetryAllowed(ctx context.Context, tenantID, retryKey string, allowed projections.ExternalCARetryAllowed) error {
	ev, err := externalCAEvent(tenantID, projections.EventExternalCARetryAllowed, allowed, allowed.OperationKey, retryKey)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, found, err := o.log.EventByID(ctx, ev.ID); err != nil {
			return err
		} else if !found {
			failed, err := o.store.ExternalCAFailedCommandsTx(ctx, tx, tenantID, allowed.IdentityID)
			if err != nil {
				return err
			}
			for _, command := range failed {
				allowed.Commands = append(allowed.Commands, projections.ExternalCARetryCommand{
					OutboxRef: projections.EventOutboxRef(tenantID, command.OutboxID), Attempts: command.Attempts})
			}
			if ev.Data, err = json.Marshal(allowed); err != nil {
				return err
			}
		}
		_, err := o.recordExternalCAEventTx(ctx, tx, ev)
		return err
	})
}

// RecordExternalCAOrdersCleared forgets an identity's earlier answers once it
// has a certificate that keeps the rule.
func (o *Orchestrator) RecordExternalCAOrdersCleared(ctx context.Context, tenantID, identityID, operationKey string) error {
	return o.recordExternalCAEvent(ctx, tenantID, projections.EventExternalCAOrdersCleared,
		projections.ExternalCAOrdersCleared{IdentityID: identityID}, identityID, operationKey)
}

// RecordExternalCAChecked records one connection check of a CA.
func (o *Orchestrator) RecordExternalCAChecked(ctx context.Context, tenantID, checkKey string, checked projections.ExternalCAChecked) error {
	return o.recordExternalCAEvent(ctx, tenantID, projections.EventExternalCAChecked, checked, checked.AuthorityID, checkKey)
}
