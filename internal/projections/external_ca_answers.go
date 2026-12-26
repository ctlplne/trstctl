// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// What an external CA answered: to an order it refused, made wait or filled
// with a certificate the rule refuses, and to a connection check.
const (
	EventExternalCAOrderNoted       = "external_ca.order_noted"
	EventExternalCARetryAllowed     = "external_ca.order_retry_allowed"
	EventExternalCAOrdersCleared    = "external_ca.orders_cleared"
	EventExternalCARefusedRevoked   = "external_ca.refused_certificate_revoked"
	EventExternalCAChecked          = "external_ca.checked"
	externalCAAnswerDetailMaxLength = 2048
)

// ExternalCAOrderNoted is the payload of external_ca.order_noted.
type ExternalCAOrderNoted struct {
	AuthorityID  string `json:"authority_id"`
	OperationKey string `json:"operation_key"`
	IdentityID   string `json:"identity_id,omitempty"`
	Kind         string `json:"kind"`
	Detail       string `json:"detail"`
	Serial       string `json:"serial,omitempty"`
	Revocation   string `json:"revocation,omitempty"`
	Generation   int    `json:"generation,omitempty"`
}

// ExternalCARetryAllowed is the payload of external_ca.order_retry_allowed. It
// names each failed command it puts back and how often that command had been
// tried: a command that has been tried again since is left alone, so a rebuild
// cannot queue it a second time.
type ExternalCARetryAllowed struct {
	IdentityID   string                   `json:"identity_id"`
	OperationKey string                   `json:"operation_key"`
	Reason       string                   `json:"reason"`
	Commands     []ExternalCARetryCommand `json:"commands,omitempty"`
}

// ExternalCARetryCommand is one failed command that a retry grant queues once.
type ExternalCARetryCommand struct {
	OutboxRef int64 `json:"outbox_id"`
	Attempts  int   `json:"attempts"`
}

// ExternalCAOrdersCleared is the payload of external_ca.orders_cleared.
type ExternalCAOrdersCleared struct {
	IdentityID string `json:"identity_id"`
}

// ExternalCARefusedRevoked is the payload of
// external_ca.refused_certificate_revoked.
type ExternalCARefusedRevoked struct {
	OperationKey string `json:"operation_key"`
	Serial       string `json:"serial"`
}

// ExternalCAChecked is the payload of external_ca.checked.
type ExternalCAChecked struct {
	AuthorityID string `json:"authority_id"`
	OK          bool   `json:"ok"`
	Reason      string `json:"reason"`
}

// ValidateExternalCAOrderNoted checks a note's closed shape.
func ValidateExternalCAOrderNoted(n ExternalCAOrderNoted) error {
	if n.AuthorityID == "" || n.OperationKey == "" || n.Detail == "" || len(n.Detail) > externalCAAnswerDetailMaxLength ||
		n.Generation < 0 || n.Kind != store.ExternalCARefusedCertificate && n.Kind != store.ExternalCAAnswer && n.Kind != store.ExternalCARevocationRefused {
		return errors.New("projections: an external CA order note needs its authority, operation, kind and a bounded detail")
	}
	return nil
}

func init() {
	for _, typ := range []string{EventExternalCAOrderNoted, EventExternalCARetryAllowed, EventExternalCAOrdersCleared,
		EventExternalCARefusedRevoked, EventExternalCAChecked} {
		knownSchemaVersions[typ] = map[int]bool{1: true}
	}
}

func decodeExternalCAEvent[T any](e events.Event) (T, error) {
	var out T
	if err := json.Unmarshal(e.Data, &out); err != nil {
		return out, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	return out, nil
}

func (p *Projector) applyExternalCAAnswersTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventExternalCAOrderNoted:
		n, err := decodeExternalCAEvent[ExternalCAOrderNoted](e)
		if err != nil {
			return true, err
		}
		if err := ValidateExternalCAOrderNoted(n); err != nil {
			return true, err
		}
		return true, p.store.ApplyExternalCAOrderNotedTx(ctx, tx, e.TenantID, store.ExternalCAOrderNote{
			OperationKey: n.OperationKey, AuthorityID: n.AuthorityID, IdentityID: n.IdentityID, Kind: n.Kind,
			Detail: n.Detail, Serial: n.Serial, Revocation: n.Revocation, Generation: n.Generation, NotedAt: e.Time}, e.Sequence)
	case EventExternalCARetryAllowed:
		r, err := decodeExternalCAEvent[ExternalCARetryAllowed](e)
		if err != nil {
			return true, err
		}
		var commands []store.ExternalCARetryRow
		for _, command := range r.Commands {
			id, ok := tenantview.DecodeRef(e.TenantID, tenantview.OutboxID, command.OutboxRef)
			if !ok || command.Attempts < 1 {
				return true, fmt.Errorf("projections: invalid %s command", e.Type)
			}
			commands = append(commands, store.ExternalCARetryRow{OutboxID: id, Attempts: command.Attempts})
		}
		return true, p.store.ApplyExternalCARetryAllowedTx(ctx, tx, e.TenantID, r.IdentityID, r.OperationKey, commands, e.Time)
	case EventExternalCAOrdersCleared:
		c, err := decodeExternalCAEvent[ExternalCAOrdersCleared](e)
		if err != nil {
			return true, err
		}
		return true, p.store.ApplyExternalCAOrdersClearedTx(ctx, tx, e.TenantID, c.IdentityID)
	case EventExternalCARefusedRevoked:
		r, err := decodeExternalCAEvent[ExternalCARefusedRevoked](e)
		if err != nil {
			return true, err
		}
		return true, p.store.ApplyExternalCARefusedRevokedTx(ctx, tx, e.TenantID, r.OperationKey, r.Serial)
	case EventExternalCAChecked:
		c, err := decodeExternalCAEvent[ExternalCAChecked](e)
		if err != nil {
			return true, err
		}
		return true, p.store.ApplyExternalCACheckedTx(ctx, tx, e.TenantID, store.ExternalCACheck{
			AuthorityID: c.AuthorityID, OK: c.OK, Reason: c.Reason, CheckedAt: e.Time}, e.Sequence)
	}
	return false, nil
}

func addExternalCAAnswerPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		opaque = events.PrivacyFieldOpaqueExact
		token  = events.PrivacyFieldSubjectToken
	)
	policies[privacyEventPolicyKey{EventExternalCAOrderNoted, 1}] = privacyRules(
		privacyRule("/authority_id", opaque), privacyRule("/operation_key", opaque), privacyRule("/identity_id", opaque),
		privacyRule("/kind", opaque), privacyRule("/detail", token), privacyRule("/serial", opaque),
		privacyRule("/revocation", opaque), privacyRule("/generation", opaque))
	policies[privacyEventPolicyKey{EventExternalCARetryAllowed, 1}] = privacyRules(
		privacyRule("/identity_id", opaque), privacyRule("/operation_key", opaque), privacyRule("/reason", token),
		privacyRule("/commands/*/outbox_id", opaque), privacyRule("/commands/*/attempts", opaque))
	policies[privacyEventPolicyKey{EventExternalCAOrdersCleared, 1}] = privacyRules(privacyRule("/identity_id", opaque))
	policies[privacyEventPolicyKey{EventExternalCARefusedRevoked, 1}] = privacyRules(
		privacyRule("/operation_key", opaque), privacyRule("/serial", opaque))
	policies[privacyEventPolicyKey{EventExternalCAChecked, 1}] = privacyRules(
		privacyRule("/authority_id", opaque), privacyRule("/ok", opaque), privacyRule("/reason", token))
}

func addExternalCAAnswerPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventExternalCAOrderNoted, 1}] = privacyPayloadShape[ExternalCAOrderNoted]()
	shapes[privacyEventPolicyKey{EventExternalCARetryAllowed, 1}] = privacyPayloadShape[ExternalCARetryAllowed]()
	shapes[privacyEventPolicyKey{EventExternalCAOrdersCleared, 1}] = privacyPayloadShape[ExternalCAOrdersCleared]()
	shapes[privacyEventPolicyKey{EventExternalCARefusedRevoked, 1}] = privacyPayloadShape[ExternalCARefusedRevoked]()
	shapes[privacyEventPolicyKey{EventExternalCAChecked, 1}] = privacyPayloadShape[ExternalCAChecked]()
}
