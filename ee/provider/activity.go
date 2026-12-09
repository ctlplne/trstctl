// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

const (
	defaultProviderActivityLimit = 100
	maxProviderActivityLimit     = 250
)

// ProviderActivity is the deliberately narrow operator-visible evidence view
// of one immutable Provider authority event. It excludes command bindings and
// tenant snapshots: operators can see who changed authority and when without a
// history endpoint becoming a second way around break-glass data controls.
type ProviderActivity struct {
	Sequence            uint64    `json:"sequence"`
	EventID             string    `json:"event_id"`
	Type                string    `json:"type"`
	TenantID            string    `json:"tenant_id,omitempty"`
	OperatorID          string    `json:"operator_id,omitempty"`
	OperatorEmail       string    `json:"operator_email,omitempty"`
	GrantID             string    `json:"grant_id,omitempty"`
	Subject             string    `json:"subject,omitempty"`
	Reason              string    `json:"reason,omitempty"`
	At                  time.Time `json:"at"`
	RequestEventID      string    `json:"request_event_id,omitempty"`
	OffboardState       string    `json:"offboard_state,omitempty"`
	CanContinueOffboard bool      `json:"can_continue_offboard,omitempty"`
}

// ActivitySource reads the authority evidence view from immutable history.
// The Service applies current delegation scope before any item is served.
type ActivitySource interface {
	ProviderActivity(context.Context) ([]ProviderActivity, error)
}

type eventLogActivitySource struct {
	log *events.Log
}

// NewEventLogActivitySource derives Provider activity from the same append-only
// history that owns the relational authority views. It creates no parallel
// audit table and cannot drift from state.
func NewEventLogActivitySource(log *events.Log) ActivitySource {
	return eventLogActivitySource{log: log}
}

func (s eventLogActivitySource) ProviderActivity(ctx context.Context) ([]ProviderActivity, error) {
	if s.log == nil {
		return nil, errors.New("provider: activity event log is not configured")
	}
	out := []ProviderActivity{}
	type requestEvidence struct {
		tenant   string
		sequence uint64
		command  *AuthorityEvent // absent after verified event-key destruction
	}
	requests := map[string]requestEvidence{}
	states := map[string]string{}
	offboards := map[string]uint64{}
	claimedDomains := map[string]string{}
	tenantDomains := map[string]string{}
	apply := func(event events.Event) error {
		if event.Type == projections.EventTenantOffboarded {
			if err := projections.ValidateSchemaVersion(event); err != nil {
				return err
			}
			offboards[event.TenantID] = event.Sequence
			return nil
		}
		if !providerActivityEvent(event.Type) {
			return nil
		}
		// The log returns an erased view only after verifying destruction of
		// its own key. Retain its coordinates for the public receipt, without
		// attributing an actor or a request body that no longer exists.
		if event.SensitiveErased {
			if event.Protection == nil || event.Actor != nil || len(event.Data) != 0 {
				return ErrMutationConflict
			}
			if event.Type == AuditTenantErasureRequested && event.SchemaVersion == 1 {
				requests[event.ID] = requestEvidence{tenant: event.TenantID, sequence: event.Sequence}
			}
			return nil
		}
		audit := decodeProviderAudit(event)
		tenantID := audit.TenantID
		if tenantID == "" {
			tenantID = event.TenantID
		}
		typ := audit.Type
		if typ == "" {
			typ = event.Type
		}
		at := audit.At
		if at.IsZero() {
			at = event.Time
		}
		item := ProviderActivity{
			Sequence: event.Sequence, EventID: event.ID, Type: typ, TenantID: tenantID,
			OperatorID: audit.OperatorID, OperatorEmail: audit.OperatorEmail,
			GrantID: audit.GrantID, Subject: audit.Subject, Reason: audit.Reason, At: at.UTC(),
		}
		switch event.Type {
		case EventTenantBrandSet:
			var command AuthorityEvent
			if json.Unmarshal(event.Data, &command) == nil && command.Brand != nil {
				domain := strings.ToLower(strings.TrimSpace(command.Brand.CustomDomain))
				if owner := claimedDomains[domain]; domain != "" && owner != "" && owner != event.TenantID {
					// The immutable attempt predates the collision repair. Show
					// its refusal rather than claiming the other customer's host
					// was assigned to this customer.
					item.Reason = "rejected: custom domain already assigned"
				} else {
					delete(claimedDomains, tenantDomains[event.TenantID])
					tenantDomains[event.TenantID] = domain
					if domain != "" {
						claimedDomains[domain] = event.TenantID
					}
				}
			}
		case AuditTenantErasureRequested, AuditTenantErasureFailed, AuditTenantErasureCompleted:
			if event.Type == AuditTenantErasureCompleted && event.SchemaVersion == 2 {
				body, id, err := eventprivacy.ParseOffboardConfirmation(event)
				original, found := requests[id]
				if err != nil || !found || original.tenant != event.TenantID || original.sequence != body.RequestSequence ||
					offboards[event.TenantID] != body.OffboardSequence {
					return ErrMutationConflict
				}
				if original.command != nil {
					if original.command.Erasure.RegistrationAbsent {
						return ErrMutationConflict
					}
					item.OperatorID, item.OperatorEmail = original.command.Audit.OperatorID, original.command.Audit.OperatorEmail
				}
				item.RequestEventID, item.OffboardState = id, "completed"
				states[id] = "completed"
				break
			}
			var command AuthorityEvent
			if event.SchemaVersion != events.DefaultSchemaVersion || json.Unmarshal(event.Data, &command) != nil || validateAuthorityEvent(event, command) != nil {
				return ErrMutationConflict
			}
			requestID, state := event.ID, "pending"
			switch event.Type {
			case AuditTenantErasureFailed:
				requestID, state = strings.TrimPrefix(event.ID, "provider-offboard-failed-"), "failed"
			case AuditTenantErasureCompleted:
				requestID, state = strings.TrimPrefix(event.ID, erasureCompletionPrefix), "completed"
			}
			if _, err := uuid.Parse(requestID); err != nil {
				return ErrMutationConflict
			}
			if state == "pending" {
				requests[requestID] = requestEvidence{tenant: event.TenantID, sequence: event.Sequence, command: &command}
			} else {
				source, found := requests[requestID]
				original := source.command
				if !found || original == nil || original.Tenant.ID != event.TenantID || original.RequestBinding != command.RequestBinding ||
					original.Audit.OperatorID != command.Audit.OperatorID ||
					original.Erasure.RegistrationIdentity != command.Erasure.RegistrationIdentity ||
					original.Erasure.RegistrationSequence != command.Erasure.RegistrationSequence ||
					original.Erasure.RegistrationAbsent != command.Erasure.RegistrationAbsent {
					return ErrMutationConflict
				}
			}
			item.RequestEventID, item.OffboardState = requestID, state
			states[requestID] = state
		}
		out = append(out, item)
		return nil
	}
	err := s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := s.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		types := append(make([]string, 0, len(providerAuthorityEventTypes)+1), providerAuthorityEventTypes...)
		types = append(types, "provider.isolation.drill", projections.EventTenantOffboarded)
		return s.log.ReplayTypesThrough(readCtx, 1, head, types, apply)
	})
	for i := range out {
		if out[i].Type == AuditTenantErasureRequested {
			out[i].OffboardState = states[out[i].RequestEventID]
		}
	}
	return out, err
}

func decodeProviderAudit(event events.Event) AuditEvent {
	var authority AuthorityEvent
	if json.Unmarshal(event.Data, &authority) == nil && authority.Audit.Type != "" {
		return authority.Audit
	}
	// Before Provider authority became a single result event, its best-effort
	// audit append stored AuditEvent directly. Keep that historical evidence
	// visible during upgrades without treating it as rebuildable state.
	var legacy AuditEvent
	_ = json.Unmarshal(event.Data, &legacy)
	return legacy
}

func providerActivityEvent(typ string) bool {
	return providerAuthorityEvent(typ) || typ == "provider.isolation.drill"
}
