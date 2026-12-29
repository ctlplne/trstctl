// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// providerHostActionDays is how long Home and the provider permissions show what the provider did.
const providerHostActionDays = 30

// maxProviderHostActions bounds the lines of one answer; the history holds them all.
const maxProviderHostActions = 50

// providerAccessEndedEvent is the Provider plane's record that an emergency access ran out.
const providerAccessEndedEvent = "provider.breakglass_ended"

// providerHostAction is one thing the provider did in the tenant outside a work session.
type providerHostAction struct {
	projections.ProviderHostAction
}

// recentProviderActions reads, newest first, the host commands and ended emergency access of the
// last thirty days from the tenant's history.
func (a *API) recentProviderActions(ctx context.Context, tenantID string) ([]providerHostAction, error) {
	out := []providerHostAction{}
	if a.log == nil {
		return out, nil
	}
	through, err := a.log.LastSequence(ctx)
	if err != nil {
		return nil, err
	}
	since := time.Now().Add(-providerHostActionDays * 24 * time.Hour)
	err = a.log.ReplayTenantTypesThrough(ctx, tenantID, 1, through,
		[]string{projections.EventProviderHostAction, providerAccessEndedEvent}, func(event events.Event) error {
			if event.Time.Before(since) {
				return nil
			}
			action, ok := providerActionOf(event)
			if ok {
				out = append(out, action)
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out[:min(len(out), maxProviderHostActions)], nil
}

func providerActionOf(event events.Event) (providerHostAction, bool) {
	var action providerHostAction
	if event.Type == projections.EventProviderHostAction {
		return action, json.Unmarshal(event.Data, &action.ProviderHostAction) == nil
	}
	var ended struct {
		Audit struct {
			OperatorEmail string    `json:"operator_email"`
			At            time.Time `json:"at"`
		} `json:"audit"`
	}
	if json.Unmarshal(event.Data, &ended) != nil {
		return action, false
	}
	action.ProviderHostAction = projections.ProviderHostAction{Action: "emergency_access_ended",
		By: ended.Audit.OperatorEmail, At: ended.Audit.At}
	return action, true
}
