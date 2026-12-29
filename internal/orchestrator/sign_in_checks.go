// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// SetSignInChecks records how often the source of a sign-in is asked again.
func (o *Orchestrator) SetSignInChecks(ctx context.Context, tenantID string, interval, silence time.Duration, setBy string) error {
	raw, err := json.Marshal(projections.SignInChecksSet{IntervalSeconds: int64(interval / time.Second),
		SilenceSeconds: int64(silence / time.Second), SetBy: setBy, SetAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventSignInChecksSet, tenantID, raw)
	return err
}

// RecordProviderRefusal records that a person's source no longer lets them in.
// The record ends their sessions of that method and rests their own keys.
func (o *Orchestrator) RecordProviderRefusal(ctx context.Context, tenantID string, in projections.SSOProviderRefused) error {
	if tenantID == "" || in.Subject == "" || in.Method == "" {
		return errors.New("orchestrator: a refusal needs a tenant, a subject and a method")
	}
	in.At = in.At.UTC()
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Subject})
	_, err = o.emit(ctx, projections.EventSSOProviderRefused, tenantID, raw)
	return err
}

// RecordProviderRoles records that a later answer of the source gave other roles.
func (o *Orchestrator) RecordProviderRoles(ctx context.Context, tenantID string, in projections.SSORolesChanged) error {
	if tenantID == "" || in.Subject == "" {
		return errors.New("orchestrator: a change of roles needs a tenant and a subject")
	}
	in.At = in.At.UTC()
	if in.Roles == nil {
		in.Roles = []string{}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Subject})
	_, err = o.emit(ctx, projections.EventSSORolesChanged, tenantID, raw)
	return err
}
