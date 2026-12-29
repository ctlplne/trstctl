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

// RecordSSOSignIn appends the evidence of one completed sign-in through an
// identity provider or a directory. The projection keeps the last one per
// person for People and roles.
func (o *Orchestrator) RecordSSOSignIn(ctx context.Context, tenantID string, in projections.SSOSignInSucceeded) error {
	if tenantID == "" || in.Subject == "" || in.Method == "" {
		return errors.New("orchestrator: recording a sign-in needs a tenant, a subject and a method")
	}
	in.At = in.At.UTC()
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: in.Subject})
	_, err = o.emit(ctx, projections.EventSSOSignInSucceeded, tenantID, raw)
	return err
}

// EndSSOSessions ends every open browser session of one person. The event
// carries the administrator in its actor.
func (o *Orchestrator) EndSSOSessions(ctx context.Context, tenantID, subject string, at time.Time) error {
	if tenantID == "" || subject == "" {
		return errors.New("orchestrator: ending sessions needs a tenant and a subject")
	}
	raw, err := json.Marshal(projections.SSOSessionsEnded{Subject: subject, At: at.UTC()})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventSSOSessionsEnded, tenantID, raw)
	return err
}
