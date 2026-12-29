// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// targetRefusal is why queued work waits: what its target answered, how often, and when it
// is tried next.
type targetRefusal struct {
	Refusal       string     `json:"refusal,omitempty"`
	Refusals      int        `json:"refusals,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
}

func refusalView(r store.OutboxRefusal, err error) targetRefusal {
	if err != nil || r.Reason == "" {
		return targetRefusal{}
	}
	return targetRefusal{Refusal: r.Reason, Refusals: r.Count, NextAttemptAt: r.NextAttemptAt}
}

// jobRefusal is the refusal of one secret-sync job's queued command.
func (a *API) jobRefusal(ctx context.Context, tenantID string, job store.SecretSyncJob) targetRefusal {
	if job.Status == store.SecretSyncJobDelivered {
		return targetRefusal{}
	}
	return refusalView(a.secrets.be.Store.OutboxRefusalByID(ctx, tenantID, job.OutboxID))
}

// refusalSchema adds the fields of targetRefusal to a schema's properties.
func refusalSchema(properties map[string]*Schema) map[string]*Schema {
	properties["refusal"] = &Schema{Type: "string", Description: "What the target answered when it last refused this, without any value that was sent."}
	properties["refusals"] = &Schema{Type: "integer", Description: "How often the target has refused it or could not be reached."}
	properties["next_attempt_at"] = &Schema{Type: "string", Format: "date-time", Description: "When trstctl tries again; absent when it does not."}
	return properties
}
