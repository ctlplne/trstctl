// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// Why an operator cannot end a job.
var (
	// ErrAgentJobNotHeld means the named agent holds no such unfinished job.
	ErrAgentJobNotHeld = errors.New("that agent holds no unfinished job with this number")
	// ErrAgentJobLive means the agent may still run the job and report it.
	ErrAgentJobLive = errors.New("the agent that holds this job is enrolled and within its lease, so it may still run it and report")
	// ErrAgentJobReason means the reason is missing or too long.
	ErrAgentJobReason = errors.New("say why the job is ended, in at most 1024 bytes")
)

// EventAgentJobEnded is the audit event of a job that an operator ended or
// that ended because its agent left. It has no projection: the outbox row is
// the state, and this event is the record of who decided.
const EventAgentJobEnded = "agent.job.ended"

// endLeftAgentWork ends the jobs that a gone agent still holds. Whether the host
// ran them is unknown, so none is offered again; the operator decides. An agent
// whose certificates are gone may enroll again under its name, and then finishes
// the renewals that it had started (keepRenewals); an offboarded one does not.
func (o *Orchestrator) endLeftAgentWork(ctx context.Context, tenantID, agentID string, keepRenewals bool) error {
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return o.store.EndAgentClaimedJobsTx(ctx, tx, tenantID, agentID, store.AgentJobEndedAgentLeft, keepRenewals, time.Now().UTC(), func(jobs int) error {
			return o.recordAgentJobEnded(ctx, tenantID, map[string]any{"agent_id": agentID, "reason": store.AgentJobEndedAgentLeft, "jobs": jobs})
		})
	})
}

func (o *Orchestrator) recordAgentJobEnded(ctx context.Context, tenantID string, body map[string]any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	_, err = o.log.Append(ctx, events.Event{Type: EventAgentJobEnded, TenantID: tenantID,
		SchemaVersion: events.DefaultSchemaVersion, Data: data})
	return err
}

// EndAgentJob is the operator's decision that a job held by an agent is over.
// jobRef is the number the agent and the history show. The reason goes to the
// audit log, with the actor, before the job ends.
func (o *Orchestrator) EndAgentJob(ctx context.Context, tenantID, agentID string, jobRef int64, reason string) (store.AgentJobHold, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > maxUncertainReasonBytes {
		return store.AgentJobHold{}, ErrAgentJobReason
	}
	row, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, jobRef)
	if !ok || row <= 0 {
		return store.AgentJobHold{}, ErrAgentJobNotHeld
	}
	var hold store.AgentJobHold
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var found bool
		var err error
		if hold, found, err = o.store.HeldAgentJobTx(ctx, tx, tenantID, agentID, row); err != nil {
			return err
		}
		if !found {
			return ErrAgentJobNotHeld
		}
		if hold.Live {
			return fmt.Errorf("%w; its lease ends %s. Wait for that, or offboard the agent", ErrAgentJobLive, hold.LeaseEnds.UTC().Format(time.RFC3339))
		}
		actor := ""
		if a, ok := events.ActorFromContext(ctx); ok {
			actor = a.Subject
		}
		if err := o.recordAgentJobEnded(ctx, tenantID, map[string]any{"agent_id": agentID, "job_id": jobRef, "kind": hold.Destination,
			"reason": store.AgentJobEndedByOperator, "operator_reason": reason, "actor": actor}); err != nil {
			return err
		}
		return o.store.EndHeldAgentJobTx(ctx, tx, tenantID, hold, time.Now().UTC())
	})
	return hold, err
}

// replacementWaitsOn explains why a replacement cannot start yet. When one job
// that an agent holds is the cause, it names the job, the agent, since when it
// waits and the command that ends it.
func (o *Orchestrator) replacementWaitsOn(ctx context.Context, tx pgx.Tx, tenantID, originalID, targetID string) string {
	const plain = "earlier lifecycle or destination work is pending; wait for its terminal receipt before replacement"
	hold, found, err := o.store.AgentJobHoldingTargetTx(ctx, tx, tenantID, originalID, store.ConnectorTargetLanePrefix+targetID)
	if err != nil || !found || hold.AgentID == "" {
		return plain
	}
	name := hold.AgentName
	if name == "" {
		name = hold.AgentID
	}
	job := tenantview.MaskID(tenantID, tenantview.OutboxID, hold.Row)
	text := fmt.Sprintf("%s: job %d (%s) is held by agent %s and has waited since %s",
		plain, job, hold.Destination, name, hold.QueuedAt.UTC().Format(time.RFC3339))
	if hold.LeaseEnds != nil {
		text += fmt.Sprintf("; its lease ends %s", hold.LeaseEnds.UTC().Format(time.RFC3339))
	}
	return text + fmt.Sprintf(". If that agent is gone or will never report, end the job: trstctl-cli agents end-job %s %d --reason \"<why>\". "+
		"The effect may have happened on the host, so check the host first", hold.AgentID, job)
}
