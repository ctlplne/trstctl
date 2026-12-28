// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// migrationRunView is a run with what a reader needs beside its record: what it
// waits for, and, for one run, what a rollback would put back.
type migrationRunView struct {
	migration.Run
	Waiting         []migrationWait           `json:"waiting,omitempty"`
	RollbackPreview *migrationRollbackPreview `json:"rollback_preview,omitempty"`
}

// migrationWait is one step of a running or rolling-back run that has not
// reported: for what it waits, since when, and what to do.
type migrationWait struct {
	WaveID     string     `json:"wave_id"`
	IdentityID string     `json:"identity_id"`
	Service    string     `json:"service"`
	JobKind    string     `json:"job_kind"`
	AgentName  string     `json:"agent_name,omitempty"`
	Reason     string     `json:"reason"`
	Since      *time.Time `json:"since,omitempty"`
	Detail     string     `json:"detail"`
}

// Closed set of reasons a step waits.
const (
	waitJobNotAllowed  = "job_kind_not_allowed"
	waitAgentRemoved   = "agent_removed"
	waitAgentQuiet     = "agent_not_reporting"
	waitAgentWorking   = "agent_working"
	waitAgent          = "waiting_for_agent"
	waitControlPlane   = "waiting_for_control_plane"
	waitDeliveryFailed = "delivery_failed"
	waitTraffic        = "waiting_for_traffic"
)

// agentTakesWithin is how long a reporting agent may take to claim a job before
// the page says that it has not.
const agentTakesWithin = 2 * time.Minute

func (a *API) migrationWaits(ctx context.Context, tenantID string, run migration.Run) ([]migrationWait, error) {
	actions := migration.ReconcileActions(run)
	keys := make([]string, 0, len(actions))
	for _, action := range actions {
		keys = append(keys, orchestrator.MigrationActionKey(run, action))
	}
	jobs, err := a.store.MigrationJobs(ctx, tenantID, keys)
	if err != nil {
		return nil, err
	}
	var out []migrationWait
	agents := map[string]store.Agent{}
	for _, action := range actions {
		member, ok := migration.Member(run, action.WaveID, action.IdentityID)
		job, queued := jobs[orchestrator.MigrationActionKey(run, action)]
		if !ok || !queued {
			continue
		}
		since := job.QueuedAt.UTC()
		wait := migrationWait{WaveID: action.WaveID, IdentityID: action.IdentityID, Service: member.Binding.Target,
			JobKind: job.Destination, Since: &since}
		agentID := member.Binding.RequiredAgentID
		if job.Destination == orchestrator.DestinationMigrationApplianceIssue ||
			job.Destination == orchestrator.DestinationIncidentMigrationRevoke {
			agentID = ""
		}
		var agent store.Agent
		known := false
		if agentID != "" {
			if agent, known = agents[agentID]; !known {
				if found, err := a.store.GetAgent(ctx, tenantID, agentID); err == nil {
					agent, known, agents[agentID] = found, true, found
				} else if !store.IsNotFound(err) {
					return nil, err
				}
			}
			wait.AgentName = agent.Name
		}
		a.explainMigrationWait(&wait, job, agentID, agent, known, time.Now())
		if agentID != "" && !applicationSectionAllowed(ctx, tenantID, authz.AgentsRead) {
			withholdAgent(&wait)
		}
		out = append(out, wait)
	}
	if run.Status == migration.RunRunning {
		for _, ref := range migration.AwaitingObservedTraffic(run) {
			member := ref.Member
			out = append(out, migrationWait{WaveID: ref.WaveID, IdentityID: member.IdentityID, Service: member.Binding.Target,
				Reason: waitTraffic, Since: member.LiveVerifiedAt,
				Detail: "the new certificate is served; waiting for an observer to see new connections to this service. " +
					"Check that an observer reports for this address"})
		}
	}
	return out, nil
}

// withholdAgent takes the name and the state of an agent out of a waiting step, for a
// caller who may not read agents.
func withholdAgent(wait *migrationWait) {
	wait.AgentName = ""
	switch wait.Reason {
	case waitAgentRemoved, waitAgentQuiet, waitAgentWorking, waitAgent:
		wait.Reason, wait.Detail = waitAgent, "waiting for "+unnamedAgent+
			". Which agent it is, and whether it reports, is shown to people with agents:read"
	}
}

func (a *API) explainMigrationWait(wait *migrationWait, job store.MigrationJob, agentID string, agent store.Agent, known bool, now time.Time) {
	switch {
	case job.Status == "failed":
		wait.Reason, wait.Detail = waitDeliveryFailed,
			"the job stopped after repeated failures. Check "+transport.AgentLog+", then roll the run back"
	case agentID == "":
		wait.Reason, wait.Detail = waitControlPlane, "the control plane is doing this step; if it stays, check the server log"
	case a.agentJobClaimable != nil && !a.agentJobClaimable(job.Destination):
		wait.Reason, wait.Detail = waitJobNotAllowed,
			"agents may not claim "+job.Destination+". Add it to agent_channel.claimable_job_kinds and restart the control plane; the run then goes on"
	case !known || agent.Status == "offboarded":
		wait.Reason, wait.Detail = waitAgentRemoved,
			"the agent of this service was removed, so nothing can do this step. Roll the run back or end it, "+
				"enroll an agent on that host, assign the target to it and start a new run"
	case job.ClaimedByAgentID != "" && job.LeaseEnds != nil && job.LeaseEnds.After(now):
		wait.Reason, wait.Detail = waitAgentWorking, "agent "+agent.Name+" is doing this step"
	case agent.LastSeenAt == nil || now.Sub(*agent.LastSeenAt) > agentQuietAfter:
		last := "it has never reported"
		if agent.LastSeenAt != nil {
			last = "its last report was " + agent.LastSeenAt.UTC().Format("2006-01-02 15:04 UTC")
		}
		wait.Reason, wait.Detail = waitAgentQuiet, "agent "+agent.Name+" is not reporting ("+last+"). Start it on its host; the run then goes on"
	default:
		wait.Reason, wait.Detail = waitAgent, "waiting for agent "+agent.Name+" to take the job"
		if now.Sub(job.QueuedAt) > agentTakesWithin {
			wait.Detail = "agent " + agent.Name + " reports but has not taken the job. Check that it runs with --relay-claim and --host-exec-profile"
		}
	}
}

// migrationRollbackPreview says, before a rollback, what each service gets back.
type migrationRollbackPreview struct {
	// Refused says why the run cannot be rolled back at all.
	Refused  string                     `json:"refused,omitempty"`
	Services []migrationRollbackService `json:"services"`
}

type migrationRollbackService struct {
	IdentityID   string     `json:"identity_id"`
	IdentityName string     `json:"identity_name,omitempty"`
	Service      string     `json:"service"`
	Serial       string     `json:"serial,omitempty"`
	Fingerprint  string     `json:"fingerprint"`
	Issuer       string     `json:"issuer,omitempty"`
	NotAfter     *time.Time `json:"not_after,omitempty"`
	GoesBack     bool       `json:"goes_back"`
	Detail       string     `json:"detail"`
}

// migrationRollbackPreviewFor asks the engine what a rollback started now would
// do, and names the certificate behind each service it has started.
func (a *API) migrationRollbackPreviewFor(ctx context.Context, tenantID string, run migration.Run) (*migrationRollbackPreview, error) {
	switch run.Status {
	case migration.RunRunning, migration.RunPaused, migration.RunHalted, migration.RunComplete:
	default:
		return nil, nil
	}
	out := &migrationRollbackPreview{Services: []migrationRollbackService{}}
	gone, err := a.membersTheHostCannotRestore(ctx, tenantID, run)
	if err != nil {
		return nil, err
	}
	after, _, err := migration.StartRollback(migration.KeepSuccessors(run, gone), time.Now().UTC())
	if err != nil {
		out.Refused, after = strings.TrimPrefix(err.Error(), "migration: "), run
	}
	var ids []string
	for _, wave := range run.Waves {
		for _, member := range wave.Members {
			if wave.Started {
				ids = append(ids, member.IdentityID)
			}
		}
	}
	identities, err := a.store.ListIdentitiesByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	for wi := len(run.Waves) - 1; wi >= 0; wi-- {
		if !run.Waves[wi].Started {
			continue
		}
		for mi, member := range run.Waves[wi].Members {
			b := member.Binding
			row := migrationRollbackService{IdentityID: member.IdentityID, Service: b.Target,
				Fingerprint: b.PredecessorFingerprint, NotAfter: b.PredecessorNotAfter}
			if i := slices.IndexFunc(identities, func(id store.Identity) bool { return id.ID == member.IdentityID }); i >= 0 {
				row.IdentityName = identities[i].Name
			}
			cert, err := a.store.GetCertificate(ctx, tenantID, b.PredecessorCertificateID)
			switch {
			case err == nil:
				row.Serial, row.Issuer, row.NotAfter = cert.Serial, cert.Issuer, cert.NotAfter
			case !store.IsNotFound(err):
				return nil, err
			}
			kept := after.Waves[wi].Members[mi].KeptSuccessor
			ended := row.NotAfter != nil && !time.Now().Before(*row.NotAfter)
			switch {
			case kept != "" || ended:
				row.Detail = "cannot go back: its previous certificate has ended. It stays on the new certificate. " +
					"If it must leave the new CA, issue a new certificate from the old CA and deploy it to this service"
			case out.Refused != "":
				row.Detail = "no rollback is possible for this run"
			default:
				row.GoesBack, row.Detail = true, "gets this certificate back"
			}
			out.Services = append(out.Services, row)
		}
	}
	return out, nil
}

func (a *API) migrationRunViewFor(ctx context.Context, tenantID string, run migration.Run) (migrationRunView, error) {
	view := migrationRunView{Run: run}
	if run.Status != migration.RunRunning && run.Status != migration.RunRollingBack {
		return view, nil
	}
	var err error
	view.Waiting, err = a.migrationWaits(ctx, tenantID, run)
	return view, err
}
