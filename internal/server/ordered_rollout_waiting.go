// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// A run never waits silently. A job that can no longer be answered is asked
// again or stops the run, an agent that cannot do a job is named before the job
// is queued, and a job that nobody takes is said to the people who own the
// certificate and the place.

// reconcileOrderedRolloutJobs compares the jobs that a run sent with the queue.
// An answer reaches the run before its job is closed, so a job that is closed
// while the run still waits for it will never be answered.
func (s *Server) reconcileOrderedRolloutJobs(ctx context.Context, tenantID, runID string) error {
	plan, run, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	sent := run.Outstanding(plan)
	if len(sent) == 0 {
		return nil
	}
	keys := make([]string, 0, len(sent))
	for _, job := range sent {
		keys = append(keys, job.Key)
	}
	queued, err := s.store.OrderedRolloutQueuedJobs(ctx, tenantID, keys, time.Now())
	if err != nil {
		return err
	}
	// Read the run again: a report may have arrived between the two reads.
	_, current, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	for _, job := range current.Outstanding(plan) {
		if !slices.ContainsFunc(sent, func(o orderedrollout.Outstanding) bool { return o == job }) {
			continue
		}
		row, found := queued[job.Key]
		var in orderedrollout.Input
		switch {
		case !found || !row.Open:
			how := "it is no longer on the queue"
			if found {
				how = "the queue closed it as " + row.Ended
			}
			in = lostRolloutJob(job, "the job ended without an answer that could be recorded ("+how+"); the control plane's log says why", false)
		default:
			off, err := s.orderedRolloutDestinationOff(ctx, tenantID, plan, job.DestinationID)
			if err != nil {
				return err
			}
			// The key home's renewal is held on the queue by the same switch, and
			// keeps the key it made.
			if off != "" {
				if !job.KeyHome {
					if err := s.store.CancelOrderedRolloutJob(ctx, tenantID, job.Key); err != nil {
						return err
					}
				}
				in = lostRolloutJob(job, off, true)
				break
			}
			agentID := rolloutJobAgent(plan, job)
			agent, err := s.store.GetAgent(ctx, tenantID, agentID)
			if err != nil && !store.IsNotFound(err) {
				return err
			}
			if err != nil || agent.OffboardedAt != nil {
				name := agent.Name
				if name == "" {
					name = agentID
				}
				in = lostRolloutJob(job, "agent "+name+" was removed, so nothing can do this work: enroll an agent under that name on its host again", true)
				break
			}
			if job.KeyHome && row.Parked {
				// The job was set aside after the run had released it.
				if _, err := s.store.ReleaseParkedAgentJob(ctx, tenantID, job.Key); err != nil {
					return err
				}
			}
			continue
		}
		if _, err := s.orch.ApplyOrderedRollout(ctx, tenantID, runID, "", in); err != nil {
			return err
		}
	}
	return nil
}

// orderedRolloutDestinationOff says why nothing may go to a destination of an
// order now, or "". Switching a destination off stops every delivery to it, also
// one of a run that is under way.
func (s *Server) orderedRolloutDestinationOff(ctx context.Context, tenantID string, plan orderedrollout.Plan, destinationID string) (string, error) {
	approved, _, found := plan.Destination(destinationID)
	if !found {
		return "", nil // the connection from the clients' side names none
	}
	target, err := s.store.GetDeploymentTarget(ctx, tenantID, destinationID)
	if store.IsNotFound(err) {
		return "the destination " + approved.TargetName + " is gone", nil
	}
	if err != nil {
		return "", err
	}
	if !target.Enabled {
		return "the destination " + approved.TargetName + " is switched off", nil
	}
	return "", nil
}

// noteClosedKeyJob tells a stopped run when the failed renewal job of its key
// home has ended for good, so that it says what is still possible.
func (s *Server) noteClosedKeyJob(ctx context.Context, tenantID, runID string) error {
	plan, run, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil || run.Status != orderedrollout.StatusStopped {
		return err
	}
	phase := orderedrollout.Phase("")
	switch run.Step {
	case orderedrollout.StepKey:
		phase = "key"
	case orderedrollout.StepSwitch:
		phase = orderedrollout.PhaseSwitch
	default:
		return nil
	}
	job := run.Jobs[orderedrollout.JobKey(plan.KeyHome, phase)]
	if job == nil || job.State != orderedrollout.JobStopped || job.Closed {
		return nil
	}
	prepared, err := keyHomeRenewal(run)
	if err != nil {
		return err
	}
	queued, err := s.store.OrderedRolloutQueuedJobs(ctx, tenantID, []string{prepared.Key}, time.Now())
	if err != nil {
		return err
	}
	if row, found := queued[prepared.Key]; found && row.Open {
		return nil
	}
	_, err = s.orch.ApplyOrderedRollout(ctx, tenantID, runID, "", orderedrollout.Input{Kind: orderedrollout.InputKeyClosed})
	return err
}

// lostRolloutJob is what a run hears about a job that will not be answered. A
// final one stops the run; any other is asked again a few times first.
func lostRolloutJob(job orderedrollout.Outstanding, why string, final bool) orderedrollout.Input {
	if job.KeyHome {
		return orderedrollout.Input{Kind: orderedrollout.InputKeyFailed, Reason: why}
	}
	in := orderedrollout.Input{Kind: orderedrollout.InputJobFailed, DestinationID: job.DestinationID, Phase: job.Phase,
		Generation: job.Generation, Reason: why}
	if final {
		in.Kind, in.Reason, in.Report = orderedrollout.InputAnswer, "", &orderedrollout.Report{Error: why, Refused: true}
	}
	return in
}

// rolloutJobAgent is the agent that a queued job of a run is addressed to.
func rolloutJobAgent(plan orderedrollout.Plan, job orderedrollout.Outstanding) string {
	if d, _, ok := plan.Destination(job.DestinationID); ok {
		return d.AgentID
	}
	if plan.Observe != nil {
		return plan.Observe.AgentID
	}
	return ""
}

// rolloutWorkAgent is the agent that a piece of work goes to and the kind of its
// job. Work without a job, and a job that only tells an agent to forget, needs none.
func rolloutWorkAgent(plan orderedrollout.Plan, w orderedrollout.Work) (string, string, bool) {
	kind := ""
	switch w.Kind {
	case orderedrollout.WorkStep:
		kind = orderedrollout.JobStep
	case orderedrollout.WorkOffer:
		kind = orderedrollout.JobOffer
	case orderedrollout.WorkRenew, orderedrollout.WorkRelease:
		kind = agentJobKindEndpointRenew
	case orderedrollout.WorkObserve:
		if plan.Observe == nil {
			return "", "", false
		}
		return plan.Observe.AgentID, orderedrollout.JobObserve, true
	default:
		return "", "", false
	}
	d, _, ok := plan.Destination(w.DestinationID)
	return d.AgentID, kind, ok
}

// OrderedRolloutAgentGap says why an agent would never take a job of this kind,
// or "" when it can, or when it has not said yet what it can do.
func (s *Server) OrderedRolloutAgentGap(ctx context.Context, tenantID, agentID, kind string) (string, error) {
	agent, err := s.store.GetAgent(ctx, tenantID, agentID)
	if store.IsNotFound(err) {
		return "agent " + agentID + " is not enrolled", nil
	}
	if err != nil {
		return "", err
	}
	if agent.OffboardedAt != nil {
		return "agent " + agent.Name + " was removed", nil
	}
	if !s.claimableJobKinds[kind] {
		return "the control plane hands out no " + kind + " jobs: add endpoint.renew to agent_channel.claimable_job_kinds " +
			"(TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS) and restart it", nil
	}
	var report transport.ExecutorReport
	if agent.ExecutorsReportedAt == nil || json.Unmarshal(agent.Executors, &report) != nil {
		return "", nil
	}
	if report.HostProfileError != "" {
		return "agent " + agent.Name + " cannot read its host profile: " + report.HostProfileError, nil
	}
	if report.PendingReportError != "" {
		return "agent " + agent.Name + " takes no new jobs: " + report.PendingReportError, nil
	}
	at := slices.IndexFunc(report.Kinds, func(k transport.ExecutorKind) bool { return k.Kind == kind })
	if at < 0 {
		return "agent " + agent.Name + " runs version " + report.Version + ", which has no " + kind +
			" jobs: upgrade it to the version of the control plane", nil
	}
	var missing []string
	for _, flag := range report.Kinds[at].MissingFlags {
		// A network relay works on appliances and needs no host profile for them.
		if flag == "--host-exec-profile" && slices.Contains(agent.Roles, "network") {
			continue
		}
		missing = append(missing, flag)
	}
	if len(missing) > 0 {
		return "agent " + agent.Name + " runs without " + strings.Join(missing, " and ") + ": start it with that to take " + kind + " jobs", nil
	}
	return "", nil
}

// OrderedRolloutWaiting lists what a run waits for: jobs that no agent has
// taken, and units that could not be asked.
func (s *Server) OrderedRolloutWaiting(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run) ([]api.OrderedRolloutWaiting, error) {
	if run.Step.Over() {
		return nil, nil
	}
	sent := run.Outstanding(plan)
	keys := make([]string, 0, len(sent))
	for _, job := range sent {
		keys = append(keys, job.Key)
	}
	queued, err := s.store.OrderedRolloutQueuedJobs(ctx, tenantID, keys, time.Now())
	if err != nil {
		return nil, err
	}
	var out []api.OrderedRolloutWaiting
	for _, job := range sent {
		if row, found := queued[job.Key]; !found || !row.Open || row.Held || row.Parked ||
			slices.ContainsFunc(out, func(w api.OrderedRolloutWaiting) bool { return w.DestinationID == job.DestinationID }) {
			continue
		}
		destination, _, _ := plan.Destination(job.DestinationID)
		entry := api.OrderedRolloutWaiting{DestinationID: job.DestinationID, Name: destination.TargetName,
			Phase: string(job.Phase), Since: job.SentAt}
		agentID := rolloutJobAgent(plan, job)
		agent, err := s.store.GetAgent(ctx, tenantID, agentID)
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
		entry.Agent, entry.LastSeenAt = agent.Name, agent.LastSeenAt
		kind := orderedrollout.JobStep
		if job.KeyHome {
			kind = agentJobKindEndpointRenew
		}
		gap, err := s.OrderedRolloutAgentGap(ctx, tenantID, agentID, kind)
		if err != nil {
			return nil, err
		}
		entry.Why = "agent " + agent.Name + " has not taken the job"
		switch {
		case gap != "":
			entry.LookAt = gap
		case agent.LastSeenAt != nil && agent.ExecutorsReportedAt == nil:
			entry.LookAt = "agent " + agent.Name + " (version " + agent.Version + ") has never said what it can do: its version may be too old " +
				"for ordered rollouts. Upgrade it to the version of the control plane, and check that it runs with --relay-claim"
		case agent.LastSeenAt == nil:
			entry.LookAt = "the agent has never connected: start it on its host with --relay-claim"
		default:
			entry.LookAt = "on the host of agent " + agent.Name + ": is the agent running with --relay-claim, and does it reach the control plane? Its log says why it takes no job"
		}
		out = append(out, entry)
	}
	for _, w := range run.Waits(plan) {
		if slices.ContainsFunc(out, func(o api.OrderedRolloutWaiting) bool { return o.DestinationID == w.DestinationID }) {
			continue
		}
		entry := api.OrderedRolloutWaiting{DestinationID: w.DestinationID, Name: w.Name, Phase: string(w.Phase), Since: w.Since, Why: w.Why, LookAt: w.LookAt}
		if agent, err := s.store.GetAgent(ctx, tenantID, rolloutJobAgent(plan, orderedrollout.Outstanding{DestinationID: w.DestinationID})); err == nil {
			entry.Agent, entry.LastSeenAt = agent.Name, agent.LastSeenAt
		}
		out = append(out, entry)
	}
	return out, nil
}
