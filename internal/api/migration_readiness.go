// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/store"
)

// agentQuietAfter is how long without a heartbeat before a page says that an
// agent is not reporting. Agents beat every 30 seconds unless told otherwise.
const agentQuietAfter = 5 * time.Minute

// targetExecution reads, from a target alone, how a run would carry a member
// there and which agent it names.
func targetExecution(target store.DeploymentTarget) (model, agentID string) {
	if !custody.TargetExecutorIsAgent(target.Config) {
		return migration.ExecutionCloudStore, ""
	}
	var assignment struct {
		RequiredAgentID string `json:"required_agent_id"`
	}
	_ = json.Unmarshal(target.Config, &assignment)
	if vantage, _ := connector.EffectiveTargetVantage(target.Type, target.Config); vantage == connector.VantageNetworkRelay {
		return migration.ExecutionAppliance, strings.TrimSpace(assignment.RequiredAgentID)
	}
	hostAgent, err := connector.TargetHostAgentID(target.Config)
	if err != nil {
		return migration.ExecutionHost, ""
	}
	return migration.ExecutionHost, hostAgent
}

// unnamedAgent stands for an agent whose name the caller may not read.
const unnamedAgent = "the agent of this service"

// migrationNeeds lists the job kinds and the agent a run depends on for one
// target, and names that agent.
func (a *API) migrationNeeds(ctx context.Context, tenantID string, target store.DeploymentTarget) (string, []migration.Need) {
	model, agentID := targetExecution(target)
	var needs []migration.Need
	if a.agentJobClaimable != nil {
		for _, kind := range (migration.MemberBinding{ExecutionModel: model}).JobKinds() {
			need := migration.Need{Kind: migration.NeedJobKind, Name: kind, Ready: a.agentJobClaimable(kind),
				Detail: "agents may claim this job"}
			if !need.Ready {
				need.Detail = "add it to agent_channel.claimable_job_kinds and restart the control plane"
			}
			needs = append(needs, need)
		}
	}
	if agentID == "" {
		return "", needs
	}
	if !applicationSectionAllowed(ctx, tenantID, authz.AgentsRead) {
		return "", append(needs, migration.Need{Kind: migration.NeedAgent, Name: unnamedAgent,
			Detail: "which agent this is, and whether it reports, is shown to people with agents:read"})
	}
	agent, err := a.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return "", append(needs, migration.Need{Kind: migration.NeedAgent, Name: agentID,
			Detail: "this agent is not enrolled: assign the target to an enrolled agent"})
	}
	need := migration.Need{Kind: migration.NeedAgent, Name: agent.Name}
	role := "--relay-claim and --host-exec-profile"
	if model == migration.ExecutionAppliance {
		role = "--relay-claim"
	}
	switch {
	case agent.Status == "offboarded":
		need.Detail = "this agent was removed: enroll one on that host and assign the target to it"
	case agent.LastSeenAt == nil || time.Since(*agent.LastSeenAt) > agentQuietAfter:
		need.Detail = "this agent is not reporting: start it with " + role
	default:
		need.Ready, need.Detail = true, "reporting; it must run with "+role
	}
	return agent.Name, append(needs, need)
}

// addMigrationStartRefusals asks the start's own checks about every member, so
// that the assessment does not call ready what the start would refuse. It
// changes nothing, and runs only when the caller names the new issuer.
func (a *API) addMigrationStartRefusals(ctx context.Context, tenantID string, req migrationAssessRequest, facts map[string]migration.MemberFacts) {
	authorityID, externalCAID := strings.TrimSpace(req.NewAuthorityID), strings.TrimSpace(req.NewExternalCAID)
	if a.store == nil || a.orch == nil || (authorityID == "" && externalCAID == "") {
		return
	}
	refuse := func(member, reason string) {
		f, ok := facts[member]
		if !ok {
			f = migration.MemberFacts{Member: member}
		}
		if reason = strings.TrimPrefix(reason, "migration: "); !slices.Contains(f.Refusals, reason) {
			f.Refusals = append(f.Refusals, reason)
		}
		facts[member] = f
	}
	refuseAll := func(reason string) {
		for _, wave := range req.Waves {
			for _, member := range wave.Members {
				refuse(member, reason)
			}
		}
	}
	issuer, err := a.migrationIssuer(ctx, tenantID, authorityID, externalCAID, req.NewTrustAnchorPEM)
	if err != nil {
		refuseAll(err.Error())
		return
	}
	bindings := map[string]migrationStartMember{}
	for _, b := range req.MemberBindings {
		bindings[strings.TrimSpace(b.IdentityID)] = b
	}
	run := migration.Run{ID: "assessment", RevokePredecessors: req.RevokePredecessors}
	complete := true
	for _, requested := range req.Waves {
		wave := migration.RunWave{ID: strings.TrimSpace(requested.ID), Ordinal: requested.Ordinal}
		for _, id := range requested.Members {
			b := bindings[id]
			member, _, err := a.buildMigrationMember(ctx, tenantID, issuer.id, issuer.anchorPEM, issuer.anchorFingerprint, id, b.AgentID, b.TrustAnchorPath)
			if err != nil {
				refuse(id, err.Error())
				complete = false
				continue
			}
			if held := member.Binding.TrustAlreadyHeld; held != "" {
				f := facts[id]
				f.TrustHeld = held
				// Nothing to distribute, so no run waits for that job.
				f.Needs = slices.DeleteFunc(f.Needs, func(need migration.Need) bool {
					return need.Kind == migration.NeedJobKind && need.Name == "trust.distribute"
				})
				facts[id] = f
			}
			member.Binding.IssuingAuthoritySource = issuer.source
			wave.Members = append(wave.Members, member)
		}
		run.Waves = append(run.Waves, wave)
	}
	shared := migration.SharedBindings(run)
	for _, refused := range shared {
		refuse(refused.Member, refused.Detail)
	}
	if !complete || len(shared) > 0 {
		return
	}
	if run.RevokePredecessors {
		if err := a.bindSwitchPredecessorAuthorities(ctx, tenantID, &run); err != nil {
			refuseAll(err.Error())
			return
		}
	}
	if err := migration.ValidateExecutableRunForStart(run); err != nil {
		refuseAll(err.Error())
	}
}
