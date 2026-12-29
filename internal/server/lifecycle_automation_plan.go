// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// LifecycleAutomationPlan is the server-owned, effect-free explanation of the
// already-running F6 scheduler. It performs tenant-scoped reads only.
func (s *Server) LifecycleAutomationPlan(ctx context.Context, tenantID string, at time.Time) (api.LifecycleAutomationPlan, error) {
	at = at.UTC()
	interval := s.lifecycleSweepInterval()
	status := "running"
	maintenanceStatus := "open"
	deferral := s.maintenanceWindows.DeferralReason(at)
	var nextOpen *time.Time
	if s.lifecycleRenewBefore <= 0 || s.store == nil || s.orch == nil {
		status = "disabled"
	} else if deferral != "" {
		status = "deferred"
		maintenanceStatus = "closed"
		next := s.maintenanceWindows.NextOpen(at)
		if !next.IsZero() {
			next = next.UTC()
			nextOpen = &next
		}
	}

	plan := api.LifecycleAutomationPlan{
		Capability:  "lifecycle_automation",
		Ready:       status != "disabled",
		GeneratedAt: at,
		Scheduler: api.LifecycleAutomationScheduler{
			Status: status, RenewBefore: s.lifecycleRenewBefore.String(), RenewBeforeSeconds: int64(s.lifecycleRenewBefore.Seconds()),
			AlertBefore: s.lifecycleAlertBefore.String(), AlertBeforeSeconds: int64(s.lifecycleAlertBefore.Seconds()),
			Interval: interval.String(), IntervalSeconds: int64(interval.Seconds()), ARIFirst: true,
			MaintenanceWindowStatus: maintenanceStatus, MaintenanceDeferral: deferral, NextOpen: nextOpen,
		},
		Items: []api.LifecycleAutomationItem{},
		Controls: []api.LifecycleAutomationControl{
			{Action: "start", State: "available", Detail: "Review and queue one due renewal through the normal identity transition."},
			{Action: "pause", State: "configuration_only", Detail: "Maintenance windows pause new scheduler starts; changing them is an operator configuration action."},
			{Action: "resume", State: "automatic", Detail: "Deferred starts resume automatically when the next maintenance window opens."},
			{Action: "retry", State: "conditional", Detail: "A failed renewal can be reviewed as a new attempt once its earlier renewal job is terminal."},
			{Action: "cancel", State: "unavailable_after_enqueue", Detail: "Canceling renewal while keeping the identity active is unavailable. Revocation or retirement stops queued issuance retries after any live worker attempt ends or expires; completed external effects are retained."},
			{Action: "rollback", State: "conditional", Detail: "Use connector rollback only when a deployed predecessor and a connector-backed rollback procedure exist."},
		},
		PreviewWrites:          []string{},
		PreviewExternalEffects: []string{},
		ExecutionWrites: []string{
			"Append the reviewed identity.renewing event.",
			"Enqueue ca.renew in the same transaction; later delivery and rotation events become immutable evidence.",
		},
		ExecutionEffects: []string{
			"The outbox worker asks the CA for a successor credential and, when bound, asks the connector to deploy it.",
		},
		VerificationSteps: []string{
			"Confirm the identity reaches deployed or renewal_failed.",
			"Confirm the rotation run and connector delivery receipts name the successor and rollback reference.",
			"Confirm the same Idempotency-Key returns the original result instead of issuing again.",
		},
	}
	if s.store == nil {
		return plan, nil
	}

	rows, err := s.store.ListLifecycleAutomationInventory(ctx, tenantID, 500)
	if err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	outbox, err := s.store.GetLifecycleAutomationOutboxSummary(ctx, tenantID)
	if err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	shared, err := s.store.SharedTargets(ctx, tenantID)
	if err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	if len(rows) > 0 {
		plan.Summary.Monitored, plan.Summary.RenewalFailed = rows[0].Monitored, rows[0].RenewalFailed
	}
	unconfirmed, err := s.store.ListUnconfirmedInstallations(ctx, tenantID, nil, store.LifecycleAutomationReportLimit)
	if err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	for _, site := range unconfirmed {
		if site.Status != string(orchestrator.StateRenewalFailed) {
			plan.Summary.InstallationsUnconfirmed++
		}
	}
	// A site that its host verified and that is still Issued is not confirmed
	// either; the scheduler moves it on, and Home shows it until then.
	stuck, err := s.store.ListStuckInstallations(ctx, tenantID, at.Add(-stuckInstallationAfter), store.LifecycleAutomationReportLimit)
	if err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	plan.Summary.InstallationsUnconfirmed += len(stuck)
	if plan.Summary.DeliveriesFailed, err = s.store.CountUndeliveredSites(ctx, tenantID); err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	plan.Summary.OutboxPending = outbox.Pending
	plan.Summary.OutboxProcessing = outbox.Processing
	plan.Summary.OutboxFailed = outbox.Failed
	agents, err := s.renewingAgents(ctx, tenantID, rows)
	if err != nil {
		return api.LifecycleAutomationPlan{}, err
	}
	cutoff := at.Add(s.lifecycleRenewBefore)
	for _, row := range rows {
		item, err := s.lifecycleAutomationItem(ctx, tenantID, row, at, shared, agents)
		if err != nil {
			return api.LifecycleAutomationPlan{}, err
		}
		if item.Due {
			plan.Summary.DueNow++
		}
		plan.Items = append(plan.Items, item)
	}
	if plan.Summary.Monitored > len(rows) {
		// The page ends before the inventory does, so its own count of due ones may too.
		plan.Summary.DueNow, err = s.dueRenewals(ctx, tenantID, at, cutoff, shared)
	}
	return plan, err
}

// LifecycleAutomationItem is the plan's entry for one identity, or nil when the identity is
// not one that the scheduler renews.
func (s *Server) LifecycleAutomationItem(ctx context.Context, tenantID, identityID string, at time.Time) (*api.LifecycleAutomationItem, error) {
	if s.store == nil {
		return nil, nil
	}
	rows, err := s.store.LifecycleAutomationInventoryForIdentity(ctx, tenantID, identityID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	agents, err := s.renewingAgents(ctx, tenantID, rows[:1])
	if err != nil {
		return nil, err
	}
	item, err := s.lifecycleAutomationItem(ctx, tenantID, rows[0], at.UTC(), map[string]bool{rows[0].TargetID: rows[0].TargetID != ""}, agents)
	return &item, err
}

// renewingAgents returns, by destination, the agents that have to carry out the renewals which
// are queued or running among rows.
func (s *Server) renewingAgents(ctx context.Context, tenantID string, rows []store.LifecycleAutomationInventory) (map[string]store.Agent, error) {
	var destinations []string
	for _, row := range rows {
		if row.TargetID != "" && renewalInFlight(row) {
			destinations = append(destinations, row.TargetID)
		}
	}
	return s.store.DestinationAgents(ctx, tenantID, destinations)
}

func renewalInFlight(row store.LifecycleAutomationInventory) bool {
	return row.IdentityStatus == "renewing" || row.PendingRenewal
}

// lifecycleAutomationItem says what the scheduler does next with one identity, and what
// holds it. shared names the destinations that more than one identity may write to, agents
// the ones that carry out a renewal which is queued or running (renewingAgents).
func (s *Server) lifecycleAutomationItem(ctx context.Context, tenantID string, row store.LifecycleAutomationInventory, at time.Time, shared map[string]bool, agents map[string]store.Agent) (api.LifecycleAutomationItem, error) {
	served := store.Certificate{
		ID: row.CertificateID, Fingerprint: row.CertificateFingerprint,
		IssuingExternalCAID: row.CertificateExternalCAID,
		NotBefore:           row.CertificateStart, NotAfter: row.CertificateEnd, ValidityAnchor: row.CertificateValidityAnchor,
		CreatedAt: row.CertificateCreatedAt, Source: "issued", IssuanceIdempotencyKey: row.CertificateIssuanceKey,
		Status: row.CertificateStatus, RevocationReason: row.RevocationReason,
	}
	reason, due, err := s.lifecycleRenewalReasonForCertificate(ctx, tenantID, served, at, at.Add(s.lifecycleRenewBefore))
	if err != nil {
		return api.LifecycleAutomationItem{}, err
	}
	source, explanation := lifecycleRenewalSourceFor(reason)
	blockers := []string{}
	held := row.DeliveryUnverified
	if held {
		// An installation that only could not be checked is renewed on time all the same.
		site, unconfirmed, err := s.unconfirmedInstallation(ctx, tenantID, row.IdentityID)
		if err != nil {
			return api.LifecycleAutomationItem{}, err
		}
		if unconfirmed && site.Fingerprint == row.CertificateFingerprint {
			held = false
			if !due {
				source = "unconfirmed_installation"
				explanation = "No check has confirmed the installed certificate yet. It is checked again, and renewed at the usual time."
			}
		}
	}
	if held {
		waiting, found, err := s.store.IdentityWaitingDelivery(ctx, tenantID, row.IdentityID)
		if err != nil {
			return api.LifecycleAutomationItem{}, err
		}
		if found {
			held, due = false, false
			if row.LatestRunStatus == "succeeded" {
				row.LatestRunStatus = "waiting"
			}
			source = "delivery_waiting"
			explanation = "The new certificate is not at its destination yet. It is delivered again by itself, and renewed at the usual time."
			blockers = append(blockers, "Delivery to "+waiting.Target+" waits: "+waiting.Detail+" Repair that, and use Retry delivery to try at once.")
		}
	}
	if held {
		due = false
		source = "unverified_delivery"
		explanation = "Delivery or verification failed. The certificate the endpoint serves is still unconfirmed."
		blockers = append(blockers, "Repair the destination or its verifier. In identity details, check the target and fingerprint. Use Retry delivery when available to reuse the issued certificate. Otherwise review the failed delivery in connector health. Confirm the certificate served before resuming automatic renewal.")
	}
	if renewalInFlight(row) {
		due = false
		source = "in_flight"
		explanation = "Renewal is already queued or running."
		blocker := "The existing renewal is still queued or running; follow its retry evidence before starting another renewal."
		if agent, named := agents[row.TargetID]; named {
			if absence := api.AgentAbsence(agent, at, s.agentHeartbeatInterval); absence != "" {
				explanation = "Renewal waits for agent " + agent.Name + ", which " + absence + "."
				blocker = "The renewal waits for agent " + agent.Name + ", which " + absence + ". Start the agent on its host, or give the destination another agent. " +
					"The renewal then goes on by itself. Until then the endpoint serves the certificate it has."
			}
		}
		blockers = append(blockers, blocker)
	}
	if pausedTarget, paused := orchestrator.RenewalPausedTarget(store.Identity{Attributes: row.Attributes}); paused {
		due = false
		source = "paused_by_operator_rollback"
		explanation = "An operator rolled this target back; automatic renewal is paused there until an operator resumes it."
		blockers = append(blockers, "Resume renewal on target "+pausedTarget+" (POST /api/v1/identities/{id}/renewal/resume) once the rollback is understood; expiry alerts keep firing meanwhile.")
	}
	if shared[row.TargetID] {
		conflicts, err := s.store.ConflictingTargetBindings(ctx, tenantID, row.TargetID, row.IdentityID, row.PredecessorID, false)
		if err != nil {
			return api.LifecycleAutomationItem{}, err
		}
		if len(conflicts) != 0 {
			due = false
			source = "target_conflict"
			explanation = "Renewal is held because another active identity can write this destination."
			blockers = append(blockers, "Destination "+row.TargetID+" also has active identity "+strings.Join(conflicts, ", ")+". Retire or move the competing identity, then verify the served certificate before resuming renewal.")
		}
	}
	if deferral := s.maintenanceWindows.DeferralReason(at); deferral != "" && due {
		blockers = append(blockers, deferral)
	}
	rule, err := s.lifecycleRuleEnd(ctx, tenantID, row)
	if err != nil {
		return api.LifecycleAutomationItem{}, err
	}
	endsFirst := false
	if rule.endsAt != nil && row.CertificateEnd != nil {
		// The next renewal is due now, or when the renewal window of this certificate opens.
		next := row.CertificateEnd.Add(-s.lifecycleRenewBefore)
		if next.Before(at) {
			next = at
		}
		if endsFirst = !rule.endsAt.After(next); endsFirst {
			blockers = append(blockers, "The certificate rule "+rule.name+" ends on "+rule.endsAt.UTC().Format("2006-01-02")+
				", before the next renewal of this site. From that date it issues nothing. Move its end date, or give this site another rule.")
		}
	}
	planned, because, err := s.plannedRenewal(ctx, tenantID, served, at)
	if err != nil {
		return api.LifecycleAutomationItem{}, err
	}
	if source == "not_due" && planned != nil && planned.After(at) {
		explanation = "Renews on " + planned.UTC().Format("2006-01-02 15:04 UTC") + ": " + because + "."
	}
	var nextAttempt *time.Time
	if row.IdentityStatus == "renewal_failed" {
		next, err := s.nextFailedRenewalTry(ctx, tenantID, store.Identity{ID: row.IdentityID, TenantID: tenantID, Status: row.IdentityStatus, Attributes: row.Attributes}, served, at)
		if err != nil {
			return api.LifecycleAutomationItem{}, err
		}
		if next.After(at) && next.Before(at.AddDate(1, 0, 0)) {
			nextAttempt = &next
		}
	}
	return api.LifecycleAutomationItem{
		PlannedRenewalAt: planned, PlannedRenewalBecause: because, NextAttemptAt: nextAttempt,
		IdentityID: row.IdentityID, IdentityName: row.IdentityName, IdentityStatus: row.IdentityStatus,
		OwnerID: row.OwnerID, OwnerName: row.OwnerName, CertificateID: row.CertificateID,
		NotAfter: row.CertificateEnd, Due: due, RenewalSource: source, Reason: explanation,
		LatestRunID: row.LatestRunID, LatestRunStatus: row.LatestRunStatus,
		RollbackRef: row.RollbackRef, Blockers: blockers,
		RuleName: rule.name, RuleEndsAt: rule.endsAt, RuleEndsBeforeRenewal: endsFirst,
	}, nil
}

type lifecycleRule struct {
	name   string
	endsAt *time.Time
}

// lifecycleRuleEnd reads the end date of the rule that renewals of an identity follow. It is
// empty for an identity without a rule and for a rule that does not end.
func (s *Server) lifecycleRuleEnd(ctx context.Context, tenantID string, row store.LifecycleAutomationInventory) (lifecycleRule, error) {
	if s.orch == nil {
		return lifecycleRule{}, nil
	}
	name, err := s.orch.IdentityProfileName(ctx, tenantID, store.Identity{ID: row.IdentityID, TenantID: tenantID, Attributes: row.Attributes})
	if err != nil || name == "" {
		return lifecycleRule{}, err
	}
	record, err := s.store.GetActiveProfile(ctx, tenantID, name)
	if store.IsNotFound(err) {
		return lifecycleRule{}, nil
	} else if err != nil {
		return lifecycleRule{}, err
	}
	var spec profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &spec); err != nil {
		return lifecycleRule{}, fmt.Errorf("decode certificate rule %s: %w", name, err)
	}
	if spec.EndsAt == nil {
		return lifecycleRule{}, nil
	}
	return lifecycleRule{name: name, endsAt: spec.EndsAt}, nil
}

// dueRenewals counts the identities of a tenant that the next check would renew.
func (s *Server) dueRenewals(ctx context.Context, tenantID string, at, cutoff time.Time, shared map[string]bool) (int, error) {
	candidates, err := s.store.ListRenewalIdentityCandidates(ctx, tenantID, cutoff, at)
	if err != nil {
		return 0, err
	}
	open, err := s.store.OpenRenewals(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	due := 0
	for _, candidate := range candidates {
		identity := candidate.Identity
		if _, paused := orchestrator.RenewalPausedTarget(identity); paused || open[identity.ID] {
			continue
		}
		var binding struct {
			Target   string `json:"deployment_target_id"`
			Replaces string `json:"endpoint_replaces_identity_id"`
		}
		if err := json.Unmarshal(identity.Attributes, &binding); err == nil && shared[binding.Target] {
			conflicts, err := s.store.ConflictingTargetBindings(ctx, tenantID, binding.Target, identity.ID, binding.Replaces, false)
			if err != nil {
				return 0, err
			}
			if len(conflicts) > 0 {
				continue
			}
		}
		if _, now, err := s.lifecycleRenewalReasonForCertificate(ctx, tenantID, candidate.Certificate, at, cutoff); err != nil {
			return 0, err
		} else if now {
			due++
		}
	}
	return due, nil
}

// lifecycleRenewalSourceFor names the renewal source and its operator-facing
// explanation for a sweep reason; an empty reason is not due.
func lifecycleRenewalSourceFor(reason string) (source, explanation string) {
	switch {
	case strings.HasPrefix(reason, lifecycleRevokedRenewalReasonPrefix):
		return "revoked", "The endpoint still serves a certificate that was revoked. The next check replaces it."
	case strings.HasPrefix(reason, lifecycleUpstreamARIRenewalReasonPrefix):
		return "ari", "The upstream CA renewal window is open."
	case strings.HasPrefix(reason, lifecycleARIRenewalReasonPrefix):
		return "ari", "The CA renewal window is open."
	case strings.HasPrefix(reason, lifecycleFixedRenewalReasonPrefix):
		return "fixed_deadline", "The configured renewal deadline has arrived."
	}
	return "not_due", "No renewal is due yet."
}
