// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// maxServerSightings bounds the inventory's server certificates that one report
// is matched with.
const maxServerSightings = 20000

func (a *agentService) startInspectionDiscovery(ctx context.Context, tenantID, agentName, eventID string, payload []byte) error {
	command, err := a.orch.BoundInspectionCommand(ctx, tenantID, eventID, payload)
	if err != nil {
		return err
	}
	if command.RequiredAgentID != agentRowID(tenantID, agentName) {
		return errors.New("inspection discovery is assigned to another relay")
	}
	run, err := a.store.GetDiscoveryRun(ctx, tenantID, command.ID)
	if err != nil {
		return err
	}
	if run.Status != "queued" {
		return nil
	}
	return a.orch.StartDiscoveryRunWithEventID(ctx, tenantID, command.ID, orchestrator.DiscoveryRelayEventID(tenantID, eventID, "inspection-started"))
}

// recordInspectionDiscovery turns a relay's report into one finding for each
// certificate of each rule, with the server it belongs to, and ends the run.
// An empty detail records a job that failed before it could read.
func (s *Server) recordInspectionDiscovery(ctx context.Context, tenantID, agentName, eventID string, payload []byte, detail, digest string) error {
	command, err := s.orch.BoundInspectionCommand(ctx, tenantID, eventID, payload)
	if err != nil {
		return err
	}
	collectorID := agentRowID(tenantID, agentName)
	if command.RequiredAgentID != collectorID {
		return errors.New("inspection discovery report is assigned to another relay")
	}
	run, err := s.store.GetDiscoveryRun(ctx, tenantID, command.ID)
	if err != nil {
		return err
	}
	if run.SourceID != command.SourceID {
		return errors.New("inspection discovery run differs from its immutable command")
	}
	// The first completion of a run stands.
	if discoveryRunTerminal(run.Status) {
		return nil
	}
	complete := store.DiscoveryRun{ID: command.ID, Status: "failed", Targets: 1, ExecutedByAgentID: collectorID}
	finish := func() error {
		return s.orch.CompleteDiscoveryRunWithEventID(ctx, tenantID, orchestrator.DiscoveryRelayEventID(tenantID, eventID, "inspection-completed"), complete)
	}
	// "network" is a kind that older releases read.
	target := store.DiscoveryTargetResult{Kind: "network", Target: command.Endpoint, Status: "failed"}
	if detail == "" && digest == "" {
		complete.Failed, complete.Error = 1, inspectiondiscovery.Explain(inspectiondiscovery.FailureUnreachable)
		target.Error = "attempt_failed_before_readback"
		complete.TargetResults = []store.DiscoveryTargetResult{target}
		return finish()
	}
	report, err := inspectiondiscovery.DecodeReport([]byte(detail), command)
	if err != nil {
		return err
	}
	if report.EvidenceDigest() != digest {
		return errors.New("inspection discovery report differs from its signed digest")
	}
	if run.Status == "queued" {
		if err := s.orch.StartDiscoveryRunWithEventID(ctx, tenantID, command.ID, orchestrator.DiscoveryRelayEventID(tenantID, eventID, "inspection-started")); err != nil {
			return err
		}
	}
	if report.Failure != "" {
		complete.Failed, complete.Error = 1, inspectiondiscovery.Explain(report.Failure)
		target.Error = report.Failure
		complete.TargetResults = []store.DiscoveryTargetResult{target}
		return finish()
	}
	observed := time.Now().UTC()
	// The digest is of what the relay sent; what is recorded is bounded.
	bounded, cut := inspectiondiscovery.Bounded(report)
	recorded, more, err := s.recordInspectedServers(ctx, tenantID, eventID, command, bounded, observed)
	if err != nil {
		return err
	}
	complete.Status, complete.Discovered = "succeeded", recorded
	if cut || more > 0 {
		complete.Status, complete.Error = "succeeded_with_warnings", inspectiondiscovery.CutMessage
	}
	target.Status = "succeeded"
	complete.TargetResults = []store.DiscoveryTargetResult{target}
	return finish()
}

// inspectionFinding is what a finding says about one certificate of one rule.
type inspectionFinding struct {
	Firewall     string    `json:"firewall"`
	Serial       string    `json:"serial"`
	Version      string    `json:"version"`
	Vsys         string    `json:"vsys"`
	Rule         string    `json:"rule"`
	Object       string    `json:"object,omitempty"`
	Destinations []string  `json:"destinations"`
	Services     []string  `json:"services"`
	Names        []string  `json:"names,omitempty"`
	NotAfter     time.Time `json:"not_after"`
	KeyInHSM     bool      `json:"key_in_hsm,omitempty"`
	Servers      []string  `json:"servers"`
	ServerCount  int       `json:"server_count"`
	MatchedBy    string    `json:"matched_by,omitempty"`
	Findings     []string  `json:"findings"`
	ObservedAt   time.Time `json:"observed_at"`
}

func (s *Server) recordInspectedServers(ctx context.Context, tenantID, eventID string, command inspectiondiscovery.Command, report inspectiondiscovery.Report, observed time.Time) (recorded, left int, err error) {
	sightings, err := s.store.ListServerCertificateSightings(ctx, tenantID, maxServerSightings)
	if err != nil {
		return 0, 0, err
	}
	seen := make([]paloalto.ServerCertificate, 0, len(sightings))
	for _, sighting := range sightings {
		seen = append(seen, paloalto.ServerCertificate{Address: sighting.Address, Name: sighting.Address, Names: sighting.Names, Fingerprint: sighting.Fingerprint})
	}
	soon := time.Duration(command.ExpiryWarningDays) * 24 * time.Hour
	matches := paloalto.AssociateServers(report.Rules, seen, observed, soon)
	matches = slices.DeleteFunc(matches, func(m paloalto.InspectedServer) bool { return m.Fingerprint == "" && m.ServerCount < 2 })
	if len(matches) > inspectiondiscovery.MaxFindings {
		left, matches = len(matches)-inspectiondiscovery.MaxFindings, matches[:inspectiondiscovery.MaxFindings]
	}
	for _, match := range matches {
		metadata := inspectionFinding{Firewall: report.Hostname, Serial: report.Serial, Version: report.Version,
			Vsys: match.Vsys, Rule: match.Rule, Object: match.Object, Servers: match.Servers, ServerCount: match.ServerCount, MatchedBy: match.MatchedBy,
			Findings: match.Findings, ObservedAt: observed}
		for _, rule := range report.Rules {
			if rule.Vsys != match.Vsys || rule.Name != match.Rule {
				continue
			}
			metadata.Destinations, metadata.Services = rule.Destinations, rule.Services
			for _, certificate := range rule.Certificates {
				if certificate.Object == match.Object {
					metadata.Names, metadata.NotAfter, metadata.KeyInHSM = certificate.Names, certificate.NotAfter, certificate.KeyInHSM
				}
			}
		}
		encoded, err := json.Marshal(metadata)
		for err == nil && len(encoded) > discovery.MaxFindingMetadataBytes && len(metadata.Destinations)+len(metadata.Names) > 0 {
			metadata.Destinations = metadata.Destinations[:len(metadata.Destinations)/2]
			metadata.Names = metadata.Names[:len(metadata.Names)/2]
			encoded, err = json.Marshal(metadata)
		}
		if err != nil {
			return recorded, left, err
		}
		// A certificate that only a server has, and no rule, has no object.
		object := match.Object
		switch {
		case object == "" && match.ServerCount > 1:
			object = "servers"
		case object == "":
			object = "server"
		}
		ref := "panos://" + report.Serial + "/" + match.Vsys + "/" + match.Rule + "/" + object
		kind := inspectiondiscovery.FindingKind
		if match.Object == "" {
			kind = inspectiondiscovery.FindingKind + "_missing"
		}
		risk := 0
		if len(match.Findings) > 0 {
			risk = 50
		}
		if _, err := s.orch.RecordDiscoveryFindingWithEventID(ctx, tenantID,
			orchestrator.DiscoveryRelayEventID(tenantID, eventID, "inspection\x00"+ref+"\x00"+match.Fingerprint),
			store.DiscoveryFinding{RunID: command.ID, SourceID: command.SourceID, Kind: kind, Ref: ref,
				Provenance: "panos:" + report.Serial, Fingerprint: match.Fingerprint, RiskScore: risk, Metadata: encoded}); err != nil {
			return recorded, left, err
		}
		recorded++
	}
	return recorded, left, nil
}
