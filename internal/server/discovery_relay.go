// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/discovery/mcpprobe"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// recordDiscoveryScan ingests the detail covered by a verified relay receipt.
// ReportJobResult invokes it while the exact lease is still held; any error
// leaves that claim open so the signed report can be retried.
func (s *Server) recordDiscoveryScan(ctx context.Context, tenantID, agentName, idempotencyKey string, jobPayload []byte, reportJSON string) error {
	if s.orch == nil || s.store == nil {
		return errors.New("discovery relay receiver is not configured")
	}
	if len(reportJSON) > maxStructuredSyncReportBytes {
		return errors.New("discovery relay report exceeds the receiver bound")
	}
	var intent segmentscan.Intent
	if err := decodeStrictJSON(jobPayload, &intent); err != nil {
		return fmt.Errorf("decode discovery relay command: %w", err)
	}
	agentID := agentRowID(tenantID, agentName)
	if intent.RequiredAgentID != "" && intent.RequiredAgentID != agentID {
		return errors.New("discovery relay receipt does not match the selected agent")
	}
	var report segmentscan.Report
	if err := decodeStrictJSON([]byte(reportJSON), &report); err != nil {
		return fmt.Errorf("decode discovery relay report: %w", err)
	}
	validationErr := segmentscan.ValidateReport(intent, report)
	countMismatch := errors.Is(validationErr, segmentscan.ErrFindingCountMismatch)
	var invalidMCP *segmentscan.MCPValidationError
	mcpRejected := errors.As(validationErr, &invalidMCP)
	if validationErr != nil && !countMismatch && !mcpRejected {
		return validationErr
	}
	if intent.Mode == segmentscan.ModeTLS && !intent.DryRun && validationErr == nil {
		for _, finding := range report.Findings {
			if _, err := relayCertificateInfo(finding); err != nil {
				return err
			}
		}
	}

	run, err := s.store.GetDiscoveryRun(ctx, tenantID, intent.ID)
	if err != nil {
		return err
	}
	if run.SourceID != intent.SourceID || run.Execution != segmentscan.ExecutionRelay ||
		run.Segment != intent.Segment || run.RequiredAgentRole != intent.RequiredAgentRole ||
		run.RequiredAgentID != intent.RequiredAgentID {
		return errors.New("discovery relay command does not match its projected run")
	}
	if discoveryRunTerminal(run.Status) {
		if run.ExecutedByAgentID == agentID {
			if countMismatch && run.Status == "failed" && strings.HasPrefix(run.Error, "relay report rejected: findings count mismatch") {
				return validationErr
			}
			if mcpRejected && run.Status == "failed" && strings.HasPrefix(run.Error, "relay report rejected: invalid MCP observation") {
				return validationErr
			}
			if validationErr != nil {
				return validationErr
			}
			return nil
		}
		return errors.New("discovery relay run is already terminal under another executor")
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		return errors.New("discovery relay claim has no durable idempotency key")
	}
	if run.Status == "queued" {
		if err := s.orch.StartDiscoveryRunWithEventID(ctx, tenantID, intent.ID,
			orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "run-started")); err != nil {
			return err
		}
	}
	if countMismatch {
		// The signed result is permanently inconsistent. A retry cannot
		// reconstruct lost concurrent findings, so close this run visibly as
		// failed and import none of its untrustworthy observations. The caller
		// keeps the original signed receipt and closes the exact job as failed.
		counts := orchestrator.DiscoveryRelayFindingCounts{Reported: report.Discovered, Retained: len(report.Findings)}
		if err := s.orch.CompleteDiscoveryRunWithEventIDAndDiagnostics(ctx, tenantID,
			orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "run-completed"), store.DiscoveryRun{
				ID: intent.ID, Status: "failed", Targets: len(intent.Targets), Rejected: len(intent.Targets),
				Segment: intent.Segment, ExecutedByAgentID: agentID,
			}, orchestrator.DiscoveryDiagnosticAuthority{RelayFindingCounts: &counts}); err != nil {
			return err
		}
		return validationErr
	}
	if mcpRejected {
		target := ""
		if slices.Contains(intent.Targets, invalidMCP.Target) {
			target = invalidMCP.Target
		}
		if err := s.orch.CompleteDiscoveryRunWithEventIDAndDiagnostics(ctx, tenantID,
			orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "run-completed"), store.DiscoveryRun{
				ID: intent.ID, Status: "failed", Targets: len(intent.Targets), Rejected: len(intent.Targets),
				Segment: intent.Segment, ExecutedByAgentID: agentID,
			}, orchestrator.DiscoveryDiagnosticAuthority{RelayInvalidMCPObservationTarget: &target}); err != nil {
			return err
		}
		return validationErr
	}

	refused := 0
	if !intent.DryRun {
		for _, finding := range report.Findings {
			err := s.recordRelayDiscoveryFinding(ctx, tenantID, agentName, agentID, idempotencyKey, intent, finding)
			if errors.Is(err, orchestrator.ErrDiscoveryFindingInvalid) {
				// One host's malformed answer must not hide what the other hosts answered.
				refused++
				continue
			}
			if err != nil {
				return err
			}
		}
		for _, finding := range report.MCPFindings {
			if err := s.recordRelayMCPFinding(ctx, tenantID, agentID, idempotencyKey, intent, finding); err != nil {
				return err
			}
		}
	}
	// The report counts the targets that answered, which its check above needs. The run says what
	// was found: an SSH server that offers three host keys is three discoveries.
	discovered := report.Discovered
	if intent.Mode == segmentscan.ModeSSH && !intent.DryRun {
		discovered = len(report.Findings) - refused
	}
	status, reason := segmentscan.Status(report)
	if refused > 0 {
		status = "partial"
		reason = strings.TrimPrefix(reason+fmt.Sprintf("; %d findings are malformed and were left out", refused), "; ")
	}
	if err := s.orch.CompleteDiscoveryRunWithEventID(ctx, tenantID,
		orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "run-completed"), store.DiscoveryRun{
			ID: intent.ID, Status: status, Targets: report.Targets, Discovered: discovered,
			Failed: report.Failed, Rejected: report.Rejected, Blocked: report.Blocked, Error: reason,
			Segment: intent.Segment, ExecutedByAgentID: agentID,
			TargetResults: relayTargetResults(report),
		}); err != nil {
		return err
	}
	return nil
}

func (s *Server) recordRelayDiscoveryFinding(ctx context.Context, tenantID, agentName, agentID, idempotencyKey string, intent segmentscan.Intent, finding segmentscan.Finding) error {
	metadata := map[string]any{
		"location": finding.Address, "segment": intent.Segment,
		"executed_by_agent_id": agentID, "key_material_present": false,
	}
	kind := "x509_certificate"
	provenance := "network-relay:" + intent.Segment + ":" + finding.Address
	riskScore := 50
	if intent.Mode == segmentscan.ModeTLS {
		info, err := relayCertificateInfo(finding)
		if err != nil {
			return err
		}
		finding.Subject, finding.Issuer, finding.Serial = info.Subject, info.Issuer, info.SerialNumber
		finding.KeyType, finding.PublicKeyBits, finding.IsCA = info.KeyAlgorithm, info.PublicKeyBits, info.IsCA
		finding.SPKISHA256, finding.AuthorityKeyID = info.SPKISHA256, info.AuthorityKeyID
		finding.SANs = append(append(append(append([]string{}, info.DNSNames...), info.IPAddresses...), info.EmailAddresses...), info.URIs...)
		notBefore, notAfter := info.NotBefore, info.NotAfter
		metadata["subject"] = finding.Subject
		metadata["issuer"] = finding.Issuer
		metadata["serial"] = finding.Serial
		metadata["sans"] = finding.SANs
		metadata["not_before"] = notBefore
		metadata["not_after"] = notAfter
		metadata["key_algorithm"] = finding.KeyType
		metadata["public_key_bits"] = finding.PublicKeyBits
		metadata["signature_algorithm"] = info.SignatureAlgorithm
		metadata["is_ca"] = finding.IsCA
		riskScore = discoveryRiskScore(notAfter)
		riskScore = applyRelayKeyObservation(metadata, finding, riskScore)
		observation := intent.Mode + "\x00" + finding.Address + "\x00" + finding.Fingerprint
		leafDER, chain := keptScanBytes(finding)
		if !intent.KeepChain {
			leafDER = nil
			chain.Issuers = nil
		}
		if _, err := s.orch.RecordCertificateWithEventID(ctx, tenantID,
			orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "certificate\x00"+observation), store.Certificate{
				Subject: finding.Subject, SANs: finding.SANs, Issuer: finding.Issuer, Serial: finding.Serial,
				Fingerprint: finding.Fingerprint, KeyAlgorithm: finding.KeyType,
				KeyBits: info.PublicKeyBits, SignatureAlgorithm: info.SignatureAlgorithm,
				NotBefore: &notBefore, NotAfter: &notAfter, DeploymentLocation: finding.Address,
				Source: "discovery:network", ObservationOnly: true, CertificateDER: leafDER,
			}); err != nil {
			return err
		}
		if err := s.recordRelayCBOM(ctx, tenantID, agentName, info, finding.Address); err != nil {
			return err
		}
		if len(chain.Issuers) > 0 {
			if err := s.orch.RecordScannedCertificateChainWithEventID(ctx, tenantID,
				orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "chain\x00"+observation), chain); err != nil {
				return err
			}
		}
	} else {
		kind = "ssh_key"
		provenance = "ssh:ssh-host-probe:" + finding.Address
		metadata["source"] = "ssh-host-probe"
		metadata["key_type"] = finding.KeyType
		metadata["standing_access"] = false
		metadata["orphaned"] = false
	}
	encoded, err := discovery.EncodeFindingMetadata(metadata)
	if err != nil {
		return err
	}
	observation := intent.Mode + "\x00" + finding.Address + "\x00" + finding.Fingerprint
	recorded, err := s.orch.RecordDiscoveryFindingWithEventID(ctx, tenantID,
		orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "finding\x00"+observation), store.DiscoveryFinding{
			RunID: intent.ID, SourceID: intent.SourceID, Kind: kind, Ref: finding.Address,
			Provenance: provenance, Fingerprint: finding.Fingerprint, RiskScore: riskScore,
			Metadata: encoded,
		})
	if err != nil {
		return err
	}
	if kind != "x509_certificate" {
		return nil
	}
	// What the scan decides is recorded as the scan's, never as a person's.
	scanner := events.ContextWithActor(ctx, events.Actor{Subject: "agent:" + agentID})
	// The recorded observation carries no triage; the stored finding says whether a scan closed it.
	current, err := s.store.GetDiscoveryFinding(ctx, tenantID, recorded.ID)
	if err != nil {
		return err
	}
	if current.TriageStatus == string(discovery.TriageRemediated) && current.TriageReason == replacedFindingReason {
		// The certificate is back: a rollback, or another machine behind the same address.
		if _, err := s.orch.ResolveDiscoveryFinding(scanner, tenantID, recorded.ID, orchestrator.DiscoveryFindingResolution{
			Status: discovery.TriageUnmanaged, Reason: "The endpoint serves this certificate again.",
			EvidenceRef: "certificate:" + finding.Fingerprint,
		}); err != nil {
			return err
		}
	}
	if err := s.claimOwnCertificate(scanner, tenantID, recorded.ID, finding.Address, finding.Fingerprint); err != nil {
		return err
	}
	return s.closeReplacedFindings(scanner, tenantID, intent.SourceID, finding.Address, finding.Fingerprint)
}

const (
	// maxReplacedFindings bounds the findings one sighting can close at one place.
	maxReplacedFindings = 16
	// replacedFindingReason marks what a scan closed by itself, so that a scan opens it again
	// when the certificate returns. What a person closed stays closed.
	replacedFindingReason = "The endpoint now serves another certificate."
	// notInOrderReason is the reason of a finding that a scan opened because the certificate
	// is revoked or has ended, or because trstctl cannot tell that it belongs at this address.
	notInOrderReason = "trstctl cannot tell that this certificate belongs at this address."
)

// claimOwnCertificate closes the finding of a certificate that trstctl issued and that a scan
// saw where it belongs, and opens it again when that no longer holds. Without the claim every
// renewal would come back as something new that nobody manages. What a person decided about
// the finding stays. ctx names the scan's agent as the actor.
func (s *Server) claimOwnCertificate(ctx context.Context, tenantID, findingID, address, fingerprint string) error {
	current, err := s.store.GetDiscoveryFinding(ctx, tenantID, findingID)
	if err != nil {
		return err
	}
	status := discovery.TriageStatus(current.TriageStatus)
	claimed := discovery.ClaimedByScan(status, current.TriageActor, current.TriageReason)
	if status != "" && status != discovery.TriageUnmanaged && !claimed {
		return nil
	}
	own, err := s.store.OwnCertificateAt(ctx, tenantID, fingerprint, address, time.Now())
	if err != nil {
		return err
	}
	reason := ""
	switch {
	case own.IdentityID != "":
		reason = discovery.InstalledHereReason
	case own.RenewedByClient:
		reason = discovery.RenewedByClientReason
	}
	if reason != "" {
		if !claimed || reason != current.TriageReason {
			var identity *string
			if own.IdentityID != "" {
				identity = &own.IdentityID
			}
			if _, err := s.orch.ClaimDiscoveryFinding(ctx, tenantID, findingID, identity, reason, nil); err != nil {
				return err
			}
		}
		if !own.RenewedByClient {
			return nil
		}
		// A person had accepted this address before. A copy that a scan met first, at an
		// address that nobody accepted, is no longer the only place.
		return s.reopenClaimsElsewhere(ctx, tenantID, address, fingerprint)
	}
	elsewhere, err := s.store.CertificateAddressesElsewhere(ctx, tenantID, fingerprint, address, maxReplacedFindings)
	if err != nil {
		return err
	}
	if !claimed && (!own.Issued || len(elsewhere) == 0) {
		return nil
	}
	note := notInOrderReason
	if len(elsewhere) > 0 {
		note = "The same certificate also answers at " + strings.Join(elsewhere, ", ") + "."
		if err := s.reopenClaimsElsewhere(ctx, tenantID, address, fingerprint); err != nil {
			return err
		}
	}
	return s.openFinding(ctx, tenantID, findingID, fingerprint, note)
}

// openFinding records on a finding that a scan could not claim why a person has to look at
// it, and opens it if a scan had claimed it.
func (s *Server) openFinding(ctx context.Context, tenantID, findingID, fingerprint, reason string) error {
	_, err := s.orch.ResolveDiscoveryFinding(ctx, tenantID, findingID, orchestrator.DiscoveryFindingResolution{
		Status: discovery.TriageUnmanaged, Reason: reason, EvidenceRef: "certificate:" + fingerprint,
	})
	return err
}

// reopenClaimsElsewhere opens the findings at other places that a scan claimed for the same
// certificate of a client, now that it also answers at address: which of them is right is a
// person's decision. A place that a person accepted for an earlier certificate of the client
// stays claimed.
func (s *Server) reopenClaimsElsewhere(ctx context.Context, tenantID, address, fingerprint string) error {
	claimed, err := s.store.ClaimedFindingsOfCertificateElsewhere(ctx, tenantID, fingerprint, address,
		[]string{discovery.RenewedByClientReason}, maxReplacedFindings)
	if err != nil {
		return err
	}
	for _, finding := range claimed {
		own, err := s.store.OwnCertificateAt(ctx, tenantID, fingerprint, finding.Ref, time.Now())
		if err != nil {
			return err
		}
		if own.RenewedByClient || own.IdentityID != "" {
			continue
		}
		if err := s.openFinding(ctx, tenantID, finding.ID, fingerprint, "The same certificate also answers at "+address+"."); err != nil {
			return err
		}
	}
	return nil
}

// closeReplacedFindings closes the findings of the certificates an endpoint served before it
// served the one it serves now, with the reason, so they stop ranking as open risks. Their
// history stays.
func (s *Server) closeReplacedFindings(ctx context.Context, tenantID, sourceID, address, currentFingerprint string) error {
	old, err := s.store.OpenDiscoveryFindingsReplacedAt(ctx, tenantID, sourceID, "x509_certificate", address, currentFingerprint, maxReplacedFindings)
	if err != nil {
		return err
	}
	for _, finding := range old {
		if _, err := s.orch.ResolveDiscoveryFinding(ctx, tenantID, finding.ID, orchestrator.DiscoveryFindingResolution{
			Status:      discovery.TriageRemediated,
			Reason:      replacedFindingReason,
			EvidenceRef: "certificate:" + currentFingerprint,
		}); err != nil {
			return err
		}
	}
	return nil
}

// recordRelayCBOM puts the certificate a scan agent saw at an endpoint into the cryptographic
// inventory, with the agent as its observer, so the inventory and the migration plan start from
// what discovery already saw and nothing is scanned twice.
func (s *Server) recordRelayCBOM(ctx context.Context, tenantID, agentName string, info certinfo.Info, address string) error {
	if s.log == nil {
		return nil
	}
	finding := cbom.Finding{
		Kind: cbom.AssetCertKey, Location: address, Algorithm: info.KeyAlgorithm, KeyBits: info.PublicKeyBits,
		CertificateFingerprint: info.SHA256Fingerprint,
		KeyWeakReasons:         keyposture.RateRecordedFacts("", info.KeyAlgorithm, info.PublicKeyBits, info.SignatureAlgorithm).WeakReasons,
	}.Classified(cbom.DefaultPolicy())
	observedBy := "network scan by agent " + agentName
	fresh, replaces, err := s.store.CertificateKeyAssetState(ctx, tenantID, cbomAssetFor(tenantID, finding), observedBy, time.Now().Add(-relayCBOMRefresh))
	if err != nil || (fresh && !replaces) {
		return err
	}
	sink := &eventedCBOMSink{store: s.store, log: s.log, tenantID: tenantID, observedBy: observedBy}
	if err := sink.Record(ctx, finding); err != nil || !replaces {
		return err
	}
	// The endpoint had another key before: that one is history now.
	return sink.Reconcile(ctx, store.RelayCertificateSource, address)
}

// relayCBOMRefresh is how old the inventory's last sighting of an unchanged certificate gets
// before a scan writes a new one. A scan every hour is no reason for an event every hour.
const relayCBOMRefresh = 24 * time.Hour

// recordRelayMCPFinding records an MCP endpoint a network sweep found (P7's
// network probe) beside the host detectors' MCP server findings, with the
// authorization it requires and no credential value. A rescan that observes the
// endpoint unchanged records nothing, so it writes no event; a change records the
// new observation.
func (s *Server) recordRelayMCPFinding(ctx context.Context, tenantID, agentID, idempotencyKey string, intent segmentscan.Intent, finding segmentscan.MCPFinding) error {
	o := finding.Observation
	latest, seen, err := s.store.LatestDiscoveryFingerprintAt(ctx, tenantID, intent.SourceID, agentdiscovery.FindingKindMCPServer, o.Endpoint)
	if err != nil {
		return err
	}
	if seen && latest == finding.Fingerprint {
		return nil
	}
	metadata := map[string]any{
		"location": o.Endpoint, "endpoint": o.Endpoint, "segment": intent.Segment, "executed_by_agent_id": agentID,
		"source": "network-mcp-probe", "transport": o.Transport, "auth": string(o.Auth),
		"credential_values": "not_collected",
	}
	for key, value := range map[string]string{
		"resource_metadata_url": o.ResourceMetadataURL, "resource": o.Resource, "protocol_version": o.ProtocolVersion,
		"server_name": o.ServerName, "server_version": o.ServerVersion,
	} {
		if value != "" {
			metadata[key] = value
		}
	}
	if len(o.AuthorizationServers) > 0 {
		metadata["authorization_servers"] = o.AuthorizationServers
	}
	if len(o.ScopesSupported) > 0 {
		metadata["scopes_supported"] = o.ScopesSupported
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = s.orch.RecordDiscoveryFindingWithEventID(ctx, tenantID,
		orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "mcp\x00"+o.Endpoint+"\x00"+finding.Fingerprint), store.DiscoveryFinding{
			RunID: intent.ID, SourceID: intent.SourceID, Kind: agentdiscovery.FindingKindMCPServer, Ref: o.Endpoint,
			Provenance: "network-relay:" + intent.Segment + ":" + o.Endpoint, Fingerprint: finding.Fingerprint,
			RiskScore: mcpEndpointRisk(o.Auth), Metadata: encoded,
		})
	return err
}

// mcpEndpointRisk rates an MCP endpoint by what it lets a caller do without a
// credential: one that answers anyone rates like a static credential.
func mcpEndpointRisk(auth mcpprobe.Auth) int {
	switch auth {
	case mcpprobe.AuthNone:
		return 80
	case mcpprobe.AuthOther:
		return 40
	default:
		return 30
	}
}

// keptScanBytes returns the leaf bytes and served issuers a relay kept (A211),
// each checked against the hash the relay reported: a leaf whose bytes do not
// hash to its fingerprint keeps nothing, and the issuers stop at the first one
// that does not match.
func keptScanBytes(finding segmentscan.Finding) ([]byte, projections.ScannedCertificateChainObserved) {
	chain := projections.ScannedCertificateChainObserved{LeafFingerprint: strings.ToLower(finding.Fingerprint)}
	if len(finding.CertificateDER) == 0 || crypto.SHA256Hex(finding.CertificateDER) != chain.LeafFingerprint {
		return nil, chain
	}
	for i, der := range finding.ChainDER {
		if i >= len(finding.ChainCertSHA256) || crypto.SHA256Hex(der) != finding.ChainCertSHA256[i] {
			break
		}
		chain.Issuers = append(chain.Issuers, projections.ScannedChainIssuerDER{SHA256: finding.ChainCertSHA256[i], CertificateDER: der})
	}
	return finding.CertificateDER, chain
}

func relayCertificateInfo(finding segmentscan.Finding) (certinfo.Info, error) {
	if len(finding.CertificateDER) == 0 {
		return certinfo.Info{}, errors.New("discovery relay certificate bytes are required for inventory")
	}
	info, err := certinfo.InspectDER(finding.CertificateDER)
	if err != nil {
		return certinfo.Info{}, fmt.Errorf("discovery relay certificate is invalid: %w", err)
	}
	if info.SHA256Fingerprint != finding.Fingerprint {
		return certinfo.Info{}, errors.New("discovery relay certificate fingerprint differs from its bytes")
	}
	return info, nil
}

func decodeStrictJSON(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON value has trailing content")
	}
	return nil
}

// relayTargetResults carries the relay's per-target outcomes into the completion
// event under the kind of probe the mode ran.
func relayTargetResults(report segmentscan.Report) []store.DiscoveryTargetResult {
	if len(report.TargetResults) == 0 {
		return nil
	}
	kind := "network"
	if report.Mode == segmentscan.ModeSSH {
		kind = "ssh"
	}
	out := make([]store.DiscoveryTargetResult, 0, len(report.TargetResults))
	for _, result := range report.TargetResults {
		out = append(out, store.DiscoveryTargetResult{Kind: kind, Target: result.Target, Status: result.Status, Error: result.Error})
	}
	return out
}

// applyRelayKeyObservation rates what a relay's TLS scan reported (Part 4):
// hashes and check codes only, matched against the control plane's own
// distrust list and worded here. It writes the verdict into the finding's
// metadata and returns the risk raised to the verdict's floor.
func applyRelayKeyObservation(metadata map[string]any, finding segmentscan.Finding, risk int) int {
	verdict := keyposture.RateObservation(finding.SPKISHA256, finding.Fingerprint, finding.AuthorityKeyID, finding.Issuer,
		finding.ChainSPKISHA256, finding.ChainCertSHA256, finding.WeakKeyChecks)
	if finding.SPKISHA256 != "" {
		metadata["spki_sha256"] = finding.SPKISHA256
	}
	if finding.AuthorityKeyID != "" {
		metadata["authority_key_id"] = finding.AuthorityKeyID
	}
	verdict.AddTo(metadata)
	if floor := verdict.RiskFloor(); floor > risk {
		risk = floor
	}
	return risk
}
