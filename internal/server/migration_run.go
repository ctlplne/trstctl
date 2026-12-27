// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type migrationReceiptClaim struct {
	runID, waveID, identityID string
	stage                     migration.ObservationStage
	trust                     *relay.TrustDistributionIntent
	// anchor marks the removal of an old trust file, which belongs to no member.
	anchor   bool
	renew    *RelayDeployIntent
	rollback *relay.RollbackIntent
	// appliance is a network relay's connector.deploy of a control-plane
	// issued successor (A33), read from the sealed payload's public wrapper.
	appliance *RelayDeployIntent
}

// recordMigrationResult applies only results whose immutable payload carries a
// migration run. It is called after receipt-signature and lease verification,
// but before the outbox claim is closed, so projection failure remains retryable.
func (s *Server) recordMigrationResult(
	ctx context.Context,
	tenantID, agentID, destination, idempotencyKey string,
	attempt int,
	payload []byte,
	outcome, report, evidenceDigest, credentialFingerprint string,
) (bool, error) {
	claim, handled, err := decodeMigrationReceiptClaim(destination, payload)
	if err != nil || !handled {
		return handled, err
	}
	if s.orch == nil {
		return true, errors.New("server: migration orchestrator is not configured")
	}
	obs := migration.Observation{
		WaveID: claim.waveID, IdentityID: claim.identityID, Stage: claim.stage,
		Verdict: migration.VerdictFailed, At: time.Now().UTC(),
	}
	if outcome != transport.JobOutcomeFailed && outcome != transport.JobOutcomeVerifyFailed {
		if err := validateVerifiedMigrationReport(claim, outcome, report, evidenceDigest, credentialFingerprint, &obs); err != nil {
			return true, err
		}
		if obs.Stage == migration.StageTrust {
			// A file that held the anchor before is not the run's to remove.
			var installed relay.TrustDistributionReport
			obs.HostUnchanged = json.Unmarshal([]byte(report), &installed) == nil && installed.AlreadyPresent
		}
		obs.Verdict = migration.VerdictVerified
	} else if claim.trust != nil {
		// Only the closed phrases pass: an agent's own words never enter the run.
		obs.Cause, obs.HostUnchanged = transport.TrustFileCause(report)
	}
	if claim.anchor {
		return true, s.recordAnchorRemoval(ctx, tenantID, agentID, idempotencyKey, claim, obs)
	}
	receipt := "receipt:" + idempotencyKey
	if attempt > 1 {
		// A planned switch's retried job (P3) is the same job's next attempt;
		// its receipt is a new fact, not a replay of the failed one.
		receipt += fmt.Sprintf(":attempt:%d", attempt)
	}
	eventID := orchestrator.MigrationEventID(tenantID, claim.runID, receipt)
	applyObservation := func(observation migration.Observation) func(migration.Run) (migration.Run, []migration.Action, error) {
		return func(current migration.Run) (migration.Run, []migration.Action, error) {
			member, ok := migration.Member(current, claim.waveID, claim.identityID)
			if !ok {
				return current, nil, errors.New("server: migration receipt names no current run member")
			}
			if err := validateMigrationClaimBinding(member.Binding, agentID, claim); err != nil {
				return current, nil, err
			}
			return migration.Observe(current, observation)
		}
	}
	updated, err := s.orch.UpdateMigrationRun(ctx, tenantID, claim.runID, eventID, applyObservation(obs))
	if errors.Is(err, store.ErrMigrationRestoreInconsistent) &&
		obs.Stage == migration.StageRollbackSuccessor && obs.Verdict == migration.VerdictVerified {
		// The host proved the predecessor is served, but the inventory cannot
		// identify a safe certificate to reactivate. Record an operator-visible
		// halted inverse under this receipt ID instead of appending a record
		// that the projector can never apply.
		failed := obs
		failed.Verdict = migration.VerdictFailed
		failed.SuccessorFingerprint = ""
		updated, err = s.orch.UpdateMigrationRun(ctx, tenantID, claim.runID, eventID,
			func(current migration.Run) (migration.Run, []migration.Action, error) {
				member, found := migration.Member(current, claim.waveID, claim.identityID)
				if !found {
					return current, nil, errors.New("server: migration receipt names no current run member")
				}
				if err := validateMigrationClaimBinding(member.Binding, agentID, claim); err != nil {
					return current, nil, err
				}
				next, actions, err := migration.Observe(current, failed)
				if err != nil {
					return current, nil, err
				}
				next.HaltReason = "rollback halted: certificate inventory does not match the verified restoration"
				for i := range next.Waves {
					if next.Waves[i].ID == claim.waveID {
						next.Waves[i].HaltReason = next.HaltReason
					}
				}
				return next, actions, nil
			})
	}
	if err != nil {
		return true, err
	}
	return true, syncIncidentMigrationState(ctx, s.store, s.orch, s.audit, tenantID, updated)
}

// recordAnchorRemoval records what a host answered for the removal of an old trust file.
func (s *Server) recordAnchorRemoval(ctx context.Context, tenantID, agentID, idempotencyKey string,
	claim migrationReceiptClaim, obs migration.Observation) error {
	updated, err := s.orch.UpdateMigrationRun(ctx, tenantID, claim.runID,
		orchestrator.MigrationEventID(tenantID, claim.runID, "receipt:"+idempotencyKey),
		func(current migration.Run) (migration.Run, []migration.Action, error) {
			removal, found := migration.AnchorRemovalAt(current, claim.identityID)
			if !found || removal.AgentID != agentID || removal.Path != claim.trust.AnchorPath ||
				cleanFingerprint(removal.Fingerprint) != cleanFingerprint(claim.trust.AnchorFingerprint) {
				return current, nil, errors.New("server: trust removal drifted from what the run asked for")
			}
			return migration.ObserveAnchorRemoval(current, claim.identityID, obs.Verdict, obs.Cause, obs.At)
		})
	if err != nil {
		return err
	}
	return syncIncidentMigrationState(ctx, s.store, s.orch, s.audit, tenantID, updated)
}

func decodeMigrationReceiptClaim(destination string, payload []byte) (migrationReceiptClaim, bool, error) {
	var claim migrationReceiptClaim
	switch destination {
	case relay.KindTrustDistribute:
		var intent relay.TrustDistributionIntent
		if err := json.Unmarshal(payload, &intent); err != nil {
			return claim, true, fmt.Errorf("server: decode migration trust claim: %w", err)
		}
		if intent.Operation == relay.TrustRemoveDistrusted {
			// A distrusted-root removal (eMudhra, Part 4) answers a finding, not
			// a migration run; its own receiver records it.
			return claim, false, nil
		}
		claim = migrationReceiptClaim{runID: intent.RunID, waveID: intent.WaveID, identityID: intent.IdentityID, trust: &intent}
		switch intent.Operation {
		case relay.TrustInstall:
			claim.stage = migration.StageTrust
		case relay.TrustRemove:
			claim.stage = migration.StageRollbackTrust
			claim.anchor = intent.WaveID == migration.AnchorRemovalWave
		default:
			return claim, true, errors.New("server: migration trust claim has an unsupported operation")
		}
	case relay.KindEndpointRenew:
		var intent RelayDeployIntent
		if err := json.Unmarshal(payload, &intent); err != nil {
			return claim, false, nil
		}
		if strings.TrimSpace(intent.MigrationRunID) == "" {
			return claim, false, nil
		}
		claim = migrationReceiptClaim{
			runID: intent.MigrationRunID, waveID: intent.MigrationWaveID,
			identityID: intent.IdentityID, stage: migration.StageSuccessor, renew: &intent,
		}
	case "connector.deploy":
		var wrapped sealedConnectorDeployPayload
		if err := json.Unmarshal(payload, &wrapped); err != nil || wrapped.Format != connectorDeploySealedFormat ||
			strings.TrimSpace(wrapped.MigrationRunID) == "" {
			return claim, false, nil
		}
		address, serverName := verifyTargetFromConfig(wrapped.TargetConfig)
		intent := RelayDeployIntent{
			Connector: wrapped.Connector, Target: wrapped.Target, TargetID: wrapped.TargetID,
			Revision: wrapped.Revision, IdentityID: wrapped.IdentityID, Fingerprint: wrapped.Fingerprint,
			TargetConfig:  append(json.RawMessage(nil), wrapped.TargetConfig...),
			VerifyAddress: address, VerifyServerName: serverName,
			MigrationRunID: wrapped.MigrationRunID, MigrationWaveID: wrapped.MigrationWaveID,
			RequiredAgentID: wrapped.RequiredAgentID,
		}
		claim = migrationReceiptClaim{
			runID: intent.MigrationRunID, waveID: intent.MigrationWaveID,
			identityID: intent.IdentityID, stage: migration.StageSuccessor, appliance: &intent,
		}
	case relay.KindConnectorRollback:
		var intent relay.RollbackIntent
		if err := json.Unmarshal(payload, &intent); err != nil {
			return claim, false, nil
		}
		if strings.TrimSpace(intent.MigrationRunID) == "" {
			return claim, false, nil
		}
		claim = migrationReceiptClaim{
			runID: intent.MigrationRunID, waveID: intent.MigrationWaveID,
			identityID: intent.IdentityID, stage: migration.StageRollbackSuccessor, rollback: &intent,
		}
	default:
		return claim, false, nil
	}
	if strings.TrimSpace(claim.runID) == "" || strings.TrimSpace(claim.waveID) == "" ||
		strings.TrimSpace(claim.identityID) == "" {
		return claim, true, errors.New("server: migration claim omits run, wave, or identity")
	}
	return claim, true, nil
}

func validateVerifiedMigrationReport(
	claim migrationReceiptClaim,
	outcome, report, evidenceDigest, credentialFingerprint string,
	obs *migration.Observation,
) error {
	switch claim.stage {
	case migration.StageTrust, migration.StageRollbackTrust:
		if outcome != transport.JobOutcomeExecuted {
			return errors.New("server: trust mutation did not report its closed executed outcome")
		}
		var observed relay.TrustDistributionReport
		if err := json.Unmarshal([]byte(report), &observed); err != nil {
			return errors.New("server: signed trust result is not a typed report")
		}
		if observed.RunID != claim.runID || observed.WaveID != claim.waveID ||
			observed.IdentityID != claim.identityID || observed.Verdict != relay.TrustVerified ||
			claim.trust == nil || observed.Operation != claim.trust.Operation ||
			cleanFingerprint(observed.ObservedFingerprint) != cleanFingerprint(claim.trust.AnchorFingerprint) ||
			crypto.SHA256Hex([]byte(report)) != strings.ToLower(strings.TrimSpace(evidenceDigest)) {
			return errors.New("server: signed trust result does not match the immutable claim")
		}
	case migration.StageSuccessor, migration.StageRollbackSuccessor:
		if outcome != transport.JobOutcomeVerified {
			return errors.New("server: migration leaf action lacks a verified listener outcome")
		}
		var observed relay.EndpointVerifyReport
		if err := json.Unmarshal([]byte(report), &observed); err != nil || len(observed.Results) != 1 {
			return errors.New("server: signed migration leaf result is not one typed verification")
		}
		result := observed.Results[0]
		if !result.Transcript.Reached || result.Transcript.Mismatch != "" ||
			relay.DeploymentEvidenceDigest(result) != strings.ToLower(strings.TrimSpace(evidenceDigest)) {
			return errors.New("server: migration listener transcript is not a verified signed observation")
		}
		if claim.stage == migration.StageSuccessor {
			targetID, issuedFingerprint := "", ""
			switch {
			case claim.renew != nil:
				// The signed job receipt's credential fingerprint was checked
				// against the certificate inventory and this exact renewal job.
				targetID, issuedFingerprint = claim.renew.TargetID, credentialFingerprint
			case claim.appliance != nil:
				// The relay installed exactly the leaf the control plane
				// sealed for it; the listener must now serve that leaf.
				targetID, issuedFingerprint = claim.appliance.TargetID, claim.appliance.Fingerprint
			}
			if targetID == "" || result.EndpointID != targetID ||
				cleanFingerprint(result.Transcript.ExpectedFingerprint) != cleanFingerprint(result.Transcript.ObservedFingerprint) ||
				(issuedFingerprint == "" || cleanFingerprint(result.Transcript.ObservedFingerprint) != cleanFingerprint(issuedFingerprint)) {
				return errors.New("server: successor listener result does not match the renewal target")
			}
			obs.SuccessorFingerprint = cleanFingerprint(result.Transcript.ObservedFingerprint)
			if obs.SuccessorFingerprint == "" {
				return errors.New("server: successor verification carries no observed fingerprint")
			}
		} else if claim.rollback == nil || result.EndpointID != claim.rollback.TargetID ||
			cleanFingerprint(result.Transcript.ExpectedFingerprint) != cleanFingerprint(claim.rollback.PredecessorFingerprint) ||
			cleanFingerprint(result.Transcript.ObservedFingerprint) != cleanFingerprint(claim.rollback.PredecessorFingerprint) {
			return errors.New("server: rollback listener result does not show the predecessor")
		}
	default:
		return errors.New("server: unsupported migration receipt stage")
	}
	return nil
}

func validateMigrationClaimBinding(binding migration.MemberBinding, agentID string, claim migrationReceiptClaim) error {
	if binding.RequiredAgentID != agentID {
		return errors.New("server: migration result came from an agent outside the immutable member binding")
	}
	switch {
	case claim.trust != nil:
		intent := claim.trust
		if intent.RequiredAgentID != binding.RequiredAgentID || intent.AnchorPath != binding.TrustAnchorPath ||
			cleanFingerprint(intent.AnchorFingerprint) != cleanFingerprint(binding.TrustAnchorFingerprint) ||
			!bytes.Equal(intent.AnchorPEM, binding.TrustAnchorPEM) {
			return errors.New("server: trust claim drifted from the migration member binding")
		}
	case claim.renew != nil:
		intent := claim.renew
		switch {
		case intent.IssuingAuthorityID != binding.IssuingAuthorityID ||
			strings.TrimSpace(intent.IssuingAuthoritySource) != binding.IssuingAuthoritySource:
			return errors.New("server: renewal claim drifted from the migration issuing authority")
		case !sameMigrationIssuance(intent.Issuance, binding.Issuance):
			return errors.New("server: renewal claim drifted from the migration issuance profile")
		case intent.RequiredAgentID != binding.RequiredAgentID:
			return errors.New("server: renewal claim drifted from the migration agent binding")
		case intent.TargetID != binding.TargetID || intent.Revision != binding.TargetRevision:
			return errors.New("server: renewal claim drifted from the migration target revision")
		case intent.Connector != binding.Connector || intent.Target != binding.Target:
			return errors.New("server: renewal claim drifted from the migration route binding")
		case intent.VerifyAddress != binding.VerifyAddress || intent.VerifyServerName != binding.VerifyServerName:
			return errors.New("server: renewal claim drifted from the migration verification binding")
		case intent.PredecessorCertificateID != binding.PredecessorCertificateID:
			return errors.New("server: renewal claim drifted from the migration predecessor binding")
		case !sameMigrationJSON(intent.TargetConfig, binding.TargetConfig):
			return errors.New("server: renewal claim drifted from the migration target configuration")
		}
	case claim.appliance != nil:
		intent := claim.appliance
		switch {
		case !binding.OnAppliance():
			return errors.New("server: appliance deploy receipt names a host-executed migration member")
		case intent.RequiredAgentID != binding.RequiredAgentID:
			return errors.New("server: appliance deploy claim drifted from the migration relay binding")
		case intent.TargetID != binding.TargetID || intent.Revision != binding.TargetRevision:
			return errors.New("server: appliance deploy claim drifted from the migration target revision")
		case intent.Connector != binding.Connector || intent.Target != binding.Target:
			return errors.New("server: appliance deploy claim drifted from the migration route binding")
		case strings.TrimSpace(binding.SuccessorFingerprint) == "" ||
			cleanFingerprint(intent.Fingerprint) != cleanFingerprint(binding.SuccessorFingerprint):
			return errors.New("server: appliance deploy claim does not carry the successor this migration issued")
		case !sameMigrationJSON(intent.TargetConfig, binding.TargetConfig):
			return errors.New("server: appliance deploy claim drifted from the migration target configuration")
		}
	case claim.rollback != nil:
		intent := claim.rollback
		if intent.RequiredAgentID != binding.RequiredAgentID || intent.TargetID != binding.TargetID ||
			intent.Connector != binding.Connector || intent.Target != binding.Target ||
			cleanFingerprint(intent.PredecessorFingerprint) != cleanFingerprint(binding.PredecessorFingerprint) ||
			cleanFingerprint(intent.SuccessorFingerprint) != cleanFingerprint(binding.SuccessorFingerprint) ||
			!sameMigrationJSON(intent.TargetConfig, binding.TargetConfig) {
			return errors.New("server: rollback claim drifted from the migration member binding")
		}
	default:
		return errors.New("server: migration receipt has no typed claim")
	}
	return nil
}

func sameMigrationIssuance(actual *store.OperationApprovalIssuanceBinding, expected *migration.IssuanceBinding) bool {
	if actual == nil || expected == nil {
		return actual == nil && expected == nil
	}
	return actual.ProfileName == expected.ProfileName && actual.ProfileID == expected.ProfileID &&
		actual.ProfileVersion == expected.ProfileVersion && actual.ProfileSpecDigest == expected.ProfileSpecDigest &&
		actual.RequestedTTLSeconds == expected.RequestedTTLSeconds && actual.EffectiveTTLSeconds == expected.EffectiveTTLSeconds
}

func cleanFingerprint(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "sha256:")
	return strings.ReplaceAll(value, ":", "")
}

// sameMigrationJSON compares the meaning of a retained target config, not its
// object-key order. PostgreSQL jsonb deliberately normalizes object storage, so
// byte comparison would reject an unchanged config after the first projection.
func sameMigrationJSON(left, right json.RawMessage) bool {
	var l, r any
	if json.Unmarshal(left, &l) != nil || json.Unmarshal(right, &r) != nil {
		return false
	}
	lc, lerr := json.Marshal(l)
	rc, rerr := json.Marshal(r)
	return lerr == nil && rerr == nil && bytes.Equal(lc, rc)
}
