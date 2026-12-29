// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// ApplianceHSM is the licensed handling of keys made in an appliance's HSM.
// Without it no job is given a plan, and a relay does nothing with such a key.
type ApplianceHSM interface {
	// JobPlan says what one claimed job may do at a destination whose keys are
	// in an HSM; nil allows nothing. result holds what identifies the job: its
	// kind, key, destination, identity, and the number the agent knows it by.
	JobPlan(ctx context.Context, tenantID string, job connector.HSMResult, config []byte) (*connector.HSMPlan, error)
	// Reported records what a job did there.
	Reported(ctx context.Context, tenantID string, result connector.HSMResult) error
}

// hsmJobKinds are the jobs that can concern a key in an HSM.
var hsmJobKinds = map[string]bool{
	agentJobKindEndpointRenew: true, relay.KindConnectorTest: true,
	orchestrator.DestinationConnectorRollback: true, connector.ApplianceHSMRemoveKind: true,
}

type hsmJobFields struct {
	TargetID               string          `json:"target_id"`
	TargetConfig           json.RawMessage `json:"target_config"`
	IdentityID             string          `json:"identity_id"`
	PredecessorFingerprint string          `json:"predecessor_fingerprint"`
}

// withApplianceHSMPlan gives a claimed job the plan that holds now. A plan is
// never taken from the queued payload, so a license that ended counts from the
// next claim.
func (a *agentService) withApplianceHSMPlan(ctx context.Context, job store.AgentJob, payload []byte) ([]byte, error) {
	if !hsmJobKinds[job.Destination] {
		return payload, nil
	}
	var fields map[string]json.RawMessage
	var named hsmJobFields
	if json.Unmarshal(payload, &fields) != nil || fields == nil || json.Unmarshal(payload, &named) != nil ||
		!connector.KeysInHSM(named.TargetConfig) {
		return payload, nil
	}
	delete(fields, "appliance_hsm")
	fields[connector.NeedsApplianceHSMField] = json.RawMessage("true")
	if a.applianceHSM != nil {
		var successor struct {
			Fingerprint string `json:"successor_fingerprint"`
		}
		_ = json.Unmarshal(payload, &successor)
		plan, err := a.applianceHSM.JobPlan(ctx, job.TenantID, connector.HSMResult{
			JobKind: job.Destination, JobKey: job.IdempotencyKey, JobID: agentWireJobID(job.TenantID, job.ID), TargetID: named.TargetID,
			IdentityID: named.IdentityID, Fingerprint: successor.Fingerprint, PredecessorFingerprint: named.PredecessorFingerprint,
		}, named.TargetConfig)
		if err != nil {
			return nil, fmt.Errorf("server: plan the job's keys in the HSM: %w", err)
		}
		if plan != nil {
			raw, err := json.Marshal(plan)
			if err != nil {
				return nil, err
			}
			fields["appliance_hsm"] = raw
		}
	}
	return json.Marshal(fields)
}

// takeHSMReport records what a signed result says about keys in an HSM, and
// returns the request with the report taken out of its detail. The caller has
// established that the agent holds the job at this attempt, or held that
// attempt: a report from anybody else must reach no record.
func (a *agentService) takeHSMReport(ctx context.Context, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest) (*transport.ReportJobResultRequest, error) {
	detail, report := connector.SplitHSMReport(req.Detail)
	if report == nil {
		return req, nil
	}
	// The receipt goes on committing to what the agent signed.
	clean := req.WithDetail(detail)
	kind, payload, key, err := a.store.AgentJobCommand(ctx, info.TenantID, req.JobID)
	if err != nil {
		return nil, err
	}
	var named struct {
		hsmJobFields
		Successor string `json:"successor_fingerprint"`
	}
	if !hsmJobKinds[kind] || json.Unmarshal(payload, &named) != nil || !connector.KeysInHSM(named.TargetConfig) || a.applianceHSM == nil {
		return clean, nil
	}
	if report.Refusal != "" && req.Outcome == transport.JobOutcomeFailed {
		clean.Detail = connector.HSMRefusalPrefix + report.Refusal
	}
	// A rollback is named by the certificate that it undoes, as its plan was.
	fingerprint := req.CredentialFingerprint
	if kind == orchestrator.DestinationConnectorRollback {
		fingerprint = named.Successor
	}
	return clean, a.applianceHSM.Reported(ctx, info.TenantID, connector.HSMResult{
		JobKind: kind, JobKey: key, JobID: agentWireJobID(info.TenantID, req.JobID), Attempt: req.Attempt, TargetID: named.TargetID,
		IdentityID: named.IdentityID, PredecessorFingerprint: named.PredecessorFingerprint,
		Fingerprint: fingerprint, Outcome: req.Outcome, AgentName: info.CommonName, Report: *report,
	})
}

// takeHeldHSMReport is takeHSMReport for an agent that holds the job.
func (a *agentService) takeHeldHSMReport(ctx context.Context, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest) (*transport.ReportJobResultRequest, error) {
	clean, err := a.takeHSMReport(ctx, info, req)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "what the job did with keys in the HSM could not be recorded")
	}
	return clean, nil
}
