// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/custody"
)

// Keys in an appliance's HSM. This package only hands a job to the code that is
// attached to it, and refuses where none is, where the control plane gave no
// plan, or where the connector is not an F5.

// ApplianceHSM does a relay's part of keys made in a BIG-IP's HSM.
type ApplianceHSM interface {
	// Connector answers one job over the units of a destination. It makes and
	// installs a key (connector.ApplianceKeyGenerator) or binds an earlier one
	// back (connector.Rollbacker), and writes into report what it did.
	Connector(units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) connector.Connector
	// Preview reads what the device has for this plan. It changes nothing.
	Preview(ctx context.Context, ops connector.Ops, units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) []PlanStep
	// Remove removes the keys that the plan names.
	Remove(ctx context.Context, ops connector.Ops, units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) error
}

var applianceHSM atomic.Pointer[ApplianceHSM]

// AttachApplianceHSM gives this agent the code for keys in an appliance's HSM.
// Nil takes it away again.
func AttachApplianceHSM(h ApplianceHSM) {
	if h == nil {
		applianceHSM.Store(nil)
		return
	}
	applianceHSM.Store(&h)
}

func attachedApplianceHSM() ApplianceHSM {
	if h := applianceHSM.Load(); h != nil {
		return *h
	}
	return nil
}

// Why a job of a destination with keys in an HSM does nothing.
const (
	hsmAgentCannot = "this agent cannot make or bind keys in an appliance's HSM; that needs the Enterprise build of the agent. Nothing was changed"
	hsmNotAllowed  = "the control plane did not allow keys in the appliance's HSM for this job: it needs the Enterprise license feature \"Keys in an appliance's HSM\". Nothing was changed"
)

var errSoftwareKeyToHSM = errors.New(connector.SoftwareKeyToHSMRefusal)

// hsmJob returns the attached code for a job of a destination whose keys are in
// an HSM, or the sentence that says why the job must do nothing.
func hsmJob(connectorName string, plan *connector.HSMPlan) (ApplianceHSM, string) {
	h := attachedApplianceHSM()
	switch {
	case h == nil:
		return nil, hsmAgentCannot
	case plan == nil || connectorName != "f5":
		return nil, hsmNotAllowed
	}
	return h, ""
}

// f5Units builds the units of an F5 destination for the code that handles keys
// in their HSM: the same settings as a delivery uses, one connector for each
// unit.
func f5Units(target TargetConfig, material Material) ([]*f5.Connector, func(), error) {
	if err := requireApplianceHTTPS(target); err != nil {
		return nil, nil, err
	}
	password := material[strings.TrimSpace(target.PasswordRef)]
	if strings.TrimSpace(target.Endpoint) == "" || strings.TrimSpace(target.ClientSSLProfile) == "" ||
		strings.TrimSpace(target.Username) == "" || len(password) == 0 {
		return nil, nil, errors.New("relay: an f5 target needs endpoint, client_ssl_profile, username and a redeemed password_ref")
	}
	var units []*f5.Connector
	closeAll := func() {
		for _, u := range units {
			u.Close()
		}
	}
	for i, endpoint := range []string{target.Endpoint, target.PeerEndpoint} {
		if strings.TrimSpace(endpoint) == "" {
			continue
		}
		options := []f5.Option{f5.WithBasicAuthBytes(target.Username, password), f5.WithCertKeyChainName(target.CertKeyChainName)}
		if target.ConfigurationSave == "exclusive_device" {
			options = append(options, f5.WithExclusiveDeviceSave())
		}
		name := target.ObjectName
		if i == 1 && target.PeerObjectName != "" {
			name = target.PeerObjectName
		}
		if name != "" {
			options = append(options, f5.WithName(name))
		}
		units = append(units, f5.New(endpoint, target.ClientSSLProfile, options...))
	}
	return units, closeAll, nil
}

// hsmConnector builds the connector of one job from the attached code.
func hsmConnector(h ApplianceHSM, target TargetConfig, material Material, plan connector.HSMPlan,
	report *connector.HSMReport) (connector.Connector, func(), error) {
	units, closeUnits, err := f5Units(target, material)
	if err != nil {
		return nil, nil, err
	}
	built := h.Connector(units, plan, report)
	return built, func() {
		if closer, ok := built.(interface{ Close() }); ok {
			closer.Close()
		}
		closeUnits()
	}, nil
}

// previewHSM adds what the device has for a destination whose keys are made in
// its HSM. It changes nothing.
func previewHSM(ctx context.Context, client *http.Client, intent DeployIntent, target TargetConfig, material Material, plan *Plan) {
	h, refusal := hsmJob(intent.Connector, intent.ApplianceHSM)
	if refusal != "" {
		plan.Steps = append(plan.Steps, PlanStep{Name: "hsm", Status: StepFailed, Detail: refusal})
		return
	}
	units, closeUnits, err := f5Units(target, material)
	if err != nil {
		plan.Steps = append(plan.Steps, PlanStep{Name: "hsm", Status: StepFailed, Detail: "the appliance connector could not be built"})
		return
	}
	defer closeUnits()
	read := &connector.HSMReport{}
	steps := h.Preview(ctx, connector.NewHTTPOps(client), units, *intent.ApplianceHSM, read)
	plan.Steps = append(plan.Steps, steps...)
	for _, step := range steps {
		if step.Status == StepFailed {
			return
		}
	}
	plan.Ready = len(steps) > 0
	plan.WouldMutate = []string{"have the HSM make a new key and install a certificate for it, then change one slot of the Client SSL profile"}
	if len(units) > 1 {
		plan.WouldMutate = append(plan.WouldMutate, "synchronize the device group "+intent.ApplianceHSM.DeviceGroup)
	}
}

// applianceCustody is the custody an appliance renewal records. A key made in
// the HSM cannot be exported.
func applianceCustody(intent DeployIntent) custody.Record {
	record := ApplianceRenewCustody("")
	if intent.NeedsApplianceHSM {
		record.Exportable = custody.NonExportable
	}
	return record
}

// runHSMRemove removes keys whose overlap has ended.
func runHSMRemove(ctx context.Context, ch Channel, client *http.Client, job Job) bool {
	var intent DeployIntent
	if err := decodeIntent(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "the key removal job did not decode")
		return false
	}
	h, refusal := hsmJob(intent.Connector, intent.ApplianceHSM)
	if refusal != "" {
		report(ctx, ch, job, OutcomeFailed, refusal)
		return false
	}
	var target TargetConfig
	if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
		report(ctx, ch, job, OutcomeFailed, "the appliance target configuration did not decode")
		return false
	}
	items, err := ch.RedeemJobCredential(ctx, job.JobID, job.Attempt)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "appliance management credentials were not available for this attempt")
		return false
	}
	material, destroy, err := AdoptMaterial(items)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "redeemed material could not be protected in locked memory")
		return false
	}
	defer destroy()
	units, closeUnits, err := f5Units(target, material)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the appliance connector could not be built")
		return false
	}
	defer closeUnits()
	done := &connector.HSMReport{}
	ctx = connector.WithHSMReport(ctx, done)
	if err := h.Remove(ctx, connector.NewHTTPOps(client), units, *intent.ApplianceHSM, done); err != nil {
		report(ctx, ch, job, OutcomeFailed, hsmFailurePhrase(done, "the keys could not be removed"))
		return false
	}
	report(ctx, ch, job, OutcomeExecuted, "")
	return true
}

// hsmFailurePhrase is what a job with keys in an HSM reports when it stops: the
// reason that the attached code wrote, or the fallback.
func hsmFailurePhrase(done *connector.HSMReport, fallback string) string {
	if done != nil && done.Refusal != "" {
		return done.Refusal
	}
	return fallback
}

// runHSMRollback binds the previous certificate and its key in the HSM again.
func runHSMRollback(ctx context.Context, ch Channel, client *http.Client, job Job, intent RollbackIntent, material Material) bool {
	h, refusal := hsmJob(intent.Connector, intent.ApplianceHSM)
	var target TargetConfig
	if refusal == "" && json.Unmarshal(intent.TargetConfig, &target) != nil {
		refusal = "the appliance target configuration did not decode"
	}
	if refusal != "" {
		report(ctx, ch, job, OutcomeFailed, refusal)
		return false
	}
	done := &connector.HSMReport{}
	ctx = connector.WithHSMReport(ctx, done)
	built, closeHSM, err := hsmConnector(h, target, material, *intent.ApplianceHSM, done)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "the appliance connector could not be built")
		return false
	}
	defer closeHSM()
	stats, err := connector.RunRollback(ctx, built, connector.NewHTTPOps(client), connector.Rollback{
		Target: intent.Target, PredecessorFingerprint: intent.PredecessorFingerprint})
	switch {
	case errors.Is(err, connector.ErrNoPredecessorInstalled):
		report(ctx, ch, job, OutcomeFailed, hsmFailurePhrase(done, transport.RollbackFailedPredecessorGone))
		return false
	case err != nil:
		report(ctx, ch, job, OutcomeFailed, hsmFailurePhrase(done, applianceFailurePhrase(err, transport.RollbackFailedAtTarget)))
		return false
	case stats.Denied > 0:
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedCapability)
		return false
	}
	report(ctx, ch, job, OutcomeExecuted, "")
	return true
}
