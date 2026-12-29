// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// The target-vantage connector test (epic D5/F27).
//
// The console's test button used to record that a target's configuration
// parsed. That was true and nearly useless — it could not tell an operator
// whether the appliance was reachable or whether the credential still worked.
// This queues a real zero-write preview at the same execution vantage as deploy:
// the bound host/network agent for local and appliance targets, or the bounded
// control-plane outbox worker for the three cloud stores. It resolves everything
// a deploy needs, validates the target, describes what would change, and changes
// nothing.
//
// It returns (nil, nil) rather than an error when an agent-owned target has no
// enabled connector.test claimant. That is the honest fallback: the route then
// records local config validation instead of queueing work that cannot run.

// connectorTestVantage says where the test of a target runs. A family that ships for a host agent
// runs there whatever the control plane's registry says: a registry without the family answers
// the control plane, and a test queued there is never run.
func connectorTestVantage(registry *connector.Registry, target store.DeploymentTarget) connector.TargetVantage {
	vantage := registry.TargetVantageFor(target.Type)
	if shipped, ok := connector.ShippedTargetVantage(target.Type); ok {
		vantage = shipped
	}
	if override, ok, err := connector.TargetVantageOverride(target.Type, target.Config); err == nil && ok {
		vantage = override // A61: the target declared its executor.
	}
	return vantage
}

// connectorTestEnqueuer builds the API's dry-run enqueuer over the served job
// ledger. Agent-owned tests must be enabled by the operator like any other
// claimable kind. Control-plane previews are outbox work, not agent claims, and
// therefore do not depend on the agent claimable-kind switch.
func (s *Server) connectorTestEnqueuer(claimable map[string]bool) func(context.Context, string, store.DeploymentTarget, string) (*store.ConnectorDeliveryReceipt, error) {
	return func(ctx context.Context, tenantID string, target store.DeploymentTarget, idempotencyKey string) (*store.ConnectorDeliveryReceipt, error) {
		if s.outbox == nil || s.store == nil || s.orch == nil {
			return nil, nil
		}
		// A target whose connector no agent can execute would queue work that
		// never drains. The census answers that before anything is enqueued.
		if s.connectorRegistry == nil {
			return nil, nil
		}
		vantage := connectorTestVantage(s.connectorRegistry, target)
		if _, shipped := connector.ShippedTargetVantage(target.Type); !shipped && !s.connectorRegistry.Has(target.Type) {
			// A63: a plugin-backed target previews on the relay that carries
			// the plugin, where one has reported it.
			if carries, err := s.store.TenantNetworkRelayCarriesPlugin(ctx, tenantID, target.Type); err == nil && carries {
				vantage = connector.VantageNetworkRelay
			}
		}
		// A59: a cloud store's preview runs on the control-plane outbox worker
		// where the tenant has no network relay enrolled, as its deploys do.
		if connector.ControlPlaneCarriesNatively(target.Type) && vantage == connector.VantageNetworkRelay {
			hasRelay, err := s.store.TenantHasNetworkRelay(ctx, tenantID)
			if err != nil {
				return nil, err
			}
			if !hasRelay {
				vantage = connector.VantageControlPlane
			}
		}
		if vantage != connector.VantageControlPlane && !claimable["connector.test"] {
			// Agent-owned tests are an explicit operator choice. A disabled claim
			// kind keeps the historical honest local fallback instead of queueing
			// work no agent is permitted to claim.
			return nil, nil
		}

		// The test payload carries the same shape a deploy does, minus any
		// credential: the relay redeems for itself. There is no cert or key
		// here — a dry-run proves the path, not the certificate.
		payload, err := json.Marshal(connector.DeployPayload{
			Connector:      target.Type,
			Target:         target.Name,
			TargetID:       target.ID,
			TargetRevision: target.RevisionID,
			TargetConfig:   append(json.RawMessage(nil), target.Config...),
		})
		if err != nil {
			return nil, fmt.Errorf("server: encode connector test payload: %w", err)
		}
		idemKey := "connector-test:" + target.ID + ":" + idempotencyKey
		requiredRole := agentRoleForVantage(vantage)
		requiredAgentID, err := s.store.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config)
		if err != nil {
			return nil, err
		}

		if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			if err := s.store.LockTargetBindingTx(ctx, tx, tenantID, target.ID); err != nil {
				return fmt.Errorf("server: confirm preview target: %w", err)
			}
			_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID:          tenantID,
				Destination:       "connector.test",
				IdempotencyKey:    idemKey,
				Payload:           payload,
				EffectLane:        "connector.test:target:" + target.ID,
				RequiredAgentRole: requiredRole,
				RequiredAgentID:   requiredAgentID,
			})
			return err
		}); err != nil {
			return nil, err
		}

		// The receipt says QUEUED, not tested. The result arrives when the relay
		// reports; claiming a result now would be the same defect this epic
		// exists to fix, one status further along.
		detail := "a dry-run was queued for the " + requiredRole +
			" agent bound to this target; it will resolve credentials, probe the endpoint, and report a mutation plan without changing anything"
		if vantage == connector.VantageControlPlane {
			detail = "an effect-free provider preview was queued on the control-plane outbox; it will use the exact target revision and one-attempt credential lease to authenticate with a read-only provider operation, then report what a later deploy would change"
		}
		receipt, err := s.orch.RecordConnectorDelivery(ctx, tenantID, store.ConnectorDeliveryReceipt{
			Destination: "connector.test", Connector: target.Type, Target: target.Name,
			Status: servedstatus.ConnectorTestQueued, Attempts: 0, Reason: "dry_run_queued",
			Detail:         detail,
			IdempotencyKey: idemKey,
		})
		if err != nil {
			return nil, err
		}
		return &receipt, nil
	}
}

// routeConnectorTest keeps the central outbox dispatcher small and makes the
// execution boundary explicit: only control-plane rows run here. Host and
// network rows stay pending until the correctly enrolled agent claims them.
func (d *issuanceDispatcher) routeConnectorTest(ctx context.Context, m orchestrator.Message) error {
	if m.RequiredAgentRole == string(connector.VantageControlPlane) {
		return d.handleControlPlaneConnectorTest(ctx, m)
	}
	// A59: a cloud store's row stamped for a relay still runs here while the
	// tenant has no relay enrolled (the relay may have been offboarded after
	// the row was queued); an appliance row never does.
	var payload connector.DeployPayload
	if m.RequiredAgentRole == "network" && json.Unmarshal(m.Payload, &payload) == nil {
		fallback, err := d.cloudRowFallsBackToControlPlane(ctx, m.TenantID, payload.Connector)
		if err != nil {
			return orchestrator.DeferDelivery(fmt.Errorf("server: check network relay before %s preview: %w", payload.Connector, err))
		}
		if fallback {
			return d.handleControlPlaneConnectorTest(ctx, m)
		}
	}
	return orchestrator.DeferDelivery(fmt.Errorf(
		"server: %s executes on a target-vantage agent, not the control plane", m.Destination))
}

// handleControlPlaneConnectorTest runs the three cloud-store previews that have
// no host or network-relay vantage. The request handler only enqueues this row;
// all provider I/O occurs here on the bounded outbox worker (AN-6).
func (d *issuanceDispatcher) handleControlPlaneConnectorTest(ctx context.Context, m orchestrator.Message) error {
	var payload connector.DeployPayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return fmt.Errorf("server: decode connector preview payload: %w", err)
	}
	payload.TenantID = m.TenantID
	receipt := connectorDeliveryEvidence{
		ID:             evidenceID("connector-preview", m.TenantID, m.IdempotencyKey+":result", m.ID),
		OutboxID:       outboxPtr(m.ID),
		Destination:    m.Destination,
		Connector:      nonempty(payload.Connector, "unconfigured"),
		Target:         nonempty(payload.Target, "unconfigured"),
		Attempts:       m.Attempts,
		IdempotencyKey: m.IdempotencyKey + ":result",
	}
	recordBlocked := func(reason string) error {
		receipt.Detail = reason
		return d.recordConnectorDelivery(ctx, m.TenantID, receipt, servedstatus.ConnectorTestBlocked, "dry_run_blocked")
	}
	if m.IdempotencyKey == "" {
		return recordBlocked("preview stopped before target contact: the queued command has no stable idempotency key")
	}
	if d.connectorRegistry == nil || !d.connectorRegistry.Has(payload.Connector) {
		return recordBlocked("preview stopped before target contact: the configured native connector is not loaded")
	}
	if d.connectorDeployVantage(payload.Connector) != connector.VantageControlPlane && !connector.ControlPlaneCarriesNatively(payload.Connector) {
		return orchestrator.DeferDelivery(fmt.Errorf("server: %s connector preview executes at its target vantage, not the control plane", payload.Connector))
	}
	plan, err := d.connectorRegistry.Preview(ctx, payload)
	if err != nil {
		// A preview is an interactive verdict, not a deployment retry loop. The
		// terminal blocked receipt carries the actionable redacted cause and the
		// outbox row can be acknowledged because no mutation was attempted.
		return recordBlocked("preview blocked: " + err.Error())
	}
	blocked, err := d.previewKeyStorage(ctx, m, payload)
	if err != nil {
		return recordBlocked("preview blocked: " + err.Error())
	}
	if blocked != "" {
		return recordBlocked("preview blocked: key-storage: " + blocked)
	}
	// The target answers: what waits for it need not wait for its next try.
	if payload.TargetID != "" {
		if err := d.store.WakeTargetDeliveries(ctx, m.TenantID, payload.TargetID); err != nil {
			return err
		}
	}
	receipt.Detail = plan.Detail + ". A later authorized deploy would: " + strings.Join(plan.WouldMutate, "; ")
	return d.recordConnectorDelivery(ctx, m.TenantID, receipt, servedstatus.ConnectorTestPlanned, "dry_run_planned")
}

// dryRunReceipt turns a relay's reported plan into a delivery receipt.
//
// The status distinguishes what an operator actually asked: would a deploy work
// here? A plan whose steps all passed records dry_run_planned; one that stopped
// records dry_run_blocked with the failing step's reason. Neither claims a
// deploy happened, because none did — the dry-run path never invokes a
// connector's Deploy at all.
func (s *Server) dryRunReceipt(ctx context.Context, tenantID, agentName, idempotencyKey, planJSON string) error {
	if s.orch == nil {
		return errors.New("target test receiver is unavailable")
	}
	var plan struct {
		Connector string `json:"connector"`
		Target    string `json:"target"`
		Endpoint  string `json:"endpoint"`
		Ready     bool   `json:"ready"`
		Steps     []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"steps"`
		WouldMutate []string              `json:"would_mutate"`
		KeyStorage  *connector.KeyReading `json:"key_storage"`
		TargetID    string                `json:"target_id"`
	}
	if err := json.Unmarshal([]byte(planJSON), &plan); err != nil {
		// A relay that reported something this cannot read is a version skew,
		// not a test result. Recording it as either outcome would be a guess.
		return status.Errorf(codes.InvalidArgument, "read the reported plan: %v", err)
	}

	if plan.KeyStorage != nil && plan.TargetID != "" {
		if err := s.orch.RecordKeyStorage(ctx, tenantID, plan.TargetID, "test", idempotencyKey, *plan.KeyStorage); err != nil {
			return err
		}
	}

	receiptStatus := servedstatus.ConnectorTestBlocked
	reason := "dry_run_blocked"
	detail := "a real deploy would not proceed"
	for _, step := range plan.Steps {
		if step.Status == "failed" {
			// The failing step's own words are the useful part: "connection
			// refused" and "password reference was not redeemed" send an
			// operator to different places. They name references and endpoints,
			// never values — the relay's plan carries no credential.
			detail = step.Name + ": " + step.Detail
			break
		}
	}
	if plan.Ready {
		receiptStatus = servedstatus.ConnectorTestPlanned
		reason = "dry_run_planned"
		detail = "target path is ready for a future credential-bearing action. That action would: " + strings.Join(plan.WouldMutate, "; ") + ". This target preview does not check whether a selected identity can supply fresh key material"
	}

	// What was read of a device's HSM is the preview of a renewal there, so the
	// record keeps it whether or not every check passed.
	for _, step := range plan.Steps {
		if strings.HasPrefix(step.Name, "hsm") && step.Status == "ok" && step.Detail != "" {
			detail += ". " + step.Detail
		}
	}

	_, err := s.orch.RecordConnectorDelivery(ctx, tenantID, store.ConnectorDeliveryReceipt{
		Destination: "connector.test", Connector: plan.Connector, Target: plan.Target,
		Status: receiptStatus, Attempts: 1, Reason: reason, Detail: detail,
		// A distinct key from the queueing receipt: both belong in the evidence
		// chain, because "we asked" and "here is the answer" are different facts.
		IdempotencyKey: idempotencyKey + ":result",
	})
	return err
}

const (
	dryRunMaxSteps    = 64
	dryRunMaxTextRune = 512
)

// dryRunPlanForJob binds a relay's reported dry-run plan to the queued job
// (C0487). The connector and target in the plan must equal the queued job's;
// the plan is re-encoded from a strict decode with bounded step counts and text,
// so unknown fields and oversized strings never reach the receipt.
func dryRunPlanForJob(jobPayload []byte, reported, relayName string) (string, bool) {
	var queued struct {
		Connector string `json:"connector"`
		Target    string `json:"target"`
		TargetID  string `json:"target_id"`
		// Read only to tell whether the destination keeps its keys in an HSM.
		TargetConfig json.RawMessage `json:"target_config"`
	}
	if json.Unmarshal(jobPayload, &queued) != nil || queued.Connector == "" || queued.Target == "" {
		return "", false
	}
	type step struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	var plan struct {
		Connector   string                `json:"connector"`
		Target      string                `json:"target"`
		Endpoint    string                `json:"endpoint"`
		Ready       bool                  `json:"ready"`
		Steps       []step                `json:"steps"`
		WouldMutate []string              `json:"would_mutate"`
		KeyStorage  *connector.KeyReading `json:"key_storage,omitempty"`
		TargetID    string                `json:"target_id,omitempty"`
	}
	dec := json.NewDecoder(strings.NewReader(reported))
	dec.DisallowUnknownFields()
	if dec.Decode(&plan) != nil || plan.Connector != queued.Connector || plan.Target != queued.Target ||
		len(plan.Steps) > dryRunMaxSteps || len(plan.WouldMutate) > dryRunMaxSteps {
		return "", false
	}
	bound := func(v string) string {
		if r := []rune(v); len(r) > dryRunMaxTextRune {
			return string(r[:dryRunMaxTextRune])
		}
		return v
	}
	if plan.KeyStorage != nil && !plan.KeyStorage.Valid() {
		return "", false
	}
	plan.TargetID = queued.TargetID
	plan.Endpoint = bound(plan.Endpoint)
	for i := range plan.Steps {
		plan.Steps[i] = step{Name: bound(plan.Steps[i].Name), Status: bound(plan.Steps[i].Status), Detail: bound(plan.Steps[i].Detail)}
	}
	for i := range plan.WouldMutate {
		plan.WouldMutate[i] = bound(plan.WouldMutate[i])
	}
	// A relay of an earlier release knows nothing of keys in an HSM and says
	// nothing about them: its answer must not read as ready.
	if connector.KeysInHSM(queued.TargetConfig) && !slices.ContainsFunc(plan.Steps, func(s step) bool { return strings.HasPrefix(s.Name, "hsm") }) {
		plan.Ready, plan.WouldMutate = false, nil
		if !slices.ContainsFunc(plan.Steps, func(s step) bool { return s.Status == "failed" }) {
			plan.Steps = append(plan.Steps, step{Name: "hsm-relay", Status: "failed", Detail: "the relay " + relayName +
				" is too old to make or bind keys in an HSM. Update it to the Enterprise agent of this release"})
		}
	}
	out, err := json.Marshal(plan)
	if err != nil {
		return "", false
	}
	return string(out), true
}
