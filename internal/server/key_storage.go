// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// keyRereadEvery is how often the key of a destination is read again while a
// renewal is held because of where it lives.
const keyRereadEvery = time.Hour

// softwareKeyJobs are the jobs that can change the key a destination serves,
// and the test that says beforehand whether they may.
var softwareKeyJobs = map[string]bool{
	"connector.deploy": true, "connector.test": true,
	agentJobKindEndpointRenew: true, orchestrator.DestinationConnectorRollback: true,
}

// withSoftwareKeyPermission tells a claimed job about the permission that is in
// effect for its destination now. It is never taken from the queued payload, so
// a withdrawn permission counts from the next claim.
func (a *agentService) withSoftwareKeyPermission(ctx context.Context, job store.AgentJob, payload []byte) ([]byte, error) {
	if a.store == nil || !softwareKeyJobs[job.Destination] {
		return payload, nil
	}
	var fields map[string]json.RawMessage
	var named struct {
		TargetID string `json:"target_id"`
	}
	if json.Unmarshal(payload, &fields) != nil || fields == nil || json.Unmarshal(payload, &named) != nil || named.TargetID == "" {
		return payload, nil
	}
	known, err := a.store.TargetKeyStorage(ctx, job.TenantID, named.TargetID)
	if err != nil {
		return nil, fmt.Errorf("server: read the destination's key permission: %w", err)
	}
	delete(fields, "software_key_allowed")
	if known.SoftwareKeyAllowed() {
		fields["software_key_allowed"] = json.RawMessage("true")
	}
	return json.Marshal(fields)
}

// softwareKeyNote is what a delivery's record says about a permission that was
// in effect for it.
func softwareKeyNote(ctx context.Context, s *store.Store, tenantID, targetID string) (string, error) {
	if s == nil || targetID == "" {
		return "", nil
	}
	known, err := s.TargetKeyStorage(ctx, tenantID, targetID)
	if err != nil || known.Permission == nil {
		return "", err
	}
	return "; a software key is allowed here where the device does not tell (" + known.Permission.AllowedBy + ", " +
		known.Permission.AllowedAt.UTC().Format("2 January 2006") + ")", nil
}

// recordRefusedKey keeps what a relay read when the key in use stopped it, so
// that the destination shows it and no further certificate is ordered for it.
func (a *agentService) recordRefusedKey(ctx context.Context, tenantID string, claim store.AgentJobResultClaim,
	req *transport.ReportJobResultRequest) error {
	reading, ok := connector.ParseKeyRefusalDetail(strings.TrimSpace(req.Detail))
	if !ok || !softwareKeyJobs[claim.Destination] || a.orch == nil {
		return nil
	}
	var named struct {
		TargetID string `json:"target_id"`
	}
	if json.Unmarshal(claim.Payload, &named) != nil || named.TargetID == "" {
		return nil
	}
	return a.orch.RecordKeyStorage(ctx, tenantID, named.TargetID, "delivery",
		fmt.Sprintf("%s:attempt:%d", claim.IdempotencyKey, req.Attempt), reading)
}

// keyRefusalFor is the reading behind a report of a stopped job.
func keyRefusalFor(req *transport.ReportJobResultRequest) (connector.KeyReading, bool) {
	if strings.TrimSpace(req.Outcome) != transport.JobOutcomeFailed {
		return connector.KeyReading{}, false
	}
	return connector.ParseKeyRefusalDetail(strings.TrimSpace(req.Detail))
}

// controlPlaneDeliveryKey reads the permission for a delivery that the control
// plane makes itself, and recordControlPlaneRefusal keeps what stopped it.
func (d *issuanceDispatcher) controlPlaneDeliveryKey(ctx context.Context, p *connector.DeployPayload) error {
	if d.store == nil || p.TargetID == "" || !connector.KeyStorageFamily(p.Connector) {
		return nil
	}
	known, err := d.store.TargetKeyStorage(ctx, p.TenantID, p.TargetID)
	p.SoftwareKeyAllowed = known.SoftwareKeyAllowed()
	return err
}

func (d *issuanceDispatcher) recordControlPlaneRefusal(ctx context.Context, tenantID, targetID, commandKey string, cause error) error {
	var refusal *connector.KeyStorageError
	if !errors.As(cause, &refusal) || targetID == "" || d.orch == nil {
		return nil
	}
	return d.orch.RecordKeyStorage(ctx, tenantID, targetID, "delivery", commandKey, refusal.Reading)
}

// readKeyStorageAgain asks the destination again while its renewal is held, so
// that the renewal goes on by itself once the key may be replaced. Where no
// agent takes destination tests, a person reads it again by testing or saving
// the destination.
func (s *Server) readKeyStorageAgain(ctx context.Context, tenantID string, identity store.Identity, now time.Time) {
	targetID := identityTargetID(identity)
	if s.readDestination == nil || targetID == "" {
		return
	}
	known, err := s.store.TargetKeyStorage(ctx, tenantID, targetID)
	if err != nil || known.Reading == nil || now.Sub(known.ReadAt) < keyRereadEvery {
		return
	}
	target, err := s.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if err == nil {
		_, err = s.readDestination(ctx, tenantID, target, fmt.Sprintf("key-read:%d", now.Unix()/int64(keyRereadEvery/time.Second)))
	}
	if err != nil {
		s.logger.Warn("the key of a held destination could not be read again", slog.String("tenant_id", tenantID),
			slog.String("target_id", targetID), slog.String("cause", err.Error()))
	}
}

func identityTargetID(identity store.Identity) string {
	var attrs struct {
		TargetID string `json:"deployment_target_id"`
	}
	_ = json.Unmarshal(identity.Attributes, &attrs)
	return attrs.TargetID
}

// keyStorageRefused is the terminal reason of a job that the key in use stopped.
func keyStorageRefused(reading connector.KeyReading) string {
	return boundedTerminalReason(connector.KeyRefusalPhrase + ". " + reading.Words())
}
