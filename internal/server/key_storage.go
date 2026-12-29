// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// keyRereadEvery is how often the key of a destination is read again while a
// renewal is held because of where it lives.
const keyRereadEvery = time.Hour

// keyReadAnswerWait is how long a renewal waits for the answer of the read that
// goes before its order. After that the certificate is ordered, and the
// delivery reads the key itself.
const keyReadAnswerWait = 15 * time.Minute

// softwareKeyJobs are the jobs that can change the key a destination serves,
// and the test that says beforehand whether they may.
var softwareKeyJobs = map[string]bool{
	"connector.deploy": true, "connector.test": true,
	agentJobKindEndpointRenew: true, orchestrator.DestinationConnectorRollback: true,
	orderedrollout.JobStep: true,
}

// withSoftwareKeyPermission tells a claimed job about the permission that is in
// effect for its destination now. It is never taken from the queued payload, so
// a withdrawn permission counts from the next claim.
func (a *agentService) withSoftwareKeyPermission(ctx context.Context, job store.AgentJob, payload []byte) ([]byte, error) {
	if a.store == nil || !softwareKeyJobs[job.Destination] {
		return payload, nil
	}
	var fields map[string]json.RawMessage
	// An ordered rollout's step names its destination one level down.
	var named struct {
		TargetID string `json:"target_id"`
		Target   struct {
			TargetID string `json:"target_id"`
		} `json:"target"`
	}
	if json.Unmarshal(payload, &fields) != nil || fields == nil {
		return payload, nil
	}
	// A deploy's "target" is a name, not an object; its own target_id is read.
	_ = json.Unmarshal(payload, &named)
	targetID := named.TargetID
	if job.Destination == orderedrollout.JobStep {
		targetID = named.Target.TargetID
	}
	if targetID == "" {
		return payload, nil
	}
	known, err := a.store.TargetKeyStorage(ctx, job.TenantID, targetID)
	if err != nil {
		return nil, fmt.Errorf("server: read the destination's key permission: %w", err)
	}
	delete(fields, "software_key_allowed")
	delete(fields, "software_key_object")
	// A test changes nothing and says what work on the object of the settings
	// would get.
	allowed := known.SoftwareKeyAllowed() && known.SameKeyPlace(jobPlace(job.Destination, fields))
	if allowed && known.Object != "" && job.Destination != "connector.test" {
		allowed = known.SoftwareKeyAllowedFor(jobObject(job.Destination, fields))
		object, err := json.Marshal(known.Object)
		if err != nil {
			return nil, err
		}
		fields["software_key_object"] = object
	}
	if allowed {
		fields["software_key_allowed"] = json.RawMessage("true")
	}
	return json.Marshal(fields)
}

// jobObject is the object of the device that a claimed job changes: its
// "target", or for a step of an ordered rollout the one that the destination's
// settings name, else its name.
func jobObject(kind string, fields map[string]json.RawMessage) string {
	var name string
	if kind == orderedrollout.JobStep {
		var target struct {
			Name   string          `json:"target_name"`
			Config json.RawMessage `json:"config"`
		}
		_ = json.Unmarshal(fields["target"], &target)
		return cmp.Or(connector.RouteFromConfig(target.Config), target.Name)
	}
	_ = json.Unmarshal(fields["target"], &name)
	return name
}

// jobPlace is the connector and the settings that a job was made with.
func jobPlace(kind string, fields map[string]json.RawMessage) (string, json.RawMessage) {
	if kind == orderedrollout.JobStep {
		var target orderedrollout.JobTarget
		_ = json.Unmarshal(fields["target"], &target)
		return target.Connector, target.Config
	}
	var name string
	_ = json.Unmarshal(fields["connector"], &name)
	return name, fields["target_config"]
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

// previewKeyStorage reads where the key in use lives for a test that the
// control plane runs itself, keeps the reading, and says why a software key
// would not be delivered.
func (d *issuanceDispatcher) previewKeyStorage(ctx context.Context, m orchestrator.Message, p connector.DeployPayload) (string, error) {
	if !connector.KeyStorageFamily(p.Connector) || d.orch == nil || p.TargetID == "" {
		return "", nil
	}
	installed, err := d.connectorRegistry.Readback(ctx, p)
	if err != nil || installed.Key == nil {
		return "", errors.New("where the key in use lives could not be read")
	}
	if err := d.orch.RecordKeyStorage(ctx, m.TenantID, p.TargetID, "test", m.IdempotencyKey, *installed.Key); err != nil {
		return "", err
	}
	// A preview names the destination. Check the object its own settings
	// address, and never treat a name in a refusal as permission.
	p.Target = connector.PermissionObject(p.Connector, p.TargetConfig, p.Target)
	if err := d.controlPlaneDeliveryKey(ctx, &p); err != nil {
		return "", err
	}
	if connector.CheckKeyStorage(*installed.Key, p.SoftwareKeyAllowed) != nil {
		return installed.Key.Words(), nil
	}
	return "", nil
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
	target, err := d.store.GetDeploymentTarget(ctx, p.TenantID, p.TargetID)
	if err != nil && !store.IsNotFound(err) {
		return err
	}
	if err == nil && connector.KeysInHSM(target.Config) {
		return errors.New("server: " + connector.SoftwareKeyToHSMRefusal)
	}
	known, err := d.store.TargetKeyStorage(ctx, p.TenantID, p.TargetID)
	here := known.SameKeyPlace(p.Connector, p.TargetConfig)
	p.SoftwareKeyAllowed, p.SoftwareKeyObject = here && known.SoftwareKeyAllowedFor(p.Target), ""
	// NoteOtherObject uses this name only to explain the refusal. Even
	// when the queued settings are stale, name the object approved today.
	if known.SoftwareKeyAllowed() {
		p.SoftwareKeyObject = known.Object
	}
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

// readKeyStorageBeforeOrder asks the destination where the key in use lives
// before a certificate is ordered for it, so that a renewal it would refuse
// orders none. It reports true while the answer is awaited. A destination that
// was read within the hour is not asked again. Only a network relay is waited
// for: where there is none, or none takes destination tests, the delivery reads
// the key.
func (s *Server) readKeyStorageBeforeOrder(ctx context.Context, tenantID string, identity store.Identity, served string) (bool, error) {
	targetID := identityTargetID(identity)
	if s.readDestination == nil || targetID == "" {
		return false, nil
	}
	target, err := s.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if store.IsNotFound(err) || (err == nil && (!connector.KeyStorageFamily(target.Type) || custody.TargetGeneratesKeyOnAppliance(target.Type, target.Config))) {
		// A key made on the appliance is read before anything is signed.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if relayed, err := s.store.TenantHasNetworkRelay(ctx, tenantID); err != nil || !relayed {
		return false, err
	}
	known, err := s.store.TargetKeyStorage(ctx, tenantID, targetID)
	if err != nil || (known.Reading != nil && time.Since(known.ReadAt) < keyRereadEvery) {
		return false, err
	}
	asked, err := s.readDestination(ctx, tenantID, target,
		fmt.Sprintf("key-before-order:%s:%d", served, time.Now().Unix()/int64(24*time.Hour/time.Second)))
	if err != nil {
		// The delivery reads the key itself, so a test that cannot be queued
		// does not stop the renewal.
		s.logger.Warn("the key of a destination could not be read before a renewal", slog.String("tenant_id", tenantID),
			slog.String("target_id", targetID), slog.String("cause", err.Error()))
		return false, nil
	}
	if asked == nil || (known.Reading != nil && !known.ReadAt.Before(asked.CreatedAt)) {
		return false, nil
	}
	return time.Since(asked.CreatedAt) < keyReadAnswerWait, nil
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
