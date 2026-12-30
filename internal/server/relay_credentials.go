// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/hostaccounts"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/revocationhealth"
	"trstctl.com/trstctl/internal/rightsize"
	"trstctl.com/trstctl/internal/servicedependents"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/ticketintake"
)

// Just-in-time credential resolution for relay jobs (epic A3).
//
// A claimed connector job carries references; this is the control-plane side
// that turns them back into material for exactly one redeemed attempt. The
// sealed payload is opened here — never on the agent, which cannot open it and
// must never be able to — and each secret:// reference in the target config is
// resolved through the same tenant-sealed secret store the control plane's own
// delivery path uses, into locked buffers that are destroyed the moment the
// response is encoded.
//
// The names of the references are metadata (they already appear in the tenant's
// target configuration); the VALUES exist outside the seal only between
// resolution and wipe.

// relayCredentialResolver holds the custody dependencies. It is constructed in
// the agent-channel assembly from the same Deps the issuance dispatcher seals
// with, so the two sides of the seal can never use different keys.
type relayCredentialResolver struct {
	windowsLocalRotationCredentials func(context.Context, string, hostaccounts.RotationIntent, int64, int) ([]byte, []byte, error)
	dependentRotationCredential     func(context.Context, string, servicedependents.RotationStep) ([]byte, error)
	store                           *store.Store
	kek                             sealKeyWrapper
	tenantCrypto                    tenantseal.Access
	// rightSizeBindings lets a relay attempt redeem the entitlement binding's
	// token and learn its endpoint (A64); nothing of either rides the queue.
	rightSizeBindings map[string]config.ConnectorRightSizeBinding
	// pamGatewayCredential reopens a gateway session's upstream credential
	// from its lease for the session's own gateway (A254); nil when PAM is
	// not served.
	pamGatewayCredential func(ctx context.Context, tenantID string, intent accessgateway.SessionIntent) ([]byte, error)
}

// redeemedMaterial is one resolved attempt's material plus the wipe that ends
// its life outside the seal. Wipe is safe to call more than once.
type redeemedMaterial struct {
	items    []transport.RedeemedSecret
	refNames []string
	wipe     func()
}

// resolveJobCredential opens a claimed connector job's sealed payload and
// resolves every credential reference it carries. Deploys are sealed because
// they carry the issued certificate and private key. Tests are deliberately
// key-less and unsealed, so they resolve only the secret:// references in the
// target revision. Nothing is returned for destinations without an explicit
// credential contract.
func (r *relayCredentialResolver) resolveJobCredential(
	ctx context.Context,
	tenantID string,
	job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	switch job.Destination {
	case hostaccounts.RotationDestination, hostaccounts.RestoreDestination:
		return r.resolveWindowsLocalRotation(ctx, tenantID, job)
	case servicedependents.RotationDestination:
		return r.resolveServiceDependentRotation(ctx, tenantID, job)
	case agentJobKindEndpointRenew:
		return r.resolveHostRenewalReferences(ctx, tenantID, job)
	case orderedrollout.JobStep:
		var step orderedrollout.StepPayload
		if err := json.Unmarshal(job.Payload, &step); err != nil {
			return redeemedMaterial{}, err
		}
		// Also when it was switched off after the job went out.
		if current, err := r.store.GetDeploymentTarget(ctx, tenantID, step.Target.TargetID); err != nil || !current.Enabled {
			return redeemedMaterial{}, errors.New("the destination of this step is switched off or gone")
		}
		return r.resolveTargetReferenceNames(ctx, tenantID, step.Target.TargetID, step.Target.TargetRevision,
			step.Target.Connector, step.Target.Config, step.Target.CredentialRefs)
	case "connector.rollback":
		var intent RelayRollbackIntent
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			return redeemedMaterial{}, err
		}
		if connector.CanRollbackOnHost(intent.Connector) {
			return r.resolveHostRollbackReferences(ctx, tenantID, job, intent)
		}
		// An appliance or cloud-store re-bind carries no certificate or key
		// and is never sealed; like a takedown (A43) it redeems only the
		// management credential the reviewed target configuration names.
		// Falling through to the sealed-deploy opener below refused every
		// relay re-bind before it could contact the target.
		return r.resolveTargetReferenceNames(ctx, tenantID, intent.TargetID, intent.TargetRevision,
			intent.Connector, intent.TargetConfig, collectSecretRefs(intent.TargetConfig))
	case inspectiondiscovery.Destination:
		command, err := inspectiondiscovery.DecodeCommand(job.Payload)
		if err != nil {
			return redeemedMaterial{}, err
		}
		return r.resolveSourceReferenceNames(ctx, tenantID, command.SourceID, []string{command.APIKeyRef})
	case sshcollection.Destination:
		command, err := sshcollection.DecodeCommand(job.Payload)
		if err != nil {
			return redeemedMaterial{}, err
		}
		return r.resolveSourceReferenceNames(ctx, tenantID, command.SourceID, command.CredentialRefs())
	case relay.KindADCSForestRead:
		// A source edit between the lease check and key lookup must not
		// send the bind credential to the previous directory. Recheck
		// here before opening it and again at the atomic handoff.
		var intent relay.ADCSForestReadIntent
		if json.Unmarshal(job.Payload, &intent) != nil || relay.ValidateADCSForestIntent(intent) != nil ||
			intent.RequiredAgentID != job.RequiredAgentID || intent.SourceID == "" || r == nil || r.store == nil {
			return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
		}
		source, err := r.store.GetDiscoverySource(ctx, tenantID, intent.SourceID)
		if store.IsNotFound(err) || err == nil && (source.Kind != "adcs" || !intent.MatchesSource(source.Config)) {
			return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
		}
		if err != nil {
			return redeemedMaterial{}, err
		}
		refs := []string{intent.PasswordRef}
		if intent.TLSCARef != "" && intent.TLSCARef != intent.PasswordRef {
			refs = append(refs, intent.TLSCARef)
		}
		return r.resolveSourceReferenceNames(ctx, tenantID, intent.SourceID, refs)
	case "adcs.inventory", "adcs.inventory.enrollment_groups", "adcs.inventory.endpoint_probe":
		// F1: an AD CS inventory redeems a directory bind credential. Its
		// payload is not a sealed connector deploy, so it resolves the
		// secret:// references named in the job payload, under the source's
		// configurer (C0376).
		var intent struct {
			SourceID string `json:"source_id"`
		}
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			return redeemedMaterial{}, err
		}
		return r.resolveSourceReferenceNames(ctx, tenantID, intent.SourceID, collectSecretRefs(job.Payload))
	case revocationhealth.JobKind:
		// A107: a batch of LDAP distribution points redeems the bind
		// credential its AD CS binding names; an HTTP batch names no
		// reference and its relay never asks. An LDAP batch redeems under
		// the AD CS source's configurer, like the inventory jobs (C0376).
		var intent struct {
			LDAPBinding *struct {
				SourceID string `json:"source_id"`
			} `json:"ldap_binding"`
		}
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			return redeemedMaterial{}, err
		}
		if intent.LDAPBinding == nil {
			return r.resolveJobReferences(ctx, tenantID, job)
		}
		return r.resolveSourceReferenceNames(ctx, tenantID, intent.LDAPBinding.SourceID, collectSecretRefs(job.Payload))
	case "cmdb.sync":
		// I2: a CMDB read redeems the ServiceNow token the schedule names as a
		// secret:// reference — same custody as the AD CS bind above: resolved
		// per attempt, never carried on the queue. C0369: only that one token
		// reference is opened, never a secret:// text in another field.
		return r.resolveSingleTokenReference(ctx, tenantID, job)
	case relay.KindAccessGatewayADDesktopSession, relay.KindAccessGatewayDesktopSession, relay.KindAccessGatewaySession, relay.KindAccessGatewayRulesSession, relay.KindAccessGatewaySSHRulesSession, relay.KindAccessGatewayMySQLRulesSession, relay.KindAccessGatewayRedisRulesSession, relay.KindAccessGatewayMongoRulesSession, relay.KindAccessGatewayClickHouseRulesSession, relay.KindAccessGatewayNetDeviceSession, relay.KindAccessGatewayNetDeviceRulesSession, relay.KindAccessGatewayWebSession:
		return r.resolveGatewaySession(ctx, tenantID, job)
	case "mdm.sync", relay.KindMDMCheckIn:
		// I5: identical custody for the MDM token; N9's check-in redeems the
		// same schedule's token for its one call.
		return r.resolveMDMTokenReference(ctx, tenantID, job)
	case "ticket.status":
		return r.resolveTicketStatusReferences(ctx, tenantID, job)
	case relay.KindTicketNote:
		return r.resolveTicketNoteReferences(ctx, tenantID, job)
	case "ticket.sync":
		return r.resolveTicketSyncReferences(ctx, tenantID, job)
	case orchestrator.DestinationConnectorRightSize:
		// A64: the binding's bearer token and endpoint for one relay attempt.
		// The queued operation names only the tenant's connector; the binding
		// (operator config) names the endpoint and the same-tenant secret.
		return r.resolveRightSizeBinding(ctx, tenantID, job)
	case "connector.takedown", connector.ApplianceHSMRemoveKind:
		// A43: an appliance object removal redeems the same management
		// credential a deploy would, resolved from the reviewed target
		// configuration carried in the job; no certificate or key is sealed.
		var intent orchestrator.ConnectorTakedownRequest
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			return redeemedMaterial{}, err
		}
		return r.resolveTargetReferenceNames(ctx, tenantID, intent.TargetID, intent.TargetRevision,
			intent.Connector, intent.TargetConfig, collectSecretRefs(intent.TargetConfig))
	case "connector.test":
		// D5: a target test has no certificate or private key to seal. It still
		// has to prove the appliance/keystore credential a deploy would use, so
		// resolve only the secret references in its exact target revision.
		var intent connector.DeployPayload
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			return redeemedMaterial{}, err
		}
		return r.resolveTargetReferenceNames(ctx, tenantID, intent.TargetID, intent.TargetRevision,
			intent.Connector, intent.TargetConfig, collectSecretRefs(intent.TargetConfig))
	case "connector.deploy":
	default:
		return redeemedMaterial{}, fmt.Errorf("job kind %q carries no redeemable credential", job.Destination)
	}
	if r == nil || r.store == nil {
		return redeemedMaterial{}, errors.New("relay credential resolution is not configured")
	}

	payload, err := r.openSealedDeploy(ctx, tenantID, job)
	if err != nil {
		return redeemedMaterial{}, err
	}
	// The opened payload's key bytes are wiped on EVERY exit path below; on
	// success their ownership passes to the returned material's wipe.

	lease := &connectorCredentialLease{store: r.store, kek: r.kek, crypto: r.tenantCrypto, tenantID: tenantID,
		targetID: payload.TargetID, targetRevision: payload.TargetRevision, targetConfig: payload.TargetConfig, connectorName: payload.Connector}
	wipeAll := func() {
		wipeConnectorDeployPayload(&payload)
		lease.Close()
	}

	var items []transport.RedeemedSecret
	var refNames []string
	if len(payload.CertPEM) > 0 {
		items = append(items, transport.RedeemedSecret{Name: "credential.cert_pem", Value: secret.JSONBytes(payload.CertPEM)})
		refNames = append(refNames, "credential.cert_pem")
	}
	if len(payload.KeyPEM) > 0 {
		items = append(items, transport.RedeemedSecret{Name: "credential.key_pem", Value: secret.JSONBytes(payload.KeyPEM)})
		refNames = append(refNames, "credential.key_pem")
	}
	for _, ref := range collectSecretRefs(payload.TargetConfig) {
		value, leaseErr := lease.require(ctx, ref)
		if leaseErr != nil {
			wipeAll()
			return redeemedMaterial{}, fmt.Errorf("resolve credential reference: %w", leaseErr)
		}
		items = append(items, transport.RedeemedSecret{Name: ref, Value: secret.JSONBytes(value)})
		refNames = append(refNames, ref)
	}
	return redeemedMaterial{items: items, refNames: refNames, wipe: wipeAll}, nil
}

// resolveRightSizeBinding redeems the right-size binding behind a queued
// operation: its token (a same-tenant secret reference) plus, as non-secret
// items the relay needs and the queue never carries, the endpoint and tenant.
func (r *relayCredentialResolver) resolveRightSizeBinding(ctx context.Context, tenantID string, job store.AgentJobForRedemption) (redeemedMaterial, error) {
	var intent relay.RightSizeIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil || strings.TrimSpace(intent.Connector) == "" {
		return redeemedMaterial{}, errors.New("right-size job payload names no connector")
	}
	if err := rightsize.ValidateFindingTarget(intent.InventoryID, intent.Target, intent.ScopeDelta); err != nil {
		return redeemedMaterial{}, fmt.Errorf("right-size job is not bound to its finding: %w", err)
	}
	if r == nil || r.store == nil {
		return redeemedMaterial{}, errors.New("credential reference resolver is not configured")
	}
	binding, ok := r.rightSizeBindings[rightSizeBindingKey(tenantID, strings.TrimSpace(intent.Connector))]
	if !ok || !binding.ExecutesOnRelay() {
		return redeemedMaterial{}, errors.New("right-size binding is not configured for a network relay in this tenant")
	}
	lease := &connectorCredentialLease{store: r.store, kek: r.kek, crypto: r.tenantCrypto, tenantID: tenantID}
	reference, err := credref.Parse(binding.TokenRef)
	if err != nil {
		lease.Close()
		return redeemedMaterial{}, err
	}
	token, err := lease.openReference(ctx, reference)
	if err != nil {
		lease.Close()
		return redeemedMaterial{}, fmt.Errorf("resolve right-size credential reference: %w", err)
	}
	items := []transport.RedeemedSecret{
		{Name: relay.RightSizeTokenRef, Value: secret.JSONBytes(token)},
		{Name: relay.RightSizeEndpointRef, Value: secret.JSONBytes([]byte(binding.Endpoint))},
		{Name: "right_size.tenant_id", Value: secret.JSONBytes([]byte(tenantID))},
	}
	return redeemedMaterial{items: items, refNames: []string{binding.TokenRef, relay.RightSizeEndpointRef}, wipe: lease.Close}, nil
}

// resolveJobReferences resolves the secret:// references a non-connector job
// names, without opening a sealed connector container — there is none. It is
// the same tenant-sealed secret-store read the connector path uses, so a
// reference behaves identically whichever kind of job named it.
func (r *relayCredentialResolver) resolveJobReferences(
	ctx context.Context,
	tenantID string,
	job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	return r.resolveReferenceNames(ctx, tenantID, collectSecretRefs(job.Payload))
}

// errRelayJobReferenceShape reports a relay job whose payload names a secret
// reference other than its one token_ref.
var errRelayJobReferenceShape = errors.New("relay job payload must name exactly its token_ref as a stored secret reference")

// resolveSingleTokenReference opens the one token_ref a CMDB or MDM relay job
// carries. A free-text field such as a CMDB query that happens to read as a
// stored secret reference must never be opened for the relay (C0369), so the
// job is refused unless the payload's references are exactly its token_ref.
func (r *relayCredentialResolver) resolveSingleTokenReference(
	ctx context.Context,
	tenantID string,
	job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	refs, err := singleTokenReference(job.Payload)
	if err != nil {
		return redeemedMaterial{}, err
	}
	return r.resolveReferenceNames(ctx, tenantID, refs)
}

// resolveSourceReferenceNames opens the credentials a discovery source's job
// names for one relay attempt (C0376). Each reference must still be in the
// source's saved configuration, and the member who saved it must still be able
// to read the secret. A source with no recorded configurer redeems nothing.
func (r *relayCredentialResolver) resolveSourceReferenceNames(
	ctx context.Context, tenantID, sourceID string, refs []string,
) (redeemedMaterial, error) {
	if len(refs) == 0 {
		return r.resolveReferenceNames(ctx, tenantID, refs)
	}
	if r == nil || r.store == nil || strings.TrimSpace(sourceID) == "" {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	configuredBy, config, err := r.store.DiscoverySourceReferenceAuthority(ctx, tenantID, sourceID)
	if store.IsNotFound(err) || (err == nil && configuredBy == "") {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	if err != nil {
		return redeemedMaterial{}, err
	}
	saved := map[string]bool{}
	for _, ref := range collectSecretRefs(config) {
		saved[ref] = true
	}
	authority := integrationCredentialResolver{store: r.store}
	for _, ref := range refs {
		if !saved[ref] {
			return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
		}
		if err := authority.requireCurrentSecretReferenceRead(ctx, tenantID, ref, configuredBy); err != nil {
			return redeemedMaterial{}, err
		}
	}
	return r.resolveReferenceNames(ctx, tenantID, refs)
}

// resolveMDMTokenReference opens an MDM schedule's token for one relay attempt
// (C0376). The queued job must still name the schedule as it stands — enabled,
// same endpoint, token reference and relay — and the member who saved it must
// still be able to read the secret. A schedule with no recorded configurer
// redeems nothing.
func (r *relayCredentialResolver) resolveMDMTokenReference(
	ctx context.Context,
	tenantID string,
	job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	refs, err := singleTokenReference(job.Payload)
	if err != nil {
		return redeemedMaterial{}, err
	}
	var intent struct {
		MDM             string `json:"mdm"`
		BaseURL         string `json:"base_url"`
		TokenRef        string `json:"token_ref"`
		RequiredAgentID string `json:"required_agent_id"`
	}
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		return redeemedMaterial{}, fmt.Errorf("%w: %v", errRelayJobReferenceShape, err)
	}
	if r == nil || r.store == nil {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	schedule, found, err := r.store.GetMDMPollSchedule(ctx, tenantID, intent.MDM)
	if err != nil {
		return redeemedMaterial{}, err
	}
	if !found || !schedule.Enabled || schedule.ConfiguredBy == "" || schedule.BaseURL != intent.BaseURL ||
		schedule.TokenRef != refs[0] || schedule.RequiredAgentID != intent.RequiredAgentID {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	authority := integrationCredentialResolver{store: r.store}
	if err := authority.requireCurrentSecretReferenceRead(ctx, tenantID, refs[0], schedule.ConfiguredBy); err != nil {
		return redeemedMaterial{}, err
	}
	return r.resolveReferenceNames(ctx, tenantID, refs)
}

func singleTokenReference(payload json.RawMessage) ([]string, error) {
	var intent struct {
		TokenRef string `json:"token_ref"`
	}
	if err := json.Unmarshal(payload, &intent); err != nil {
		return nil, fmt.Errorf("%w: %v", errRelayJobReferenceShape, err)
	}
	refs := collectSecretRefs(payload)
	if intent.TokenRef == "" || len(refs) != 1 || refs[0] != strings.TrimSpace(intent.TokenRef) {
		return nil, errRelayJobReferenceShape
	}
	return refs, nil
}

// A queued ticket page must still name the exact active intake revision. The
// actor is read from that event-derived schedule rather than trusted from the
// agent job, and every attempt checks the actor before opening its token.
func (r *relayCredentialResolver) resolveTicketSyncReferences(
	ctx context.Context, tenantID string, job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	var intent ticketintake.SyncIntent
	if err := decodeStrictJSON(job.Payload, &intent); err != nil {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	schedule, err := r.ticketScheduleForRedemption(ctx, tenantID, intent.System, intent.Schedule,
		intent.ConfigRevision, intent.InstanceURL, intent.TokenRef, intent.SNTable)
	if err != nil {
		return redeemedMaterial{}, err
	}
	want := ticketSyncIntent(schedule)
	want.SweepID, want.Cursor, want.ReadCount, want.ExpectedCount =
		intent.SweepID, intent.Cursor, intent.ReadCount, intent.ExpectedCount
	refs := collectSecretRefs(job.Payload)
	if !reflect.DeepEqual(want, intent) || len(refs) != 1 || refs[0] != intent.TokenRef {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	return r.resolveReferenceNames(ctx, tenantID, refs)
}

func (r *relayCredentialResolver) resolveTicketStatusReferences(
	ctx context.Context, tenantID string, job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	var intent ticketintake.StatusIntent
	if decodeStrictJSON(job.Payload, &intent) != nil || !ticketintake.StatusTables[intent.SNTable] {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	if _, err := r.ticketScheduleForRedemption(ctx, tenantID, ticketintake.SystemServiceNow, intent.Schedule,
		intent.ConfigRevision, intent.InstanceURL, intent.TokenRef, intent.SNTable); err != nil {
		return redeemedMaterial{}, err
	}
	return r.resolveOnlyTicketToken(ctx, tenantID, job.Payload, intent.TokenRef)
}

func (r *relayCredentialResolver) resolveTicketNoteReferences(
	ctx context.Context, tenantID string, job store.AgentJobForRedemption,
) (redeemedMaterial, error) {
	var intent ticketintake.NoteIntent
	if decodeStrictJSON(job.Payload, &intent) != nil || ticketintake.ValidateNoteIntent(intent) != nil {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	if _, err := r.ticketScheduleForRedemption(ctx, tenantID, ticketintake.SystemServiceNow, intent.Schedule,
		intent.ConfigRevision, intent.InstanceURL, intent.TokenRef, intent.SNTable); err != nil {
		return redeemedMaterial{}, err
	}
	return r.resolveOnlyTicketToken(ctx, tenantID, job.Payload, intent.TokenRef)
}

func (r *relayCredentialResolver) ticketScheduleForRedemption(
	ctx context.Context, tenantID, system, name, revision, endpoint, tokenRef, table string,
) (store.TicketIntakeSchedule, error) {
	if r == nil || r.store == nil || revision == "" {
		return store.TicketIntakeSchedule{}, credref.ErrReadAuthorityRevoked
	}
	schedule, found, err := r.store.GetTicketIntakeSchedule(ctx, tenantID, system, name)
	if err != nil {
		return store.TicketIntakeSchedule{}, err
	}
	if !found || !schedule.Enabled || schedule.ConfiguredBy == "" || schedule.ConfigRevision != revision ||
		schedule.InstanceURL != endpoint || schedule.TokenRef != tokenRef || schedule.SNTable != table {
		return store.TicketIntakeSchedule{}, credref.ErrReadAuthorityRevoked
	}
	authority := integrationCredentialResolver{store: r.store}
	if err := authority.requireCurrentSecretReferenceRead(ctx, tenantID, tokenRef, schedule.ConfiguredBy); err != nil {
		return store.TicketIntakeSchedule{}, err
	}
	return schedule, nil
}

func (r *relayCredentialResolver) resolveOnlyTicketToken(
	ctx context.Context, tenantID string, payload []byte, tokenRef string,
) (redeemedMaterial, error) {
	refs := collectSecretRefs(payload)
	if len(refs) != 1 || refs[0] != tokenRef {
		return redeemedMaterial{}, credref.ErrReadAuthorityRevoked
	}
	return r.resolveReferenceNames(ctx, tenantID, refs)
}

func (r *relayCredentialResolver) resolveReferenceNames(ctx context.Context, tenantID string, refs []string) (redeemedMaterial, error) {
	if len(refs) == 0 {
		return redeemedMaterial{}, errors.New("job names no credential references to redeem")
	}
	references := make([]credref.Stored, len(refs))
	for i, ref := range refs {
		parsed, err := credref.Parse(ref)
		if err != nil {
			return redeemedMaterial{}, err
		}
		references[i] = parsed
	}
	if r == nil || r.store == nil {
		return redeemedMaterial{}, errors.New("credential reference resolver is not configured")
	}
	lease := &connectorCredentialLease{store: r.store, kek: r.kek, crypto: r.tenantCrypto, tenantID: tenantID}
	var items []transport.RedeemedSecret
	var refNames []string
	for i, ref := range refs {
		value, err := lease.openReference(ctx, references[i])
		if err != nil {
			lease.Close()
			return redeemedMaterial{}, fmt.Errorf("resolve credential reference: %w", err)
		}
		items = append(items, transport.RedeemedSecret{Name: ref, Value: secret.JSONBytes(value)})
		refNames = append(refNames, ref)
	}
	return redeemedMaterial{items: items, refNames: refNames, wipe: lease.Close}, nil
}

func (r *relayCredentialResolver) resolveTargetReferenceNames(ctx context.Context, tenantID, targetID, revisionID, connectorName string,
	targetConfig json.RawMessage, refs []string) (redeemedMaterial, error) {
	if len(refs) == 0 || r == nil || r.store == nil {
		return redeemedMaterial{}, errors.New("connector target names no resolvable credential reference")
	}
	lease := &connectorCredentialLease{store: r.store, kek: r.kek, crypto: r.tenantCrypto, tenantID: tenantID,
		targetID: targetID, targetRevision: revisionID, targetConfig: targetConfig, connectorName: connectorName}
	items := make([]transport.RedeemedSecret, 0, len(refs))
	for _, ref := range refs {
		value, err := lease.require(ctx, ref)
		if err != nil {
			lease.Close()
			return redeemedMaterial{}, fmt.Errorf("resolve target credential reference: %w", err)
		}
		items = append(items, transport.RedeemedSecret{Name: ref, Value: secret.JSONBytes(value)})
	}
	return redeemedMaterial{items: items, refNames: append([]string(nil), refs...), wipe: lease.Close}, nil
}

// A host creates its own subject key but may still need a keystore password.
// Only the reviewed target revision can name that management credential. An
// arbitrary string elsewhere in the job is never authority to read a secret.
func (r *relayCredentialResolver) resolveHostRenewalReferences(ctx context.Context, tenantID string, job store.AgentJobForRedemption) (redeemedMaterial, error) {
	if r == nil || r.store == nil {
		return redeemedMaterial{}, errors.New("host credential resolver is not configured")
	}
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil || intent.TargetID == "" || intent.Revision == "" {
		return redeemedMaterial{}, errors.New("host management credentials require a reviewed target revision")
	}
	// A122: where the appliance makes the key, the renewal is carried out by the
	// relay the destination pins, which needs the appliance's login.
	appliance := custody.TargetGeneratesKeyOnAppliance(intent.Connector, intent.TargetConfig)
	vantage, known := connector.ShippedTargetVantage(intent.Connector)
	if !known || (!appliance && vantage != connector.VantageHostAgent) || job.RequiredAgentID == "" {
		return redeemedMaterial{}, errors.New("management credential job has no exact host target")
	}
	target, err := r.store.GetDeploymentTargetRevision(ctx, tenantID, intent.TargetID, intent.Revision)
	if err != nil {
		return redeemedMaterial{}, fmt.Errorf("load reviewed host target: %w", err)
	}
	var savedConfig, jobConfig any
	if json.Unmarshal(target.Config, &savedConfig) != nil || json.Unmarshal(intent.TargetConfig, &jobConfig) != nil ||
		!reflect.DeepEqual(savedConfig, jobConfig) || target.Type != intent.Connector || !target.Enabled {
		return redeemedMaterial{}, errors.New("host management credential target does not match its reviewed revision")
	}
	assigned, err := connector.TargetHostAgentID(target.Config)
	if err != nil || assigned != job.RequiredAgentID || (!appliance && !targetExecutorIsAgent(target.Config)) {
		return redeemedMaterial{}, errors.New("host management credential assignment differs from its reviewed revision")
	}
	current, err := r.store.GetDeploymentTarget(ctx, tenantID, intent.TargetID)
	if err != nil || !current.Enabled {
		return redeemedMaterial{}, errors.New("host management credential target is unavailable or disabled")
	}
	currentAgent, err := connector.TargetHostAgentID(current.Config)
	if err != nil || currentAgent != assigned || current.Type != target.Type || (!appliance && !targetExecutorIsAgent(current.Config)) {
		return redeemedMaterial{}, errors.New("host management credential target was reassigned")
	}
	refs := collectSecretRefs(target.Config)
	if len(intent.CredentialRefs) > 0 && !slices.Equal(intent.CredentialRefs, refs) {
		return redeemedMaterial{}, errors.New("host management credential names differ from their target revision")
	}
	return r.resolveTargetReferenceNames(ctx, tenantID, target.ID, target.RevisionID, target.Type, target.Config, refs)
}

// Rollback commands retain their reviewed target config. Require the current
// target to still match it before releasing management material; changing the
// local restore destination or its credential needs a newly reviewed command.
func (r *relayCredentialResolver) resolveHostRollbackReferences(ctx context.Context, tenantID string, job store.AgentJobForRedemption, intent RelayRollbackIntent) (redeemedMaterial, error) {
	if r == nil || r.store == nil || intent.TargetID == "" || job.RequiredAgentID == "" {
		return redeemedMaterial{}, errors.New("host rollback requires an exact saved target")
	}
	target, err := r.store.GetDeploymentTarget(ctx, tenantID, intent.TargetID)
	if err != nil || !target.Enabled || target.Type != intent.Connector || !targetExecutorIsAgent(target.Config) {
		return redeemedMaterial{}, errors.New("host rollback target is unavailable")
	}
	assigned, err := connector.TargetHostAgentID(target.Config)
	if err != nil || assigned != job.RequiredAgentID {
		return redeemedMaterial{}, errors.New("host rollback target was reassigned")
	}
	var saved, queued map[string]any
	if json.Unmarshal(target.Config, &saved) != nil || json.Unmarshal(intent.TargetConfig, &queued) != nil || saved == nil || queued == nil {
		return redeemedMaterial{}, errors.New("host rollback target configuration is invalid")
	}
	// The orchestrator omits this control-plane flag from the restore command.
	delete(saved, "auto_rollback_on_verify_failure")
	delete(queued, "auto_rollback_on_verify_failure")
	if !reflect.DeepEqual(saved, queued) {
		return redeemedMaterial{}, errors.New("host rollback configuration changed after review")
	}
	return r.resolveTargetReferenceNames(ctx, tenantID, target.ID, target.RevisionID, target.Type, target.Config,
		collectSecretRefs(target.Config))
}

// openSealedDeploy opens the sealed container the dispatcher wrote at enqueue,
// binding the same AAD — tenant, destination, idempotency key, identity,
// fingerprint — so a row moved between tenants or destinations does not open.
func (r *relayCredentialResolver) openSealedDeploy(
	ctx context.Context,
	tenantID string,
	job store.AgentJobForRedemption,
) (connector.DeployPayload, error) {
	var wrapped sealedConnectorDeployPayload
	if err := json.Unmarshal(job.Payload, &wrapped); err != nil || wrapped.Format != connectorDeploySealedFormat {
		// An unsealed connector payload carries no key material by construction
		// (sealConnectorDeployBytes passes key-less payloads through), so there
		// is nothing to redeem — refuse rather than hand back an empty grant.
		return connector.DeployPayload{}, errors.New("job payload is not a sealed credential container")
	}
	if wrapped.Version != connectorDeploySealedVersion || len(wrapped.Sealed) == 0 {
		return connector.DeployPayload{}, errors.New("unsupported sealed connector deploy payload")
	}
	if r.kek == nil {
		return connector.DeployPayload{}, errors.New("sealed connector payload requires a credential KEK")
	}
	identityID := strings.TrimSpace(wrapped.IdentityID)
	fingerprint := strings.TrimSpace(wrapped.Fingerprint)
	plaintext, err := openTenantValue(ctx, r.tenantCrypto, r.kek, tenantID, wrapped.Sealed,
		connectorDeployAAD(tenantID, job.Destination, job.IdempotencyKey, identityID, fingerprint))
	if err != nil {
		return connector.DeployPayload{}, fmt.Errorf("open sealed connector deploy payload: %w", err)
	}
	defer secret.Wipe(plaintext)
	var p connector.DeployPayload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return connector.DeployPayload{}, fmt.Errorf("decode sealed connector deploy payload: %w", err)
	}
	if strings.TrimSpace(p.IdentityID) != identityID || strings.TrimSpace(p.Fingerprint) != fingerprint {
		wipeConnectorDeployPayload(&p)
		return connector.DeployPayload{}, errors.New("sealed connector deploy payload metadata mismatch")
	}
	// The routing fields the agent was told about must match what the seal
	// actually holds. They are outside the AAD (see sealedConnectorDeployPayload),
	// so this is where tampering is caught — before any credential moves. Rows
	// sealed before those fields existed carry them empty and skip the check.
	if publicConnector := strings.TrimSpace(wrapped.Connector); publicConnector != "" && publicConnector != strings.TrimSpace(p.Connector) {
		wipeConnectorDeployPayload(&p)
		return connector.DeployPayload{}, errors.New("sealed connector deploy payload routing mismatch")
	}
	if publicTarget := strings.TrimSpace(wrapped.Target); publicTarget != "" && publicTarget != strings.TrimSpace(p.Target) {
		wipeConnectorDeployPayload(&p)
		return connector.DeployPayload{}, errors.New("sealed connector deploy payload routing mismatch")
	}
	return p, nil
}

// collectSecretRefs walks a target config and returns every secret:// reference
// in it, deduplicated and ordered. Walking the JSON rather than the per-connector
// typed schema means a connector added later cannot silently carry a reference
// this misses: any string value that IS a reference is resolved, whatever field
// it sits in.
func collectSecretRefs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			if credref.IsStored(t) {
				seen[strings.TrimSpace(t)] = true
			}
		case map[string]any:
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(decoded)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for ref := range seen {
		out = append(out, ref)
	}
	sort.Strings(out)
	return out
}

// RelayDeployIntent is what a relay actually receives when it claims a connector
// job (epic A3): enough to know what to deploy and where, and the NAMES of the
// credentials it may redeem — never the credentials, and never the sealed
// container holding them.
//
// The agent cannot open the seal, so shipping it would be pointless; worse, it
// would leave a copy of the tenant's credential ciphertext sitting on a host in
// the estate, waiting for a future key compromise to make it readable. The
// reference names are already visible to the tenant in its own target config.
type RelayDeployIntent struct {
	// NeedsApplianceHSM marks a job that only an agent with the code for keys
	// in an HSM may claim. ApplianceHSM is added when the job is claimed.
	NeedsApplianceHSM bool               `json:"needs_appliance_hsm,omitempty"`
	ApplianceHSM      *connector.HSMPlan `json:"appliance_hsm,omitempty"`

	Connector    string          `json:"connector"`
	Target       string          `json:"target"`
	TargetID     string          `json:"target_id,omitempty"`
	Revision     string          `json:"target_revision,omitempty"`
	IdentityID   string          `json:"identity_id,omitempty"`
	Fingerprint  string          `json:"fingerprint,omitempty"`
	TargetConfig json.RawMessage `json:"target_config,omitempty"`
	// CredentialRefs names what RedeemJobCredential will return for this
	// attempt, so an agent can refuse work it has no executor for before
	// redeeming anything.
	CredentialRefs []string `json:"credential_refs,omitempty"`
	// VerifyAddress and VerifyServerName carry the listener the agent should
	// handshake after deploying (epic D2).
	//
	// These were missing until now, which made D2's local post-deploy
	// verification unreachable in production: the agent read the field, the
	// field was never populated, and every deploy therefore reported "executed"
	// rather than verified. The capability shipped and never ran — the same
	// defect class D2 exists to remove, one layer up.
	//
	// The value is operator configuration on the deployment target, because it
	// cannot be derived: TargetConfig.Endpoint is an appliance's MANAGEMENT
	// API, and Target is a connector routing string. An absent address still
	// means no verification and no claim of one.
	VerifyAddress    string `json:"verify_address,omitempty"`
	VerifyServerName string `json:"verify_server_name,omitempty"`
	// SubjectCommonName, SubjectDNSNames and SubjectIPAddresses are the binding
	// a host-generated renewal may certify (epic B2, A35). Populated for
	// endpoint.renew only. Email and URI identifiers have no field on purpose:
	// a host listener binding cannot express them, so it never authorizes them.
	//
	// They are the AUTHORIZATION for SignJobCSR, not a hint to the agent: the
	// control plane re-reads them from this payload when the CSR comes back up
	// and refuses any name outside the set. An agent may generate whatever key
	// it likes; it may not choose what that key gets to be called.
	// HeldKey is what the host has to prove about the certificate it reported
	// before SignJobCSR signs a new one for it (internal/heldkey).
	HeldKey *transport.HeldKeyDemand `json:"held_key,omitempty"`
	// SubjectKeyAlgorithm pins the reviewed subject choice, independently of
	// allowed profile algorithms. The signer refuses a different algorithm.
	SubjectKeyAlgorithm string `json:"subject_key_algorithm,omitempty"`
	// KeyCustody "tpm" is the profile's requirement that the agent create
	// this renewal's key in the host's TPM and attest it (TPM-O1). SignJobCSR
	// re-reads it from this payload: a job queued with it signs no CSR without
	// a verified attestation, whatever the agent sends.
	KeyCustody        string   `json:"key_custody,omitempty"`
	SubjectCommonName string   `json:"subject_common_name,omitempty"`
	SubjectDNSNames   []string `json:"subject_dns_names,omitempty"`
	// A reviewed import promises service on every DNS name in the certificate.
	RequireCompleteDNSSubject       bool     `json:"require_complete_dns_subject,omitempty"`
	SubjectIPAddresses              []string `json:"subject_ip_addresses,omitempty"`
	SubjectEmailAddresses           []string `json:"subject_email_addresses,omitempty"`
	SubjectURIs                     []string `json:"subject_uris,omitempty"`
	PQCRunID                        string   `json:"pqc_run_id,omitempty"`
	PQCAssetID                      string   `json:"pqc_asset_id,omitempty"`
	PQCPredecessorFingerprint       string   `json:"pqc_predecessor_fingerprint,omitempty"`
	ReprotectJobID                  string   `json:"reprotect_job_id,omitempty"`
	ReprotectPredecessorFingerprint string   `json:"reprotect_predecessor_fingerprint,omitempty"`
	ReprotectPredecessorSPKISHA256  string   `json:"reprotect_predecessor_spki_sha256,omitempty"`
	ReprotectTTLSeconds             int64    `json:"reprotect_ttl_seconds,omitempty"`
	// PredecessorCertificateID is the certificate this renewal replaces (B2).
	//
	// It travels in the payload because the control plane must know it when the
	// agent's CSR arrives, and by then the renewal that chose it is long over.
	// Without it the issued certificate is recorded with no ReplacesID, the
	// predecessor is never marked superseded, and the identity reads as having
	// two active certificates — so expiry alerts, fleet counts and the D3
	// three-state view all describe an estate that does not exist.
	//
	// Empty on a first issuance, which genuinely replaces nothing.
	PredecessorCertificateID string `json:"predecessor_certificate_id,omitempty"`
	// NamesApproved says that a second person approved the command that queued this
	// renewal and read every name of the certificate that it replaces.
	NamesApproved bool `json:"names_approved,omitempty"`
	// ReviewedRenewalOwners binds the application and responder at review time.
	ReviewedRenewalOwners string `json:"reviewed_renewal_owners,omitempty"`
	// EndedJobIDs names host renewal jobs for this target that have ended (A36
	// heal): completed, failed or cancelled, all older than any job still
	// pending. Its agent may wipe a key one of those jobs left unsigned; a key
	// any open job holds is never touched. They are the job IDs agents see
	// (M0067), which carry no order, so the jobs are listed, newest first.
	EndedJobIDs []int64 `json:"ended_job_ids,omitempty"`
	// RetiredJobIDs names ended host renewal jobs for this target whose identity
	// left service (revoked or retired). Its agent may wipe a record one of them
	// left even when the certificate was signed: nothing may install it.
	RetiredJobIDs []int64 `json:"retired_job_ids,omitempty"`
	// RotationRunID binds a renewal result to the server-created run. It is
	// absent on first issuance and on jobs queued before result-bound runs.
	RotationRunID          string `json:"rotation_run_id,omitempty"`
	IssuingAuthoritySource string `json:"issuing_authority_source,omitempty"`
	IssuingAuthorityID     string `json:"issuing_authority_id,omitempty"`
	MigrationRunID         string `json:"migration_run_id,omitempty"`
	MigrationWaveID        string `json:"migration_wave_id,omitempty"`
	RequiredAgentID        string `json:"required_agent_id,omitempty"`
	// Issuance is present on an approval-gated first issuance. The agent does
	// not interpret it; the control plane re-reads this original job payload
	// when the CSR returns and enforces the exact reviewed profile revision/TTL.
	Issuance *store.OperationApprovalIssuanceBinding `json:"issuance,omitempty"`
	// Rollout marks the renewal job of the key home of an ordered rollout.
	Rollout *orderedrollout.RenewBlock `json:"rollout,omitempty"`
}

// verifyAddressKey and verifyServerNameKey are the deployment-target config
// keys an operator sets to enable post-deploy verification (epic D2).
const (
	verifyAddressKey    = "verify_address"
	verifyServerNameKey = "verify_server_name"
)

// verifyTargetFromConfig reads the listener address an operator configured.
//
// Absent yields empty, which disables verification for that target rather than
// guessing. A guessed address produces confident, wrong verification records —
// the one outcome worse than no verification at all.
func verifyTargetFromConfig(raw json.RawMessage) (address, serverName string) {
	if len(raw) == 0 {
		return "", ""
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "", ""
	}
	if v, ok := fields[verifyAddressKey].(string); ok {
		address = strings.TrimSpace(v)
	}
	if v, ok := fields[verifyServerNameKey].(string); ok {
		serverName = strings.TrimSpace(v)
	}
	return address, serverName
}

// relayDeployIntentFromSealed reads the PUBLIC envelope of a sealed connector
// payload and builds the agent's intent. It never opens the seal: everything
// here comes from the unsealed wrapper the dispatcher wrote alongside it, which
// is why this can run on the claim path with no custody dependency at all.
func relayDeployIntentFromSealed(job store.AgentJob) (RelayDeployIntent, error) {
	var wrapped sealedConnectorDeployPayload
	if err := json.Unmarshal(job.Payload, &wrapped); err != nil {
		return RelayDeployIntent{}, fmt.Errorf("decode connector job envelope: %w", err)
	}
	if wrapped.Format != connectorDeploySealedFormat {
		// An unsealed connector payload carries no key material by construction
		// (the dispatcher passes key-less payloads through unsealed), so its
		// public fields are safe to project directly.
		var plain connector.DeployPayload
		if err := json.Unmarshal(job.Payload, &plain); err != nil {
			return RelayDeployIntent{}, fmt.Errorf("decode connector job payload: %w", err)
		}
		if len(plain.KeyPEM) > 0 {
			// Defensive: an unsealed payload must never carry key material.
			return RelayDeployIntent{}, errors.New("unsealed connector job carries key material")
		}
		addr, sni := verifyTargetFromConfig(plain.TargetConfig)
		return RelayDeployIntent{
			Connector: plain.Connector, Target: plain.Target, TargetID: plain.TargetID,
			Revision: plain.TargetRevision, IdentityID: plain.IdentityID,
			Fingerprint: plain.Fingerprint, TargetConfig: plain.TargetConfig,
			CredentialRefs:   collectSecretRefs(plain.TargetConfig),
			VerifyAddress:    addr,
			VerifyServerName: sni,
		}, nil
	}
	// Sealed: the routing fields ride outside the seal precisely so this
	// projection needs no custody. The credential reference names tell the agent
	// what it will be handed, so it can refuse work it has no executor for
	// before redeeming anything.
	refs := []string{"credential.cert_pem", "credential.key_pem"}
	refs = append(refs, collectSecretRefs(wrapped.TargetConfig)...)
	sealedAddr, sealedSNI := verifyTargetFromConfig(wrapped.TargetConfig)
	return RelayDeployIntent{
		Connector:        strings.TrimSpace(wrapped.Connector),
		Target:           strings.TrimSpace(wrapped.Target),
		TargetID:         strings.TrimSpace(wrapped.TargetID),
		Revision:         strings.TrimSpace(wrapped.Revision),
		IdentityID:       strings.TrimSpace(wrapped.IdentityID),
		Fingerprint:      strings.TrimSpace(wrapped.Fingerprint),
		TargetConfig:     append(json.RawMessage(nil), wrapped.TargetConfig...),
		CredentialRefs:   refs,
		VerifyAddress:    sealedAddr,
		VerifyServerName: sealedSNI,
		MigrationRunID:   strings.TrimSpace(wrapped.MigrationRunID),
		MigrationWaveID:  strings.TrimSpace(wrapped.MigrationWaveID),
		RequiredAgentID:  strings.TrimSpace(wrapped.RequiredAgentID),
	}, nil
}

// RelayRollbackIntent is what an appliance relay or exact host agent receives
// when it claims a rollback job (D4/G1).
//
// It carries no certificate and no key, and it never needs to: a rollback
// re-binds a listener to an object already installed on the appliance. The
// credential reference names are the APPLIANCE credential — what authenticates
// to the management interface — because a relay still has to log in to
// re-point a listener.
type RelayRollbackIntent struct {
	Connector      string          `json:"connector"`
	Target         string          `json:"target"`
	TargetID       string          `json:"target_id,omitempty"`
	TargetRevision string          `json:"target_revision,omitempty"`
	IdentityID     string          `json:"identity_id,omitempty"`
	TargetConfig   json.RawMessage `json:"target_config,omitempty"`
	// PredecessorFingerprint names the installed object to bind back to.
	PredecessorFingerprint string   `json:"predecessor_fingerprint"`
	PredecessorKeyObject   string   `json:"predecessor_key_object,omitempty"`
	AllowLegacyObject      bool     `json:"allow_legacy_object,omitempty"`
	SuccessorFingerprint   string   `json:"successor_fingerprint,omitempty"`
	Reason                 string   `json:"reason,omitempty"`
	CredentialRefs         []string `json:"credential_refs,omitempty"`
	VerifyAddress          string   `json:"verify_address,omitempty"`
	VerifyServerName       string   `json:"verify_server_name,omitempty"`
	PQCRunID               string   `json:"pqc_run_id,omitempty"`
	PQCAssetID             string   `json:"pqc_asset_id,omitempty"`
	RequiredAgentID        string   `json:"required_agent_id,omitempty"`
}

// projectRollbackIntent builds the agent's view of a rollback job.
//
// A rollback payload is enqueued unsealed because it holds nothing to seal. The
// projection still runs so credential REFERENCES are named — the agent refuses
// work it cannot execute before redeeming anything — and so a payload that
// somehow carried key material is refused rather than forwarded.
func projectRollbackIntent(job store.AgentJob) ([]byte, error) {
	var intent RelayRollbackIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		return nil, fmt.Errorf("decode connector rollback payload: %w", err)
	}
	if strings.TrimSpace(intent.PredecessorFingerprint) == "" {
		return nil, errors.New("connector rollback payload names no predecessor")
	}
	// Defensive, and cheap: nothing about a rollback should ever carry a key,
	// so a payload that does is a bug worth failing on rather than shipping to
	// a host in the estate.
	if bytes.Contains(job.Payload, []byte("PRIVATE KEY")) {
		return nil, errors.New("connector rollback payload carries key material")
	}
	intent.CredentialRefs = collectSecretRefs(intent.TargetConfig)
	intent.VerifyAddress, intent.VerifyServerName = verifyTargetFromConfig(intent.TargetConfig)
	return json.Marshal(intent)
}

// sealRelayDeployForTest seals a connector deploy payload through the SAME
// resolver, KEK, tenant custody and AAD the redemption path opens with. It
// exists so an acceptance test can enqueue a genuinely sealed relay job rather
// than a hand-rolled approximation that could pass while production sealing is
// broken. It is a thin wrapper over the production seal — no test-only crypto.
func (s *Server) sealRelayDeployForTest(ctx context.Context, tenantID, destination, idempotencyKey string, payload []byte) ([]byte, error) {
	svc, ok := s.agentServiceForTest()
	if !ok || svc.relayCredentials == nil {
		return nil, errors.New("relay credential resolver is not assembled")
	}
	r := svc.relayCredentials
	var p connector.DeployPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, err
	}
	identityID := strings.TrimSpace(p.IdentityID)
	fingerprint := strings.TrimSpace(p.Fingerprint)
	sealed, err := sealTenantValue(ctx, r.tenantCrypto, r.kek, tenantID, payload,
		connectorDeployAAD(tenantID, destination, idempotencyKey, identityID, fingerprint))
	if err != nil {
		return nil, err
	}
	return json.Marshal(sealedConnectorDeployPayload{
		Format:       connectorDeploySealedFormat,
		Version:      connectorDeploySealedVersion,
		IdentityID:   identityID,
		Fingerprint:  fingerprint,
		Sealed:       sealed,
		Connector:    p.Connector,
		Target:       p.Target,
		TargetID:     p.TargetID,
		Revision:     p.TargetRevision,
		TargetConfig: append(json.RawMessage(nil), p.TargetConfig...),
	})
}

// sealTenantSecretForTest seals a value for the tenant secret store the same way
// the served secrets API does, so a test can plant a secret:// reference target.
func (s *Server) sealTenantSecretForTest(ctx context.Context, tenantID, name string, value []byte) ([]byte, error) {
	svc, ok := s.agentServiceForTest()
	if !ok || svc.relayCredentials == nil {
		return nil, errors.New("relay credential resolver is not assembled")
	}
	r := svc.relayCredentials
	return sealTenantValue(ctx, r.tenantCrypto, r.kek, tenantID, value,
		[]byte(tenantID+"/secret-store/"+name))
}

// agentServiceForTest unwraps the bulkheaded channel service to the concrete
// implementation. The two helpers above need the assembled resolver, and the
// bulkhead wrapper does not expose it.
func (s *Server) agentServiceForTest() (*agentService, bool) {
	switch svc := s.agentSvc.(type) {
	case *agentService:
		return svc, true
	case *bulkheadedAgentService:
		inner, ok := svc.next.(*agentService)
		return inner, ok
	default:
		return nil, false
	}
}
