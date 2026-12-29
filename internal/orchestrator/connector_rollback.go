// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// Queueing a rollback that actually executes (epic D4 + AUD32/G1).
//
// The route used to record the operator's intent and stop. That was honest
// about what it did and useless in the moment it was needed: an operator
// staring at a listener serving a wrong certificate does not want a receipt,
// they want the previous certificate serving again.
//
// Appliances execute a re-bind. Host targets restore the bounded predecessor
// held only by the exact enrolled host agent. Both travel through the outbox,
// share the deploy's target lane, and return a signed receipt.

// DestinationConnectorRollback is the outbox destination an enrolled agent claims.
const DestinationConnectorRollback = "connector.rollback"

// EventConnectorRollbackRequested records that an operator asked for a
// rollback, before anything is attempted.
const EventConnectorRollbackRequested = "connector.rollback.requested"

// ConnectorRollbackRequest is one queued appliance re-bind or host restore.
//
// It carries no certificate and no key. The predecessor is identified by
// fingerprint alone. An appliance relay selects an installed object; a host
// agent selects its encrypted local predecessor. The control plane holds no
// subject key after CSR-first issuance.
type ConnectorRollbackRequest struct {
	Connector  string `json:"connector"`
	Target     string `json:"target"`
	TargetID   string `json:"target_id,omitempty"`
	IdentityID string `json:"identity_id,omitempty"`
	// TargetRevision is the reviewed target revision whose configuration
	// TargetConfig is. A relay redeeming the target's management credential
	// proves the command against exactly this revision.
	TargetRevision string          `json:"target_revision,omitempty"`
	TargetConfig   json.RawMessage `json:"target_config,omitempty"`
	// PredecessorFingerprint names the installed object to bind back to.
	PredecessorFingerprint string `json:"predecessor_fingerprint"`
	// PredecessorKeyObject names the appliance object holding the predecessor's
	// key when the appliance generated it (A122). Derived here from the
	// predecessor certificate; a caller does not supply it.
	PredecessorKeyObject string `json:"predecessor_key_object,omitempty"`
	// AllowLegacyObject lets an appliance re-bind fall back to the object a
	// pre-fingerprint deploy installed under the target-derived name (A45).
	AllowLegacyObject bool `json:"allow_legacy_object,omitempty"`
	// PredecessorSerial is carried for the operator-facing receipt only. The
	// relay binds by fingerprint; the serial is what a human recognizes.
	PredecessorSerial string `json:"predecessor_serial,omitempty"`
	// SuccessorFingerprint identifies the bundle being undone. Together with
	// the predecessor it makes the signed execution event a complete G1
	// before/after transcript rather than only a destination.
	SuccessorFingerprint string `json:"successor_fingerprint,omitempty"`
	Reason               string `json:"reason,omitempty"`
	RequestedBy          string `json:"requested_by,omitempty"`
	// RequiredAgentID binds a host restore to the exact enrolled agent whose
	// successful deploy retained the predecessor. Empty for appliance re-bind.
	RequiredAgentID string `json:"required_agent_id,omitempty"`
	// RequiredAgentRole is derived here and recorded in the request transcript;
	// callers cannot relocate the operation by choosing it.
	RequiredAgentRole string `json:"required_agent_role,omitempty"`
	// NeedsApplianceHSM is set on the queued command of a destination whose
	// keys are made in an HSM: only an agent with that code may claim it.
	NeedsApplianceHSM bool `json:"needs_appliance_hsm,omitempty"`
}

// ConnectorRollbackQueued describes the queued job.
type ConnectorRollbackQueued struct {
	OutboxID       int64
	IdempotencyKey string
	Destination    string
	// Queued reports whether the required agent can actually pick this up. It exists so a
	// caller cannot serve "queued" over a row that is not claimable — the
	// failure that turns an incident-time rollback into a lie the operator acts
	// on.
	Queued bool
}

// RequestConnectorRollback queues the appropriate executable inverse. Appliance
// rows demand network role; host rows demand host role plus the exact agent ID
// that retained the predecessor.
// applianceKeyObjectFor names the appliance object holding a predecessor's key
// when the appliance generated it (A122): the certificate's issuance key
// records the renewal job, and the object is named for the destination and
// that job. A predecessor whose key a deploy installed needs no name; an
// appliance-generated one whose job cannot be read is refused rather than
// re-bound to a key object that may not be its own.
func (o *Orchestrator) applianceKeyObjectFor(ctx context.Context, tenantID, targetID, fingerprint string) (string, error) {
	cert, err := o.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("orchestrator: read the certificate whose appliance key is named: %w", err)
	}
	if cert.KeyOrigin != string(custody.OriginAppliance) {
		return "", nil
	}
	jobID, ok := store.AgentCSRJobID(tenantID, cert.IssuanceIdempotencyKey)
	// The relay named the object after the job ID it was given, which is the
	// tenant's scrambling of the row (M0067).
	object := connector.ApplianceKeyObjectName(targetID, tenantview.MaskID(tenantID, tenantview.OutboxID, jobID))
	if !ok || object == "" {
		return "", errors.New("orchestrator: the certificate's key was generated on the appliance, but its certificate does not name the renewal job and destination that hold it; nothing was queued")
	}
	return object, nil
}

func (o *Orchestrator) RequestConnectorRollback(ctx context.Context, tenantID string, in ConnectorRollbackRequest) (ConnectorRollbackQueued, error) {
	return o.requestConnectorRollback(ctx, tenantID, in, nil)
}

func (o *Orchestrator) requestConnectorRollback(ctx context.Context, tenantID string, in ConnectorRollbackRequest, recordQueued func(context.Context, pgx.Tx, ConnectorRollbackQueued, bool) error) (ConnectorRollbackQueued, error) {
	req := ConnectorRollbackRequest{
		Connector:              strings.TrimSpace(in.Connector),
		Target:                 strings.TrimSpace(in.Target),
		TargetID:               strings.TrimSpace(in.TargetID),
		TargetRevision:         strings.TrimSpace(in.TargetRevision),
		IdentityID:             strings.TrimSpace(in.IdentityID),
		TargetConfig:           in.TargetConfig,
		PredecessorFingerprint: strings.TrimSpace(in.PredecessorFingerprint),
		AllowLegacyObject:      in.AllowLegacyObject,
		PredecessorSerial:      strings.TrimSpace(in.PredecessorSerial),
		SuccessorFingerprint:   strings.TrimSpace(in.SuccessorFingerprint),
		Reason:                 strings.TrimSpace(in.Reason),
		RequestedBy:            strings.TrimSpace(in.RequestedBy),
		RequiredAgentID:        strings.TrimSpace(in.RequiredAgentID),
	}
	if normalized, err := normalizeRollbackTargetConfig(req.TargetConfig); err != nil {
		return ConnectorRollbackQueued{}, fmt.Errorf("orchestrator: normalize connector rollback target config: %w", err)
	} else {
		req.TargetConfig = normalized
	}
	if req.Connector == "" || req.Target == "" {
		return ConnectorRollbackQueued{}, errors.New("orchestrator: a connector rollback needs a connector and a target")
	}
	if req.PredecessorFingerprint == "" {
		// Refused here rather than queued and failed on a host. A first
		// deployment has no predecessor, and putting that on a relay's queue
		// only moves the discovery of a fact we already have.
		return ConnectorRollbackQueued{}, errors.New("orchestrator: a connector rollback needs a predecessor fingerprint")
	}
	switch {
	case connector.CanRollbackOnHost(req.Connector):
		req.RequiredAgentRole = "host"
		// A host agent restores from its own encrypted ledger and redeems no
		// target management credential, so the reviewed target revision is no
		// part of its command. Leaving it out keeps one transition one durable
		// job when an operator edits the target between the automatic and the
		// manual rollback of the same bad successor.
		req.TargetRevision = ""
		if req.TargetID == "" {
			return ConnectorRollbackQueued{}, errors.New("orchestrator: a host rollback needs a stable target id")
		}
		if _, err := uuid.Parse(req.RequiredAgentID); err != nil {
			return ConnectorRollbackQueued{}, errors.New("orchestrator: a host rollback needs the exact enrolled agent id that retained the predecessor")
		}
	case connector.CanRollback(req.Connector):
		if req.RequiredAgentID != "" {
			return ConnectorRollbackQueued{}, errors.New("orchestrator: an appliance re-bind cannot be pinned to a host agent")
		}
		// A cloud certificate store (A58/A59) re-binds from the control
		// plane's own egress-guarded client where the tenant has no network
		// relay, exactly where its deploys then run: the row is stamped
		// control_plane so no agent can claim it and the outbox dispatcher
		// executes it. With a relay enrolled the relay executes it, as it
		// does the deploys. Appliance families are always relay work.
		req.RequiredAgentRole = "network"
		if connector.ControlPlaneCarriesNatively(req.Connector) {
			hasRelay, err := o.store.TenantHasNetworkRelay(ctx, tenantID)
			if err != nil {
				return ConnectorRollbackQueued{}, fmt.Errorf("orchestrator: check network relay before rollback: %w", err)
			}
			if !hasRelay {
				req.RequiredAgentRole = string(connector.VantageControlPlane)
			}
		}
	default:
		return ConnectorRollbackQueued{}, connector.ErrRollbackUnsupported
	}
	// Where the keys are made in an HSM, the earlier one is named by the record
	// of that feature when a relay takes the job.
	if connector.ApplianceKeyFamily(req.Connector) && !connector.KeysInHSM(req.TargetConfig) {
		object, err := o.applianceKeyObjectFor(ctx, tenantID, req.TargetID, req.PredecessorFingerprint)
		if err != nil {
			return ConnectorRollbackQueued{}, err
		}
		req.PredecessorKeyObject = object
	}
	if req.RequestedBy == "" {
		if actor, ok := events.ActorFromContext(ctx); ok {
			req.RequestedBy = actor.Subject
		}
	}
	// TWO payloads, deliberately.
	//
	// The event and the receipt want the whole request, including who asked and
	// why. The outbox row must not: EnqueueIfAbsent compares the durable
	// command byte-for-byte on an idempotency-key hit, so folding Reason and
	// RequestedBy into it means a second operator re-requesting the same
	// rollback — or the same operator typing a different reason — gets a hard
	// idempotency conflict in the middle of an incident. The COMMAND is "re-bind
	// this target to this predecessor"; who asked is not part of it.
	// The reviewed target revision belongs to the command a relay proves its
	// credential against, not to the closed-shape request event.
	eventRequest := req
	eventRequest.TargetRevision = ""
	// The name of the appliance's key object belongs to the command for the
	// relay; the recorded request's shape does not hold it.
	eventRequest.PredecessorKeyObject = ""
	payload, err := json.Marshal(eventRequest)
	if err != nil {
		return ConnectorRollbackQueued{}, err
	}
	command := req
	command.Reason = ""
	command.RequestedBy = ""
	command.NeedsApplianceHSM = command.Connector == "f5" && connector.KeysInHSM(command.TargetConfig)
	commandPayload, err := json.Marshal(command)
	if err != nil {
		return ConnectorRollbackQueued{}, err
	}
	// Idempotent for one successor-to-predecessor transition. A later renewal
	// can replace a different successor while restoring the same predecessor;
	// that is a new command, not a replay of the previous incident. Retrying
	// the same transition still reuses its durable row and signed generation.
	idemKey := "connector-rollback:" + req.TargetID + ":" + req.Target + ":" + req.SuccessorFingerprint + ":" + req.PredecessorFingerprint

	var outboxID int64
	var queuedNow bool
	if err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.CheckConnectorRollbackTx(ctx, tx, tenantID, req.IdentityID, req.PredecessorFingerprint); err != nil {
			return err
		}
		// The request is recorded before it is queued, so the audit trail shows
		// who asked even when the required agent never gets to it.
		if _, appendErr := o.log.Append(ctx, events.Event{
			Type: EventConnectorRollbackRequested, TenantID: tenantID, Data: payload,
		}); appendErr != nil {
			return appendErr
		}
		inserted, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
			TenantID:       tenantID,
			Destination:    DestinationConnectorRollback,
			IdempotencyKey: idemKey,
			Payload:        commandPayload,
			// Keyed on the CONTENDED OBJECT — the target — rather than on the
			// destination, so a deploy and a rollback for the same listener
			// share a lane.
			//
			// ClaimAgentJobs enforces one live holder and one batch row per
			// effective lane, so deploy and rollback cannot race this target.
			EffectLane: ConnectorTargetEffectLane(req.TargetID),
			// Role and exact-agent demand were derived above from the connector's
			// execution model, not chosen by the API caller.
			RequiredAgentRole: req.RequiredAgentRole,
			RequiredAgentID:   req.RequiredAgentID,
		})
		if err != nil {
			return err
		}
		queuedNow = inserted

		var status string
		if err := tx.QueryRow(ctx,
			`SELECT id, status FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2 FOR UPDATE`,
			tenantID, idemKey).Scan(&outboxID, &status); err != nil {
			return err
		}
		if inserted || status == "pending" {
			// Either freshly queued, or an honest replay of work still waiting
			// for the required agent.
			queuedNow = true
		} else {
			// The row exists in a TERMINAL state — it was delivered, or it
			// dead-lettered. Without re-arming, every later rollback of the same
			// target inserts nothing, finds this dead row, and the caller reports
			// "queued" for work that will never run. During an incident that is the
			// worst possible lie: the operator is told the rollback is under way and
			// walks away.
			//
			// Re-arming in place rather than inserting a second row keeps the
			// idempotency key meaning one command, which is what the claim path and
			// the receipt chain both key on. claim_attempts is deliberately NOT
			// reset: the signed receipt includes that generation, so reuse would let
			// a recent receipt from the earlier execution close the re-armed job.
			tag, err := tx.Exec(ctx,
				`UPDATE outbox
			    SET status = 'pending', attempts = 0,
			        claimed_by_agent_id = NULL, claim_expires_at = NULL,
			        claim_completed_at = NULL, delivered_at = NULL,
			        last_error = NULL, next_attempt_at = now()
			  WHERE tenant_id = $1 AND idempotency_key = $2`,
				tenantID, idemKey)
			if err != nil {
				return err
			}
			queuedNow = tag.RowsAffected() > 0
		}
		if queuedNow && recordQueued != nil {
			// ctx is the context bound to this transaction: the receipt event the
			// callback appends is staged here, under the outbox row lock held above.
			return recordQueued(ctx, tx, ConnectorRollbackQueued{
				OutboxID: outboxID, IdempotencyKey: idemKey, Destination: DestinationConnectorRollback, Queued: true,
			}, inserted || status != "pending")
		}
		return nil
	}); err != nil {
		return ConnectorRollbackQueued{}, fmt.Errorf("orchestrator: queue connector rollback: %w", err)
	}
	return ConnectorRollbackQueued{
		OutboxID: outboxID, IdempotencyKey: idemKey, Destination: DestinationConnectorRollback,
		Queued: queuedNow,
	}, nil
}

// normalizeRollbackTargetConfig removes control-plane policy that does not
// change the restore command. Toggling automatic rollback off before a manual
// retry must not turn the same (target, predecessor) idempotency key into a
// payload conflict; the agent neither reads nor needs this flag.
func normalizeRollbackTargetConfig(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	delete(fields, "auto_rollback_on_verify_failure")
	return json.Marshal(fields)
}
