// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/sshtrustrollout"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/decommission/reprotect"
	"trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/discovery/k8stls"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/hostaccounts"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/ticketintake"
)

// The served job claim protocol (epic A1).
//
// An agent asks for work over the channel it opened; the control plane answers
// with a lease. Everything that decides who gets what comes from the client
// certificate — tenant and agent identity are never request fields, because a
// field is something an agent can choose and a certificate is not.
//
// Three bounds are enforced here rather than trusted from the request: the batch
// size, the lease length, and the set of job kinds. An agent asking for a
// thousand jobs on a one-hour lease is either broken or hostile, and neither is a
// reason to give it the queue.

// agentJobKinds are the outbox destinations an agent may claim. This is an
// allowlist, not a filter: an agent cannot claim `ca.issue` or
// `notification.expiry` no matter what it asks for, because those are the
// control plane's own work and handing them to a host would move CA-adjacent
// effects into the estate.
//
// The list is deliberately short. It grows one kind at a time as each
// estate-executed capability is built, and every addition is a decision about
// what an agent is allowed to do to a customer's infrastructure.
// It is empty by default and populated only by explicit operator configuration
// (agent.claimable_job_kinds). Nothing becomes claimable because a protocol
// exists: a kind is claimable when an agent-side executor for it exists AND an
// operator has enabled it. The estate-executing epics — connector.deploy (D1),
// endpoint.verify (D2), connector.rollback (D4), discovery.run (C2),
// revocation.probe (R1), trust.distribute (H2) — each add their kind here as they
// ship. Handing out work nothing can perform is how a queue silently fills while
// the control plane's own worker stops doing it.
var agentJobKindAllowlist = map[string]bool{
	relay.KindWindowsDependentInventory:     true,
	relay.KindWindowsLocalAccountsInventory: true,
	relay.KindWindowsLocalAccountRotation:   true,
	relay.KindWindowsLocalAccountRestore:    true,
	relay.KindWindowsDependentRotation:      true,
	sshcollection.Destination:               true,
	inspectiondiscovery.Destination:         true,
	sshtrustrollout.Destination:             true,
	"connector.deploy":                      true,
	"connector.rollback":                    true,
	relay.KindEndpointContain:               true,
	relay.KindEndpointPurge:                 true,
	relay.KindConnectorTakedown:             true,
	// The removal of keys from an appliance's HSM after their overlap.
	connector.ApplianceHSMRemoveKind: true,
	// A210: the read-only recovery check that follows a containment. It is
	// enabled with endpoint.contain (see AgentClaimableJobKinds).
	relay.KindEndpointRecoveryCheck: true,
	// The read-only installation check of a requester-installed certificate.
	// It is enabled with endpoint.renew (see AgentClaimableJobKinds).
	relay.KindEndpointInstallationCheck: true,
	// A host's repeated look at its own listeners. It is enabled with the kinds that put
	// certificates on hosts, and with endpoint.verify (see AgentClaimableJobKinds).
	relay.KindEndpointLocalVerify: true,
	// A64: the entitlement right-size for bindings that name a relay.
	relay.KindConnectorRightSize: true,
	// D5: the dry-run. It is a first-class job kind rather than a flag on
	// connector.deploy so an operator can enable testing without enabling
	// deploying — the whole point of a test is that you run it before you trust
	// the thing that mutates.
	"connector.test":   true,
	"endpoint.verify":  true,
	"discovery.run":    true,
	"revocation.probe": true,
	// F1: AD CS template inventory. In-domain only — a domain controller's LDAP
	// is not reachable from a hosted control plane, which is why this is a job
	// rather than something the brain does itself.
	"adcs.inventory":                   true,
	"adcs.inventory.enrollment_groups": true,
	"adcs.inventory.endpoint_probe":    true,
	"trust.distribute":                 true,
	// B2: host-generated renewal. The agent makes the key, sends a CSR up, and
	// the control plane never holds the private half. Separate from
	// connector.deploy on purpose — the two differ in custody, not in mechanics,
	// and an operator migrating an estate needs to enable the custody change
	// deliberately and target by target rather than have it arrive with a
	// version bump.
	agentJobKindEndpointRenew:    true,
	orderedrollout.JobOffer:      true,
	orderedrollout.JobStep:       true,
	orderedrollout.JobObserve:    true,
	relay.KindPQCPosture:         true,
	relay.KindPQCPostureRollback: true,
	// A5: agent self-upgrade. Every row is narrowed to ONE agent by
	// required_agent_id and enqueued only by the campaign dispatcher, so
	// enabling the kind does not make binary replacement fleet-claimable —
	// it makes it possible for the agents a campaign names. The agent side
	// has its own -self-upgrade opt-in on top of this one.
	agentJobKindUpgrade:      true,
	relay.KindAgentSelfCheck: true,
	// I2: relay-executed CMDB read. The relay observes; the reconcile — and
	// its never-overwrite-an-attestation rule — stays in the control plane.
	agentJobKindCMDBSync: true,
	// I5: relay-executed MDM read, same custody and vantage rules.
	agentJobKindMDMSync: true,
	// I3: relay-executed ServiceNow ticket observation. Request creation stays
	// in the control plane; the bearer token and network call do not.
	agentJobKindTicketSync: true,
	// P13: ServiceNow change-request approvals for intake-opened requests.
	relay.KindTicketStatus: true,
	// P13-L1: trstctl's decisions written back to the ticket as work notes.
	relay.KindTicketNote: true,
	// A162: relay-executed AD CS CA database read. Counts return; rows stay
	// on the domain-joined relay.
	relay.KindADCSDatabase: true,
	// One page of a forest read for a migration across forests.
	relay.KindADCSForestRead: true,
	// A162: AD CS revocation through certutil on the issuer's relay.
	relay.KindADCSRevoke: true,
	// N1: an approved decision on a pending AD CS request, on the issuer's relay.
	relay.KindADCSDecide: true,
	// N9: an approved device check-in at the MDM, on the schedule's relay.
	relay.KindMDMCheckIn: true,
	// A254: one brokered access session, held by its gateway until the
	// deadline or a recall.
	relay.KindAccessGatewayRedisRulesSession:      true,
	relay.KindAccessGatewayMongoRulesSession:      true,
	relay.KindAccessGatewayClickHouseRulesSession: true,
	relay.KindAccessGatewaySession:                true,
	relay.KindAccessGatewayADDesktopSession:       true,
	relay.KindAccessGatewayDesktopSession:         true,
	relay.KindAccessGatewayRulesSession:           true,
	relay.KindAccessGatewaySSHRulesSession:        true,
	relay.KindAccessGatewayMySQLRulesSession:      true,
	// A270: a network device session, and one under command rules.
	relay.KindAccessGatewayNetDeviceSession:      true,
	relay.KindAccessGatewayNetDeviceRulesSession: true,
	// A273: an internal web admin console session.
	relay.KindAccessGatewayWebSession: true,
}

// Agent-only jobs stay in the operator's queue until a qualified agent
// claims them. The five shared kinds have control-plane executors too.
// Their handlers check the target, role and any permitted cloud fallback.
// Enabling an agent changes its claim rights, never who can execute a kind.
func agentOnlyDestinations() []string {
	kinds := make([]string, 0, len(agentJobKindAllowlist))
	for kind := range agentJobKindAllowlist {
		switch kind {
		case "connector.deploy", relay.KindConnectorTest, relay.KindConnectorRollback, relay.KindConnectorRightSize, relay.KindDiscoveryRun:
			continue
		default:
			kinds = append(kinds, kind)
		}
	}
	sort.Strings(kinds)
	return kinds
}

// agentJobKindUpgrade is the self-upgrade kind (epic A5).
const agentJobKindUpgrade = "agent.upgrade"

// agentJobKindEndpointRenew is the host-generated renewal kind (epic B2).
const agentJobKindEndpointRenew = "endpoint.renew"

// The claim role gate and API capability census share the executable agent's
// role declarations. A kind omitted there is refused at claim time.
// Connector-specific host/appliance locality remains a separate target gate.
var agentJobKindVantage = withRolloutVantages(relay.ShippedJobVantages())

// The rollout jobs run on a host for a server and on a relay for an appliance.
func withRolloutVantages(shipped map[string][]string) map[string][]string {
	for _, kind := range []string{orderedrollout.JobOffer, orderedrollout.JobStep, orderedrollout.JobObserve} {
		shipped[kind] = []string{"host", "network"}
	}
	return shipped
}

// agentRolePermitsKind reports whether an agent holding roles may execute kind.
// A kind with no declared vantage is refused rather than allowed: adding a job
// kind and forgetting to say who may run it should fail closed.
func agentRolePermitsKind(roles []string, kind string) bool {
	permitted, declared := agentJobKindVantage[kind]
	if !declared {
		return false
	}
	for _, role := range roles {
		for _, allowed := range permitted {
			if role == allowed {
				return true
			}
		}
	}
	return false
}

const (
	// agentJobMaxBatch caps one claim. A small batch keeps work spread across a
	// fleet and keeps a lease short enough to be meaningful.
	agentJobMaxBatch = 16
	// agentJobDefaultLease is long enough for a deploy-and-reload, short enough
	// that a dead agent's work comes back in under a minute.
	agentJobDefaultLease = 45 * time.Second
	// agentJobMaxLease bounds what an agent may ask for. A lease is a promise
	// that the holder is alive; one long enough to hide a dead agent for an hour
	// is not a promise, it is a stall.
	agentJobMaxLease = 10 * time.Minute
	// agentJobPollSeconds is the hint an agent gets for when to ask again.
	agentJobPollSeconds = 15
	// Structured observation reports are bounded again at the trust boundary,
	// after the relay's own bounded upstream read and typed parser.
	maxStructuredSyncReportBytes = 1 << 20
)

// ClaimJobs leases estate-touching work to the calling agent.
func (a *agentService) ClaimJobs(ctx context.Context, req *transport.ClaimJobsRequest) (*transport.ClaimJobsResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if a.store == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent job ledger is not configured")
	}
	kinds := allowedAgentJobKinds(a.claimableJobKinds, agentClaimKinds(req))
	// The role comes off the certificate the agent authenticated with — issued
	// against an operator's grant — never off the request (epic A2). An agent that
	// reaches for work outside its vantage gets that work withheld and the reach
	// recorded, because a host agent asking for relay work is either misconfigured
	// or is the thing this gate exists to catch, and both are worth seeing.
	permitted, refused := partitionByAgentRole(info.Roles, kinds)
	if len(refused) > 0 && a.roleRefusals.first(roleRefusalKey(info.TenantID, info.CommonName, info.Roles, refused), time.Now()) {
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.jobs.role_refused", map[string]any{
			"agent": info.CommonName, "roles": info.Roles, "refused_kinds": refused,
		})
	}
	kinds = permitted
	// A278: a pooled gateway drains before it upgrades. While it owns live
	// sessions its upgrade stays queued (and it takes no new sessions); it
	// is handed the upgrade on a poll after they have ended.
	if a.withholdGatewayUpgrade != nil && slices.Contains(kinds, agentJobKindUpgrade) &&
		a.withholdGatewayUpgrade(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName)) {
		kinds = slices.DeleteFunc(slices.Clone(kinds), func(kind string) bool { return kind == agentJobKindUpgrade })
	}
	if len(kinds) == 0 {
		// Not an error: an agent that can execute nothing this control plane
		// hands out should keep heartbeating, not crash-loop on a refusal.
		return &transport.ClaimJobsResponse{NextPollSeconds: agentJobPollSeconds}, nil
	}

	limit := req.Limit
	if limit <= 0 || limit > agentJobMaxBatch {
		limit = agentJobMaxBatch
	}
	lease := time.Duration(req.LeaseSeconds) * time.Second
	if lease <= 0 {
		lease = agentJobDefaultLease
	}
	if lease > agentJobMaxLease {
		lease = agentJobMaxLease
	}

	if a.orch != nil {
		if _, err := a.orch.ReconcileStoppedIdentityWork(ctx, info.TenantID, time.Now().UTC()); err != nil {
			return nil, status.Error(codes.Unavailable, "stopped issuance work could not be reconciled")
		}
	}

	// The certificate's roles reach the row predicate too (epic A3): kind-level
	// vantage said "connector.deploy may go to either role", and the per-row
	// demand stamped at enqueue says which role THIS deploy needs. Both gates
	// read the same certificate.
	// A66: a per-agent quota caps what one agent may hold at once. The shared
	// bulkhead bounds the channel; this bounds the blast radius of one agent
	// that claims everything and finishes nothing. Zero means no quota, and the
	// Agents page shows the held count against the quota so a withheld claim is
	// visible rather than a mystery.
	if a.maxLiveClaims > 0 {
		held, err := a.store.CountLiveAgentClaims(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), time.Now().UTC())
		if err != nil {
			return nil, status.Error(codes.Unavailable, "live claim count is unavailable")
		}
		remaining := a.maxLiveClaims - held
		if remaining <= 0 {
			return &transport.ClaimJobsResponse{NextPollSeconds: agentJobPollSeconds}, nil
		}
		if remaining < limit {
			limit = remaining
		}
	}
	kinds, err = a.withholdUpgradeOutsideWindow(ctx, info.TenantID, kinds)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "rollout maintenance windows are unavailable")
	}
	claimed, err := a.store.ClaimAgentJobs(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), kinds, info.Roles, limit, lease, time.Now().UTC())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "claim agent jobs: %v", err)
	}
	out := &transport.ClaimJobsResponse{NextPollSeconds: agentJobPollSeconds}
	for _, job := range claimed {
		if allowed, err := a.checkClaimedRollback(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), job); err != nil {
			return nil, status.Error(codes.Unavailable, "rollback authorization is unavailable")
		} else if !allowed {
			continue
		}
		// A claimed job carries a REFERENCE, never credential material or the
		// sealed container holding it (epic A3). The agent cannot open the seal
		// and must never hold it: shipping ciphertext it has no key for is
		// pointless at best, and at worst it is a copy of the credential sitting
		// on a host, waiting for a future key compromise to make it readable.
		// A step of an ordered rollout goes out only while its run still waits for
		// it. This is asked before the copy of a key is added to it.
		if a.claimedRolloutJob != nil && (job.Destination == orderedrollout.JobStep || job.Destination == orderedrollout.JobOffer ||
			job.Destination == agentJobKindEndpointRenew) {
			verdict, err := a.claimedRolloutJob(ctx, info.TenantID, job.Destination, job.Payload)
			if err != nil {
				return nil, status.Error(codes.Unavailable, "the run of this job cannot be read")
			}
			if verdict == orderedRolloutRecall {
				if err := a.store.CancelOrderedRolloutJob(ctx, info.TenantID, job.IdempotencyKey); err != nil {
					return nil, status.Error(codes.Unavailable, "a job that nobody waits for cannot be taken back")
				}
			}
			// A job that stays on the queue holds no lease: it would count against
			// what this agent may hold, and keep the work that ends its wait away.
			if verdict == orderedRolloutKeep {
				if err := a.store.ReleaseAgentJobClaim(ctx, info.TenantID, job.IdempotencyKey, time.Now().Add(lease)); err != nil {
					return nil, status.Error(codes.Unavailable, "a job that has to wait cannot be set back")
				}
			}
			if verdict != orderedRolloutHandOut {
				continue
			}
		}
		var payload []byte
		var projectErr error
		switch job.Destination {
		case relay.KindWindowsDependentRotation:
			payload, projectErr = a.projectServiceDependentRotationClaim(ctx, job, agentRowID(info.TenantID, info.CommonName))
		case relay.KindWindowsLocalAccountRotation, relay.KindWindowsLocalAccountRestore:
			payload, projectErr = a.projectWindowsLocalRotationClaim(ctx, job, agentRowID(info.TenantID, info.CommonName))
		case relay.KindWindowsLocalAccountsInventory:
			payload, projectErr = a.projectWindowsLocalInventoryClaim(ctx, job, agentRowID(info.TenantID, info.CommonName))
		case relay.KindWindowsDependentInventory:
			payload, projectErr = a.projectServiceDependentInventoryClaim(ctx, job, agentRowID(info.TenantID, info.CommonName))
		default:
			payload, projectErr = a.projectClaimedJobPayloadContext(ctx, job)
		}
		if projectErr == nil && job.Destination == orderedrollout.JobStep && a.handOutSealedCopy != nil {
			payload, projectErr = a.handOutSealedCopy(ctx, info.TenantID, payload)
		}
		if projectErr != nil {
			// A job whose envelope cannot be built is not handed out at all.
			// Leaving it claimed is correct: the lease lapses and it returns.
			a.recordAgentJobEvent(ctx, info.TenantID, "agent.jobs.envelope_refused", map[string]any{
				"agent": info.CommonName, "job_id": job.ID, "kind": job.Destination,
			})
			continue
		}
		if job.Destination == sshcollection.Destination {
			if !agentHasRole(info.Roles, "network") {
				continue
			}
			if err := a.startSSHCollection(ctx, info.TenantID, info.CommonName, job.IdempotencyKey, payload); err != nil {
				continue
			}
		}
		if job.Destination == inspectiondiscovery.Destination {
			if !agentHasRole(info.Roles, "network") || a.startInspectionDiscovery(ctx, info.TenantID, info.CommonName, job.IdempotencyKey, payload) != nil {
				continue
			}
		}
		if job.Destination == relay.KindADCSInventory || job.Destination == relay.KindADCSNestedGroups || job.Destination == relay.KindADCSEndpointProbe {
			if startErr := a.startClaimedADCSRun(ctx, info.TenantID, info.CommonName, job.IdempotencyKey, payload); startErr != nil {
				// A run that cannot enter running is not handed out. Its lease
				// expires and the same event ID converges on the next claim.
				a.recordAgentJobEvent(ctx, info.TenantID, "agent.jobs.envelope_refused", map[string]any{
					"agent": info.CommonName, "job_id": job.ID, "kind": job.Destination,
				})
				continue
			}
		}
		reference, refErr := a.store.AgentJobApplianceReference(ctx, info.TenantID, job.ID)
		if refErr != nil {
			// Handing the job out without its recorded request would make a
			// second one on the appliance; the lease lapses and it returns.
			a.recordAgentJobEvent(ctx, info.TenantID, "agent.jobs.envelope_refused", map[string]any{
				"agent": info.CommonName, "job_id": job.ID, "kind": job.Destination,
			})
			continue
		}
		out.Jobs = append(out.Jobs, transport.ClaimedJob{
			JobID: agentWireJobID(info.TenantID, job.ID), Kind: job.Destination, Payload: payload,
			IdempotencyKey: job.IdempotencyKey, Attempt: job.ClaimAttempts,
			LeaseExpiresUnix: job.ClaimExpiresAt.Unix(), LeaseRemainingMillis: leaseRemainingMillis(job.ClaimExpiresAt),
			ApplianceReference: reference,
		})
	}
	for _, job := range out.Jobs {
		a.metrics.observeClaim(job.Kind, 1)
	}
	if len(out.Jobs) > 0 {
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.jobs.claimed", map[string]any{
			"agent": info.CommonName, "count": len(out.Jobs), "kinds": kinds,
		})
	}
	return out, nil
}

// startClaimedADCSRun makes running mean what it says: the exact network relay
// now holds the lease and can begin the directory read. The event ID comes from
// the durable outbox key, so an expired lease and reclaimed job cannot append a
// second start transition.
func (a *agentService) startClaimedADCSRun(ctx context.Context, tenantID, agentName, idempotencyKey string, payload []byte) error {
	if a.orch == nil || a.store == nil {
		return errors.New("AD CS discovery lifecycle is not configured")
	}
	var intent adcs.InventoryIntent
	if err := decodeStrictJSON(payload, &intent); err != nil {
		return err
	}
	agentID := agentRowID(tenantID, agentName)
	if intent.RequiredAgentID != "" && intent.RequiredAgentID != agentID {
		return errors.New("AD CS inventory claim does not match the selected relay")
	}
	run, err := a.store.GetDiscoveryRun(ctx, tenantID, intent.ID)
	if err != nil {
		return err
	}
	if run.SourceID != intent.SourceID || run.Execution != adcs.ExecutionRelay ||
		run.RequiredAgentRole != adcs.RequiredRoleNetwork || run.RequiredAgentID != intent.RequiredAgentID {
		return errors.New("AD CS inventory claim does not match its projected run")
	}
	if run.Status == "running" {
		return nil
	}
	if run.Status != "queued" {
		return errors.New("AD CS inventory claim references a terminal run")
	}
	return a.orch.StartDiscoveryRunWithEventID(ctx, tenantID, intent.ID,
		orchestrator.DiscoveryRelayEventID(tenantID, idempotencyKey, "adcs-run-started"))
}

// ReportJobResult records what the claiming agent did.
//
// Only a current lease can apply observations to live target state. A verified
// terminal report for a retained original claim may instead record completion
// of that old executor, without changing a newer claim or renewing any access.
func (a *agentService) ReportJobResult(ctx context.Context, req *transport.ReportJobResultRequest) (*transport.ReportJobResultResponse, error) {
	// C0484: every handler compares the raw value, so a padded outcome must
	// never be accepted as its trimmed form; refuse it before any work.
	if req.Outcome != strings.TrimSpace(req.Outcome) {
		return nil, status.Error(codes.InvalidArgument, "job outcome must not carry surrounding whitespace")
	}
	outcome := req.Outcome
	terminal := outcome == transport.JobOutcomeExecuted || outcome == transport.JobOutcomeVerified ||
		outcome == transport.JobOutcomeVerifyFailed || outcome == transport.JobOutcomeFailed
	begin := a.beginPeerWork
	if terminal {
		begin = a.beginPeerReceipt
	}
	ctx, info, release, err := begin(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if a.store == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent job ledger is not configured")
	}
	if req.JobID <= 0 {
		return nil, status.Error(codes.InvalidArgument, "job_id is required")
	}
	if scoped, ok := agentJobRequest(info.TenantID, req, func(r *transport.ReportJobResultRequest) *int64 { return &r.JobID }); ok {
		req = scoped
	} else {
		return nil, status.Error(codes.InvalidArgument, "job_id is not one this control plane handed to an agent of this tenant")
	}
	if err := checkFailedDetailSize(req); err != nil {
		return nil, err
	}
	agentID := agentRowID(info.TenantID, info.CommonName)
	now := time.Now().UTC()

	// A terminal report is a claim about the world and must be signed. An
	// "extend" is a lease request that claims nothing, so it is not — see the
	// note on ReportJobResultRequest.Signature.
	if outcome != transport.JobOutcomeExtend && outcome != transport.JobOutcomeAuthorizeRollback &&
		outcome != transport.JobOutcomeRecordReference {
		if err := a.verifyJobReceipt(ctx, info, req, now); err != nil {
			return nil, err
		}
	}
	if terminal {
		if err := a.tenantServiceCheck.Check(ctx, info.TenantID); err != nil {
			if errors.Is(err, tenancy.ErrServiceUnavailable) {
				return a.acceptLateTerminalReceipt(ctx, info, agentID, req, now)
			}
			return nil, status.Error(codes.Unavailable, "tenant service authority is unavailable")
		}
	}

	switch outcome {
	// D2: all three mean the agent finished the work, so all three are terminal
	// and none returns the job to the queue. They differ in what was OBSERVED
	// afterward, which the receipt and the endpoint state record — a
	// verify_failed deploy that got requeued would retry forever against a
	// listener that is serving the wrong certificate.
	case transport.JobOutcomeExecuted, transport.JobOutcomeVerified, transport.JobOutcomeVerifyFailed:
		return a.acceptExecutedReport(ctx, info, agentID, req, now)

	case transport.JobOutcomeFailed:
		return a.acceptFailedReport(ctx, info, agentID, req, now)

	case transport.JobOutcomeExtend, transport.JobOutcomeAuthorizeRollback:
		if outcome == transport.JobOutcomeAuthorizeRollback {
			job, held, err := a.store.GetAgentJobForRedemption(ctx, info.TenantID, agentID, req.JobID, now)
			if err != nil {
				return nil, status.Error(codes.Unavailable, "rollback authorization is unavailable")
			}
			if !held || job.ClaimAttempts != req.Attempt || job.Destination != orchestrator.DestinationConnectorRollback {
				return &transport.ReportJobResultResponse{Accepted: false}, nil
			}
		}
		lease := time.Duration(req.LeaseSeconds) * time.Second
		if lease <= 0 {
			lease = agentJobDefaultLease
		}
		if lease > agentJobMaxLease {
			lease = agentJobMaxLease
		}
		until := now.Add(lease)
		ok, err := a.store.ExtendAgentJobClaim(ctx, info.TenantID, agentID, req.JobID, req.Attempt, now, until)
		if errors.Is(err, store.ErrUnsafeRollback) {
			return &transport.ReportJobResultResponse{Accepted: false}, nil
		}
		if err != nil {
			return nil, status.Errorf(codes.Internal, "extend agent job claim: %v", err)
		}
		resp := &transport.ReportJobResultResponse{Accepted: ok}
		if ok {
			resp.LeaseExpiresUnix, resp.LeaseRemainingMillis = until.Unix(), leaseRemainingMillis(until)
		}
		return resp, nil

	case transport.JobOutcomeRecordReference:
		// A122: an appliance's own reference for this attempt's key request.
		// Kept only while this agent holds the job at this attempt, and
		// handed to every later attempt so the request is reused.
		reference := strings.TrimSpace(req.ApplianceReference)
		if reference == "" || len(reference) > store.MaxAgentJobApplianceReference {
			return nil, status.Error(codes.InvalidArgument, "appliance_reference must be 1 to 256 bytes")
		}
		ok, err := a.store.RecordAgentJobApplianceReference(ctx, info.TenantID, agentID, req.JobID, req.Attempt, reference, now)
		if err != nil {
			return nil, status.Error(codes.Internal, "record appliance reference")
		}
		return &transport.ReportJobResultResponse{Accepted: ok}, nil

	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown job outcome %q", req.Outcome)
	}
}

// allowedAgentJobKinds intersects what the agent asked for with what any agent is
// permitted to execute. An unknown kind is dropped silently rather than refused:
// a newer agent asking for a kind this control plane does not serve is a version
// skew, not an attack, and it should keep working on the kinds they share.
func allowedAgentJobKinds(enabled map[string]bool, requested []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, kind := range requested {
		kind = strings.TrimSpace(kind)
		if kind == "" || seen[kind] || !enabled[kind] {
			continue
		}
		seen[kind] = true
		out = append(out, kind)
	}
	return out
}

// partitionByAgentRole splits requested kinds into those the agent's roles permit
// and those they do not, preserving order so the refusal event names exactly what
// was asked for.
func partitionByAgentRole(roles []string, kinds []string) (permitted, refused []string) {
	for _, kind := range kinds {
		if agentRolePermitsKind(roles, kind) {
			permitted = append(permitted, kind)
			continue
		}
		refused = append(refused, kind)
	}
	return permitted, refused
}

// AgentClaimableJobKinds turns operator configuration into the enabled set,
// dropping anything outside the allowlist. An operator cannot enable
// `ca.issue` or `notification.expiry` by writing it in a config file: those are
// the control plane's own effects, and moving them into the estate would put
// CA-adjacent work on a host.
func AgentClaimableJobKinds(configured []string) map[string]bool {
	out := map[string]bool{}
	for _, kind := range configured {
		kind = strings.TrimSpace(kind)
		if kind != "" && agentJobKindAllowlist[kind] {
			out[kind] = true
		}
	}
	// A71: enabling self-upgrade enables the functional self-check that
	// verifies it. The check redeems nothing, names no connector and is
	// pinned to one agent per row; asking an operator to enable it apart from
	// the upgrade would only make "verified" quietly mean less.
	if out[agentJobKindUpgrade] {
		out[relay.KindAgentSelfCheck] = true
	}
	// A210: enabling containment enables the recovery check that tells a
	// replacement preview whether the stopped listener can come back. It
	// changes nothing on the host, is pinned to one agent per row and reports
	// digests only; a stop without its check would leave the preview guessing.
	if out[relay.KindEndpointContain] {
		out[relay.KindEndpointRecoveryCheck] = true
	}
	// A host trusted to renew certificates may also confirm, read-only, that
	// an operator-installed certificate is served before managed renewal
	// begins. It changes nothing on the host and reports digests only.
	if out[agentJobKindEndpointRenew] {
		// A renewal with a key in an appliance's HSM ends with the removal of
		// the key before it; an agent's asking for that job also says that it
		// carries the code.
		out[connector.ApplianceHSMRemoveKind] = true
		out[relay.KindEndpointInstallationCheck] = true
		// An ordered rollout renews through the key home and these jobs.
		out[orderedrollout.JobOffer], out[orderedrollout.JobStep], out[orderedrollout.JobObserve] = true, true, true
	}
	// An agent that puts a certificate on its host looks at the listener afterwards. The
	// repeated look, for a listener that only the host can reach, asks for no more trust.
	if out[agentJobKindEndpointRenew] || out["connector.deploy"] || out[relay.KindEndpointVerify] {
		out[relay.KindEndpointLocalVerify] = true
	}
	return out
}

// recordAgentJobEvent appends claim/report evidence to the tenant's event log.
// Best-effort by design: failing to record the note must not fail the job the
// operator is waiting on, and the ledger row is the authoritative state either
// way.
// acceptExecutedReport closes the claim for work an agent says it performed.
//
// Extracted from ReportJobResult so each terminal outcome is one thing with a
// name. The switch above is the shape of the protocol; what each outcome means
// belongs beside itself.
func (a *agentService) acceptExecutedReport(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, req *transport.ReportJobResultRequest, now time.Time) (*transport.ReportJobResultResponse, error) {
	// A restore that was done is a fact about the server, also when the lease ran
	// out while the control plane was away. Nobody else took the job: record it.
	if err := a.store.RenewLapsedRestoreClaim(ctx, info.TenantID, agentID, req.JobID, req.Attempt, now, now.Add(agentJobDefaultLease)); err != nil {
		return nil, status.Errorf(codes.Unavailable, "keep the restore's claim: %v", err)
	}
	claim, held, err := a.store.AgentJobClaimForResult(ctx, info.TenantID, agentID, req.JobID, req.Attempt, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load agent job claim: %v", err)
	}
	if held && claim.Destination == agentJobKindUpgrade {
		// The rollout may have stopped since the agent last asked: its hand-over
		// is then only recorded, and the agent installs nothing.
		stopped, err := a.store.AgentUpgradeOrderStopped(ctx, info.TenantID, req.JobID)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "check the rollout of this order: %v", err)
		}
		held = !stopped
	}
	if !held {
		return a.acceptLateTerminalReceipt(ctx, info, agentID, req, now)
	}
	if a.outbox == nil {
		return nil, status.Error(codes.Internal, "agent job outbox completion is not configured")
	}
	if hostReprotectJob(claim) && req.Outcome != transport.JobOutcomeVerified {
		return a.refuseExecutedReportPermanently(ctx, info, agentID, claim, req, now,
			errors.New("CA re-protection requires a signed verified served-leaf readback"))
	}
	if req, err = a.takeHeldHSMReport(ctx, info, req); err != nil {
		return nil, err
	}

	if claim.Destination == relay.KindDiscoveryRun {
		recording, done, err := a.holdScanReport(ctx, info.TenantID, agentID, req, now)
		if err != nil {
			return nil, err
		}
		if done == nil {
			// Another send of this report has just ended. What it left decides this one.
			return a.acceptExecutedReport(ctx, info, agentID, req, now)
		}
		defer done()
		ctx = recording
	}

	if ingestErr := a.ingestExecutedReport(ctx, info, agentID, claim, req); ingestErr != nil {
		if claim.Destination == relay.KindWindowsLocalAccountsInventory && errors.Is(ingestErr, errWindowsLocalAccountReportRefused) {
			if err := a.recordWindowsLocalInventoryFailure(ctx, info, agentID, claim, req, "invalid_native_report"); err != nil {
				return nil, status.Error(codes.Unavailable, "local inventory refusal could not be retained")
			}
			return a.refuseExecutedReportPermanently(ctx, info, agentID, claim, req, now, ingestErr)
		}
		if claim.Destination == relay.KindWindowsDependentInventory && errors.Is(ingestErr, errServiceDependentReportRefused) {
			if err := a.recordServiceDependentFailure(ctx, info, claim, req, "invalid_native_report"); err != nil {
				return nil, status.Error(codes.Unavailable, "native inventory refusal could not be retained")
			}
			return a.refuseExecutedReportPermanently(ctx, info, agentID, claim, req, now, ingestErr)
		}

		if claim.Destination == relay.KindDiscoveryRun && errors.Is(ingestErr, segmentscan.ErrFindingCountMismatch) {
			return a.failInconsistentDiscoveryReport(ctx, info, agentID, claim, req, now)
		}
		if claim.Destination == relay.KindDiscoveryRun && errors.Is(ingestErr, segmentscan.ErrInvalidMCPFindings) {
			return a.failInvalidMCPDiscoveryReport(ctx, info, agentID, claim, req, now)
		}
		if claim.Destination == relay.KindRevocationProbe && errors.Is(ingestErr, errRevocationReportRefused) {
			return a.failRefusedRevocationReport(ctx, info, agentID, claim, req, now, ingestErr)
		}
		return a.resultNotRecorded(ctx, info, agentID, claim, req, now, ingestErr, "ingest signed agent result")
	}
	if err := a.recordCertificateCustodyFromJob(ctx, info, claim, req); err != nil {
		return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "record signed certificate custody")
	}
	if pqcCertificateJob(claim) {
		if a.recordPQCCertificateResult == nil {
			return nil, status.Error(codes.Internal, "PQC host certificate receiver is not configured")
		}
		if err := a.recordPQCCertificateResult(ctx, info.TenantID, agentID, claim, req,
			string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256); err != nil {
			return nil, status.Errorf(codes.Internal, "record signed PQC host certificate: %v", err)
		}
	}
	if claim.Destination == agentJobKindEndpointRenew && a.recordPQCCertificateRenewalResult != nil {
		if err := a.recordPQCCertificateRenewalResult(ctx, info.TenantID, agentID, claim, req,
			string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256); err != nil {
			return nil, status.Errorf(codes.Internal, "record signed PQC host renewal: %v", err)
		}
	}

	if receiptErr := a.recordAgentConnectorDelivery(ctx, info, claim, req); receiptErr != nil {
		return a.resultNotRecorded(ctx, info, agentID, claim, req, now, receiptErr, "record signed agent connector delivery")
	}
	if claim.Destination == agentJobKindEndpointRenew && a.completeHostRenewal != nil {
		if err := a.completeHostRenewal(ctx, info.TenantID, claim.Payload, req.Outcome, &store.RenewalAttempt{JobID: req.JobID, Attempt: req.Attempt}); err != nil {
			if lifecycleUndecided(err) {
				if a.logger != nil {
					a.logger.Warn("the lifecycle did not take the result of a finished host job yet; the agent sends the report again",
						slog.String("tenant_id", info.TenantID), slog.Int64("job_id", req.JobID), slog.Int("attempt", req.Attempt),
						slog.String("cause", err.Error()))
				}
				return nil, status.Error(codes.Unavailable, "the lifecycle could not take the result yet; retry the same report")
			}
			return a.refuseExecutedReportPermanently(ctx, info, agentID, claim, req, now, err)
		}
	}

	if err := a.recordExecutedReportResult(ctx, info, claim, req); err != nil {
		return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "record signed job result")
	}

	if err := a.recordVerifiedReceipt(ctx, info, req, claim.Destination, now); err != nil {
		return nil, status.Error(codes.Unavailable, "signed job receipt could not be stored; retry the same report")
	}
	if hostReprotectJob(claim) {
		if a.orch == nil || a.log == nil || req.EvidenceDigest == "" {
			return nil, status.Error(codes.Unavailable, "CA re-protection signed readback receiver is unavailable")
		}
		cutover, err := reprotect.AuthorizeVerifiedHostResult(ctx, a.store, a.log, info.TenantID,
			agentID, claim.IdempotencyKey, req.JobID, claim.Payload, req.CredentialFingerprint, req.Attempt)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "CA re-protection result could not be bound to its reviewed plan: %v", err)
		}
		// The receipt ID names the job by the tenant's reference (C0543); the
		// validator resolves it to the number the agent signed and compares that
		// with the statement, so no raw row ID is written.
		signed := jobReceiptStatement(info, req)
		cutover.ReceiptStatement = string(signed.Canonical())
		cutover.ReceiptSignature = base64.StdEncoding.EncodeToString(req.Signature)
		cutover.ReceiptSignerFingerprint = info.FingerprintSHA256
		if err := a.orch.RecordCertificateReprotectionCutover(ctx, info.TenantID, cutover); err != nil {
			return nil, status.Errorf(codes.Unavailable, "CA re-protection cutover could not be recorded: %v", err)
		}
		if err := reprotect.RecordVerifiedHostCompletion(ctx, a.store, a.log, info.TenantID, cutover); err != nil {
			return nil, status.Errorf(codes.Unavailable, "CA re-protection completion could not be recorded: %v", err)
		}
	}
	// Closing the exact claim and retiring its outbox intent is ONE durable
	// transition. A crash before it leaves the claim retryable; after it, both
	// claim and delivery are terminal. The outbox also records circuit success.
	ok, err := a.outbox.CompleteAgentJobClaim(ctx, info.TenantID, agentID, req.JobID, req.Attempt, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "complete agent job claim: %v", err)
	}
	if !ok {
		return &transport.ReportJobResultResponse{Accepted: false}, nil
	}
	// Retirement is durable before run completion. If recording is interrupted,
	// the host rotation recovery worker derives the same result from retained receipts.
	if claim.Destination == agentJobKindEndpointRenew {
		if err := a.recordHostRotationResult(ctx, info.TenantID, req.JobID); err != nil && !errors.Is(err, errHostRotationLookupPending) {
			return nil, status.Errorf(codes.Internal, "record retired host rotation: %v", err)
		}
	}
	a.recordExecutedReportObservations(ctx, info, agentID, claim, req, now)
	return &transport.ReportJobResultResponse{Accepted: true}, nil
}

// recordExecutedReportResult records the answers that a job's receipt is: a restore and a
// target test. It runs before the claim is retired, so that the agent sends the report
// again when the answer could not be stored.
func (a *agentService) recordExecutedReportResult(ctx context.Context, info mtls.PeerCertInfo,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error {
	switch {
	case claim.Destination == "connector.test" && a.recordDryRun != nil:
		// D5: a dry run's whole output is its plan. C0487: the receipt names the
		// connector and target the control plane queued, never the ones the agent
		// says it tested.
		if plan, ok := dryRunPlanForJob(claim.Payload, req.Detail, info.CommonName); ok {
			return a.recordDryRun(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, plan)
		}
	case claim.Destination == "connector.rollback" && a.recordRollback != nil:
		// D4: the receipt is written from the job payload rather than from the
		// agent's report, so an agent cannot name another target as fact. An executed
		// report may carry the closed legacy-object phrase (A45).
		return a.recordRollbackFromJob(ctx, info.TenantID, info.CommonName, req.JobID, req.Attempt,
			claim.IdempotencyKey, req.Outcome, strings.TrimSpace(req.Detail))
	}
	return nil
}

// scanRecordTimeout bounds how long recording one scan's report may take, and
// scanResendWait how long a second send of the same report waits for it.
const (
	scanRecordTimeout = 5 * time.Minute
	scanResendWait    = 15 * time.Second
)

// holdScanReport lets a scan's report be recorded to its end. A report of many findings can take
// longer than the few seconds the agent waits for the answer. Ending the work with that wait left
// the findings written and the run "running" until the job was offered again, so the recording
// keeps going and the claim is extended for it. A second send meanwhile waits; when the first has
// ended, both the function that ends the hold and the error are nil.
func (a *agentService) holdScanReport(ctx context.Context, tenantID, agentID string,
	req *transport.ReportJobResultRequest, now time.Time) (context.Context, func(), error) {
	key := tenantID + "/" + strconv.FormatInt(req.JobID, 10)
	ended := make(chan struct{})
	if first, busy := a.scansRecording.LoadOrStore(key, ended); busy {
		wait, stop := context.WithTimeout(ctx, scanResendWait)
		defer stop()
		select {
		case <-first.(chan struct{}):
			return nil, nil, nil
		case <-wait.Done():
			return nil, nil, status.Error(codes.Unavailable, "this scan report is still being recorded; send it again shortly")
		}
	}
	recording, cancel := context.WithTimeout(context.WithoutCancel(ctx), scanRecordTimeout)
	done := func() {
		cancel()
		a.scansRecording.Delete(key)
		close(ended)
	}
	if _, err := a.store.ExtendAgentJobClaim(recording, tenantID, agentID, req.JobID, req.Attempt, now, now.Add(scanRecordTimeout)); err != nil {
		done()
		return nil, nil, status.Error(codes.Unavailable, "the job claim could not be extended; send the report again")
	}
	return recording, done, nil
}

// failInconsistentDiscoveryReport retains the signed original, then closes
// its exact claim as failed. A malformed report can never become a successful
// discovery, but it also cannot hold the agent's one encrypted pending slot
// forever after a crash or an older agent bug.
func (a *agentService) failInconsistentDiscoveryReport(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest,
	now time.Time) (*transport.ReportJobResultResponse, error) {
	return a.failRefusedDiscoveryReport(ctx, info, agentID, claim, req, now, "discovery_findings_count_mismatch")
}

func (a *agentService) failInvalidMCPDiscoveryReport(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest,
	now time.Time) (*transport.ReportJobResultResponse, error) {
	return a.failRefusedDiscoveryReport(ctx, info, agentID, claim, req, now, "discovery_mcp_observation_invalid")
}

func (a *agentService) failRefusedDiscoveryReport(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest,
	now time.Time, reason string) (*transport.ReportJobResultResponse, error) {
	if err := a.recordVerifiedReceipt(ctx, info, req, claim.Destination, now); err != nil {
		return nil, status.Error(codes.Unavailable, "signed discovery receipt could not be stored; retry the same report")
	}
	ok, err := a.store.FailAgentJobTerminally(ctx, info.TenantID, agentID, req.JobID, req.Attempt, reason, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "fail inconsistent discovery job: %v", err)
	}
	if ok {
		failed := map[string]any{"agent": info.CommonName, "job_id": req.JobID, "detail": reason, "outcome": strings.TrimSpace(req.Outcome)}
		a.attachJobReceipt(failed, info, req)
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.failed", failed)
		if a.logger != nil {
			a.logger.Warn("signed discovery report was refused; no findings imported and exact job failed",
				slog.String("tenant_id", info.TenantID), slog.Int64("job_id", req.JobID), slog.String("reason", reason))
		}
	}
	return &transport.ReportJobResultResponse{Accepted: ok}, nil
}

// failRefusedRevocationReport closes a revocation probe whose signed report can
// never validate (B13-7). Returning an error instead left the agent holding a
// report it must deliver before claiming anything else, so one bad report
// stopped the relay's whole job lane. The receipt is kept, the exact job fails
// terminally, and the scheduler's next hourly sweep asks again.
func (a *agentService) failRefusedRevocationReport(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest,
	now time.Time, cause error) (*transport.ReportJobResultResponse, error) {
	const reason = "revocation_report_refused"
	if err := a.recordVerifiedReceipt(ctx, info, req, claim.Destination, now); err != nil {
		return nil, status.Error(codes.Unavailable, "signed revocation receipt could not be stored; retry the same report")
	}
	ok, err := a.store.FailAgentJobTerminally(ctx, info.TenantID, agentID, req.JobID, req.Attempt, reason, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "fail refused revocation probe: %v", err)
	}
	if ok {
		failed := map[string]any{"agent": info.CommonName, "job_id": req.JobID, "detail": reason, "outcome": strings.TrimSpace(req.Outcome)}
		a.attachJobReceipt(failed, info, req)
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.failed", failed)
		if a.logger != nil {
			a.logger.Warn("signed revocation probe report can never validate; nothing recorded and the exact job failed",
				slog.String("tenant_id", info.TenantID), slog.Int64("job_id", req.JobID), slog.String("reason", reason),
				slog.String("cause", cause.Error()))
		}
	}
	return &transport.ReportJobResultResponse{Accepted: ok}, nil
}

// recordExecutedReportObservations runs only after the exact agent claim has
// been durably retired. The verified receipt is already stored before retirement;
// these callbacks add audit and verification observations.
func (a *agentService) recordExecutedReportObservations(ctx context.Context, info mtls.PeerCertInfo, agentID string,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest, now time.Time) {
	destination := claim.Destination
	// The receipt travels WITH the event, not beside it. An event that says
	// an agent executed a deploy, with the agent's own signature over that
	// exact claim in the same row, is checkable by anyone later. Store the
	// signature and the statement it covers: without the statement a reader
	// has to reconstruct the signed bytes from other columns and trust their
	// own reconstruction, which is the sort of verification nobody performs.
	executed := map[string]any{
		"agent": info.CommonName, "job_id": req.JobID, "kind": destination,
		"evidence_digest": req.EvidenceDigest,
	}
	if destination == "connector.rollback" {
		var rollback struct {
			Connector              string `json:"connector"`
			Target                 string `json:"target"`
			TargetID               string `json:"target_id"`
			PredecessorFingerprint string `json:"predecessor_fingerprint"`
			SuccessorFingerprint   string `json:"successor_fingerprint"`
			RequiredAgentID        string `json:"required_agent_id"`
			RequiredAgentRole      string `json:"required_agent_role"`
		}
		if json.Unmarshal(claim.Payload, &rollback) == nil {
			executed["connector"] = rollback.Connector
			executed["target"] = rollback.Target
			executed["target_id"] = rollback.TargetID
			executed["predecessor_fingerprint"] = rollback.PredecessorFingerprint
			executed["successor_fingerprint"] = rollback.SuccessorFingerprint
			executed["required_agent_id"] = rollback.RequiredAgentID
			executed["required_agent_role"] = rollback.RequiredAgentRole
		}
	}
	a.attachJobReceipt(executed, info, req)
	a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.executed", executed)
	// D2 + D4: the deploy applied and the listener is not serving it. That is
	// the one condition under which a rollback is unambiguously the right
	// response, and it is the decision D4's executed re-bind was waiting for.
	// Opt-in per target — see maybeAutoRollbackAfterVerifyFailure.
	if req.Outcome == transport.JobOutcomeVerifyFailed && (destination == "connector.deploy" || destination == agentJobKindEndpointRenew) {
		a.maybeAutoRollbackAfterVerifyFailure(ctx, info.TenantID, agentID, claim, req.CredentialFingerprint)
	}
}

// recordAgentConnectorDelivery turns an accepted agent attempt into the same
// tenant-scoped delivery timeline fact the control-plane connector worker
// emits. The connector, target, identity, fingerprint, outbox row, and key all
// come from the server-owned sealed job. The agent contributes only a signed
// outcome and its certificate-bound name.
//
// Legacy opaque test/upgrade rows cannot be decoded into connector authority;
// they keep their signed job receipt but do not manufacture a connector row.
func (a *agentService) recordAgentConnectorDelivery(
	ctx context.Context,
	info mtls.PeerCertInfo,
	claim store.AgentJobResultClaim,
	req *transport.ReportJobResultRequest,
) error {
	if claim.Destination != "connector.deploy" && claim.Destination != agentJobKindEndpointRenew {
		return nil
	}
	switch strings.TrimSpace(req.Outcome) {
	case transport.JobOutcomeExecuted, transport.JobOutcomeVerified, transport.JobOutcomeVerifyFailed, transport.JobOutcomeFailed:
		// Executed proves delivery. A verification failure still proves the
		// write/reload happened; it says the listener did not serve the expected
		// identity afterward. Failed attempts are visible too, but never claim
		// delivery or offer a rollback reference for a write that is unproven.
	default:
		return nil
	}
	intent, rollback := deployIntentForVerificationReceipt(claim.Payload)
	if rollback || strings.TrimSpace(intent.Connector) == "" {
		return nil
	}
	if a.orch == nil {
		return errors.New("agent connector delivery projection is not configured")
	}
	fingerprint := strings.TrimSpace(intent.Fingerprint)
	if claim.Destination == agentJobKindEndpointRenew {
		// First host issuance has no fingerprint when it is queued: the key and
		// CSR do not exist until the agent executes the job. The terminal report's
		// credential fingerprint is inside the detached agent signature and was
		// already accepted by the custody projector above, so it is the
		// authoritative public identifier for this delivery.
		fingerprint = strings.TrimSpace(req.CredentialFingerprint)
	}
	failed := strings.TrimSpace(req.Outcome) == transport.JobOutcomeFailed
	if fingerprint == "" && !failed {
		return errors.New("agent connector delivery has no signed credential fingerprint")
	}
	var identityID *string
	if value := strings.TrimSpace(intent.IdentityID); value != "" {
		identityID = &value
	}
	reason := "agent_delivered"
	receiptStatus := servedstatus.ConnectorDelivered
	detail := "delivered by enrolled agent " + info.CommonName
	rollbackRef := "restore previous certificate for " + intent.Target
	switch strings.TrimSpace(req.Outcome) {
	case transport.JobOutcomeVerified:
		reason = "agent_delivered_and_verified"
	case transport.JobOutcomeVerifyFailed:
		reason = "agent_delivered_verification_failed"
	case transport.JobOutcomeFailed:
		reason, receiptStatus, rollbackRef = store.AgentFailureReported, servedstatus.ConnectorFailed, ""
		// A failed report can precede signing entirely. Neither an unbound
		// agent-supplied fingerprint nor a planned leaf proves it was delivered.
		fingerprint = ""
		detail = "attempt failed on enrolled agent " + info.CommonName + "; delivery is not confirmed"
		if safe := a.agentDetailForHistory(ctx, info.TenantID, agentRowID(info.TenantID, info.CommonName), req); safe != "" {
			safe, err := a.withOwnReason(ctx, info.TenantID, req.JobID, safe)
			if err != nil {
				return err
			}
			detail += ": " + safe
		}
	}
	adopted := ""
	if !failed {
		var err error
		if adopted, err = a.recordAdoptedHostPredecessor(ctx, info, intent, fingerprint, req); err != nil {
			return err
		}
	}
	receiptID := evidenceID("connector-delivery", info.TenantID, claim.IdempotencyKey, req.JobID)
	receiptKey, outboxID := claim.IdempotencyKey, outboxPtr(req.JobID)
	if failed && a.store != nil {
		// An attempt that did not get as far as the installation says nothing about
		// what an earlier attempt of this job put on the host. It gets its own receipt.
		installed, err := a.store.JobInstalledCertificate(ctx, info.TenantID, req.JobID)
		if err != nil {
			return err
		}
		if installed {
			receiptKey = fmt.Sprintf("%s:failed-attempt:%d", claim.IdempotencyKey, req.Attempt)
			receiptID, outboxID = evidenceID("connector-delivery", info.TenantID, receiptKey, req.JobID), nil
		}
	}
	warn := false
	if failed && a.store != nil && identityID != nil && refusalNeedsPerson(detail) {
		var err error
		if warn, err = a.refusalIsDue(ctx, info.TenantID, *identityID, claim.Destination, req); err != nil {
			return err
		}
	}
	if !failed {
		note, err := softwareKeyNote(ctx, a.store, info.TenantID, intent.TargetID)
		if err != nil {
			return err
		}
		detail += note
	}
	eventKey := fmt.Sprintf("%s:attempt:%d", claim.IdempotencyKey, req.Attempt)
	eventID, err := a.retainedEvidenceID(ctx, "connector-delivery-agent-event", info.TenantID, eventKey, req.JobID)
	if err != nil {
		return err
	}
	_, err = a.orch.RecordConnectorDeliveryWithEventID(ctx, info.TenantID, eventID, store.ConnectorDeliveryReceipt{
		ID: receiptID, OutboxID: outboxID, IdentityID: identityID,
		// endpoint.renew is the agent job kind, not an operator-facing delivery
		// destination. Both first host issuance and later renewal are certificate
		// deliveries and belong to the same identity-bound connector.deploy
		// timeline the lifecycle selector consumes.
		Destination: "connector.deploy", Connector: intent.Connector, Target: intent.Target,
		BoundTargetID: intent.TargetID, CommandQueuedAt: claim.QueuedAt,
		Fingerprint: fingerprint, Status: receiptStatus,
		Attempts: req.Attempt, Reason: reason,
		Detail:             detail,
		RollbackRef:        rollbackRef,
		IdempotencyKey:     receiptKey,
		AdoptedPredecessor: adopted,
	})
	if err != nil {
		return err
	}
	if warn {
		a.warnRefusedInstallation(ctx, info.TenantID, *identityID, intent.Target, req.JobID, detail)
	}
	// A host's own renewal job moves the lifecycle itself (completeHostRenewal).
	if claim.Destination == "connector.deploy" && identityID != nil {
		if err := followDelivery(ctx, a.orch, a.store, a.outbox, info.TenantID, deliveryOutcome{identityID: *identityID,
			fingerprint: fingerprint, delivered: !failed, unverified: req.Outcome == transport.JobOutcomeVerifyFailed,
			told: true, detail: detail}); err != nil {
			return err
		}
	}
	if (req.Outcome != transport.JobOutcomeVerified && req.Outcome != transport.JobOutcomeVerifyFailed) || req.EvidenceDigest == "" {
		return nil
	}
	// Admission already validated this exact report. Record verification after
	// delivery, but before the claim is retired. Stable IDs make retries converge.
	var report relay.EndpointVerifyReport
	if err := decodeStrictJSON([]byte(req.Detail), &report); err != nil || len(report.Results) != 1 {
		return errors.New("admitted deployment verification cannot be decoded")
	}
	result := report.Results[0]
	verified := deploymentVerificationReceipt(intent, result.Transcript, result.Detail, result.ApplianceReadback)
	verified.BoundTargetID, verified.CommandQueuedAt = intent.TargetID, claim.QueuedAt
	verified.ID = evidenceID("connector-verification", info.TenantID, claim.IdempotencyKey, req.JobID)
	// The delivery row owns the unique outbox correlation. Verification is a
	// separate historical fact, linked by its stable ID and :verified key.
	verified.Attempts = req.Attempt
	verified.IdempotencyKey = claim.IdempotencyKey + ":verified"
	eventID, err = a.retainedEvidenceID(ctx, "connector-verification-event", info.TenantID, eventKey, req.JobID)
	if err != nil {
		return err
	}
	_, err = a.orch.RecordConnectorDeliveryWithEventID(ctx, info.TenantID,
		eventID, verified)
	return err
}

// gatewaySessionEndBudget bounds the seal a gateway's session-end report starts.
const gatewaySessionEndBudget = 2 * time.Minute

// endGatewaySession records a gateway's report that it ended a session and
// seals the recording. The work runs on a context detached from the agent's
// RPC but bounded, so a gateway that cancels or abandons its call cannot stop
// the seal between its object write and its event (C0503).
func (a *agentService) endGatewaySession(ctx context.Context, tenantID string, payload []byte, detail string, attempt int) error {
	sealCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewaySessionEndBudget)
	defer cancel()
	return a.recordGatewaySessionEnded(sealCtx, tenantID, payload, detail, attempt)
}

// ingestExecutedReport applies structured observations before closing the
// lease. A failed or interrupted projection leaves the durable claim retryable.
// Receivers derive stable event IDs from the outbox key, so partial retries
// converge before the outbox intent becomes terminal.
func (a *agentService) ingestExecutedReport(
	ctx context.Context,
	info mtls.PeerCertInfo,
	agentID string,
	claim store.AgentJobResultClaim,
	req *transport.ReportJobResultRequest,
) error {
	var ingestErr error
	if a.recordMigrationResult == nil {
		if _, handled, decodeErr := decodeMigrationReceiptClaim(claim.Destination, claim.Payload); decodeErr != nil {
			ingestErr = decodeErr
		} else if handled {
			ingestErr = errors.New("migration result receiver is not configured")
		}
	} else {
		_, ingestErr = a.recordMigrationResult(ctx, info.TenantID, agentID, claim.Destination,
			claim.IdempotencyKey, req.Attempt, claim.Payload, req.Outcome, req.Detail, req.EvidenceDigest,
			req.CredentialFingerprint)
	}
	if ingestErr != nil {
		return ingestErr
	}
	if isRolloutJob(claim.Destination) {
		if a.rolloutJobReport == nil {
			return errors.New("ordered rollout result receiver is not configured")
		}
		return a.rolloutJobReport(ctx, info.TenantID, claim.Destination, claim.Payload, req.Detail, false)
	}
	switch claim.Destination {
	case relay.KindWindowsDependentRotation:
		return a.ingestServiceDependentRotation(ctx, info, agentID, claim, req)
	case relay.KindWindowsLocalAccountRotation, relay.KindWindowsLocalAccountRestore:
		return a.ingestWindowsLocalRotation(ctx, info, agentID, claim, req)
	case relay.KindWindowsLocalAccountsInventory:
		return a.ingestWindowsLocalInventory(ctx, info, agentID, claim, req)
	case relay.KindWindowsDependentInventory:
		return a.ingestServiceDependentInventory(ctx, info, agentID, claim, req)
	case sshtrustrollout.Destination:
		return a.recordSSHTrustFleetResult(ctx, info, claim, req)
	case relay.KindPQCPosture, relay.KindPQCPostureRollback:
		if a.recordPQCPostureResult == nil {
			return errors.New("PQC host posture result receiver is not configured")
		}
		return a.recordPQCPostureResult(ctx, info.TenantID, agentID, claim, req,
			string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256)
	case relay.KindEndpointContain:
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("containment result needs a terminal executed report")
		}
		var intent relay.ContainmentIntent
		var result relay.ContainmentReport
		if err := decodeStrictJSON(claim.Payload, &intent); err != nil {
			return err
		}
		if err := decodeStrictJSON([]byte(req.Detail), &result); err != nil {
			return err
		}
		if err := relay.ValidateContainmentReport(intent, result, req.EvidenceDigest); err != nil {
			return err
		}
		return a.recordEndpointContainmentResult(ctx, info, claim, req, result)
	case relay.KindEndpointPurge:
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("purge result needs a terminal executed report")
		}
		var intent relay.PurgeIntent
		var result relay.PurgeReport
		if err := decodeStrictJSON(claim.Payload, &intent); err != nil {
			return err
		}
		if err := decodeStrictJSON([]byte(req.Detail), &result); err != nil {
			return err
		}
		if err := relay.ValidatePurgeReport(intent, result, req.EvidenceDigest); err != nil {
			return err
		}
		return a.recordEndpointPurgeResult(ctx, info, claim, req, result)
	case relay.KindEndpointRecoveryCheck:
		return a.recordEndpointRecoveryCheckResult(ctx, info, claim, req)
	case relay.KindEndpointInstallationCheck:
		return a.recordInstallationCheckResult(ctx, info, claim, req)
	case relay.KindConnectorRightSize:
		return a.ingestRightSizeReport(ctx, info.TenantID, claim, req)
	case relay.KindTrustDistribute:
		return a.recordDistrustRemovalResult(ctx, info, claim, req)
	case relay.KindConnectorTakedown:
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("takedown result needs a terminal executed report")
		}
		var intent relay.TakedownIntent
		var result relay.TakedownReport
		if err := decodeStrictJSON(claim.Payload, &intent); err != nil {
			return err
		}
		if err := decodeStrictJSON([]byte(req.Detail), &result); err != nil {
			return err
		}
		if err := relay.ValidateTakedownReport(intent, result, req.EvidenceDigest); err != nil {
			return err
		}
		return a.recordConnectorTakedownResult(ctx, info, claim, req, result)
	case "connector.deploy", "connector.rollback", agentJobKindEndpointRenew:
		if req.Outcome != transport.JobOutcomeVerified && req.Outcome != transport.JobOutcomeVerifyFailed {
			return nil
		}
		if pqcCertificateRollbackJob(claim) {
			if a.recordPQCCertificateRollbackResult == nil {
				return errors.New("PQC host certificate rollback receiver is not configured")
			}
			return a.recordPQCCertificateRollbackResult(ctx, info.TenantID, agentID, claim, req,
				string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256)
		}
		if a.recordDeployVerification == nil {
			return errors.New("deployment verification receiver is not configured")
		}
		return a.recordDeployVerification(ctx, info.TenantID, info.CommonName, claim, req)
	case relay.KindEndpointVerify, relay.KindEndpointLocalVerify:
		if a.recordEndpointVerification == nil {
			return errors.New("endpoint verification receiver is not configured")
		}
		attemptKey := fmt.Sprintf("%s:attempt:%d", claim.IdempotencyKey, req.Attempt)
		return a.recordEndpointVerification(ctx, info.TenantID, info.CommonName, attemptKey,
			claim.Payload, req.Detail, req.EvidenceDigest)
	case agentJobKindCMDBSync:
		if a.recordCMDBSync == nil {
			return errors.New("CMDB result receiver is not configured")
		}
		return a.recordCMDBSync(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, req.Detail)
	case agentJobKindMDMSync:
		if a.recordMDMSync == nil {
			return errors.New("MDM result receiver is not configured")
		}
		return a.recordMDMSync(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, req.Detail)
	case relay.KindTicketStatus:
		// P13: decisions only from a report checked against its read.
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("ticket status result needs a terminal executed report")
		}
		return a.recordTicketStatus(ctx, info.TenantID, claim.Payload, req.Detail)
	case relay.KindTicketNote:
		// P13-L1: a work note is done only when its report matches it.
		if req.Outcome != transport.JobOutcomeExecuted {
			return nil
		}
		return recordTicketNote(claim.Payload, req.Detail)
	case agentJobKindTicketSync:
		if a.recordTicketSync == nil {
			return errors.New("ticket result receiver is not configured")
		}
		return a.recordTicketSync(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, req.Detail)
	case relay.KindADCSDatabase:
		// A162: the CA database read's counts; the rows stay on the relay.
		if a.recordADCSDatabase == nil {
			return errors.New("CA database result receiver is not configured")
		}
		return a.recordADCSDatabase(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, req.Detail)
	case relay.KindADCSForestRead:
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("a forest read result needs a terminal executed report")
		}
		return a.recordADCSForestPage(ctx, info.TenantID, info.CommonName, claim.Payload, req.Detail)
	case relay.KindADCSRevoke:
		// A162: the revocation's report is checked against its job before the
		// job closes; the revocation's own delivery records it.
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("AD CS revocation result needs a terminal executed report")
		}
		return validateADCSRevokeResult(info.TenantID, info.CommonName, claim.Payload, req.Detail)
	case relay.KindADCSDecide:
		// N1: the decision is recorded only from a report checked against its
		// job: the exact relay, the same request, read back as decided.
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("AD CS decision result needs a terminal executed report")
		}
		return a.recordADCSDecisionResult(ctx, info.TenantID, info.CommonName, claim.Payload, req.Detail)
	case relay.KindMDMCheckIn:
		// N9: the check-in is recorded only from a report checked against its
		// job: the exact relay, the same MDM and device, accepted by the MDM.
		if req.Outcome != transport.JobOutcomeExecuted {
			return errors.New("MDM check-in result needs a terminal executed report")
		}
		return a.recordMDMCheckInResult(ctx, info.TenantID, info.CommonName, claim.Payload, req.Detail)
	case relay.KindAccessGatewayADDesktopSession, relay.KindAccessGatewayDesktopSession, relay.KindAccessGatewaySession, relay.KindAccessGatewayRulesSession, relay.KindAccessGatewaySSHRulesSession, relay.KindAccessGatewayMySQLRulesSession, relay.KindAccessGatewayRedisRulesSession, relay.KindAccessGatewayMongoRulesSession, relay.KindAccessGatewayClickHouseRulesSession, relay.KindAccessGatewayNetDeviceSession, relay.KindAccessGatewayNetDeviceRulesSession, relay.KindAccessGatewayWebSession:
		// A254: the gateway reports how a session ended; the session itself
		// is ended by its deadline and revocation, not by this report. A255:
		// the report is recorded, acknowledging a termination.
		if err := validateGatewaySessionReport(claim.Payload, req.Detail); err != nil {
			return err
		}
		if a.recordGatewaySessionEnded == nil || req.Outcome != transport.JobOutcomeExecuted {
			return nil
		}
		return a.endGatewaySession(ctx, info.TenantID, claim.Payload, req.Detail, req.Attempt)
	case relay.KindDiscoveryRun, sshcollection.Destination, inspectiondiscovery.Destination, relay.KindADCSInventory, relay.KindADCSNestedGroups, relay.KindADCSEndpointProbe:
		return a.ingestDiscoveryJobReport(ctx, info, claim, req)
	case relay.KindRevocationProbe:
		if a.recordRevocationHealth == nil {
			return errors.New("revocation health result receiver is not configured")
		}
		return a.recordRevocationHealth(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, req.Detail, req.EvidenceDigest)
	case "connector.test", agentJobKindUpgrade, relay.KindAgentSelfCheck, connector.ApplianceHSMRemoveKind:
		// A removal of HSM keys is recorded from the report before this point.
		//
		// Nothing to apply before the lease closes: the signed receipt and the
		// observations recorded after it (recordExecutedReportObservations) are
		// the whole record.
		return nil
	default:
		// A kind with no case here was never given an ingest step; accepting
		// its report would close the job with its result unrecorded.
		return fmt.Errorf("%w %q", errUnknownAgentJobKind, claim.Destination)
	}
}

// errUnknownAgentJobKind refuses an executed report for a kind
// ingestExecutedReport does not name.
var errUnknownAgentJobKind = errors.New("server: no ingest step for agent job kind")

// ingestRightSizeReport is the connector.right_size stage of ingestExecutedReport
// (A64): the relay's signed report is validated against the queued intent and
// the evidence digest before it becomes the operation's terminal receipt.
func (a *agentService) ingestRightSizeReport(ctx context.Context, tenantID string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error {
	if req.Outcome != transport.JobOutcomeExecuted {
		return errors.New("right-size result needs a terminal executed report")
	}
	var intent relay.RightSizeIntent
	var result relay.RightSizeReport
	if err := json.Unmarshal(claim.Payload, &intent); err != nil {
		return err
	}
	if err := decodeStrictJSON([]byte(req.Detail), &result); err != nil {
		return err
	}
	if err := relay.ValidateRightSizeReport(intent, result, req.EvidenceDigest); err != nil {
		return err
	}
	if a.recordRightSize == nil {
		return errors.New("right-size receipt receiver is unavailable")
	}
	return a.recordRightSize(ctx, tenantID, req.JobID, req.Attempt, claim.Payload, &result, "")
}

// acceptFailedReport releases — or permanently retires — work an agent could not
// perform.

// refuseExecutedReportPermanently ends a host lifecycle job whose completed
// world effect the control plane cannot accept — for example the identity's
// owner has no current attestation, so issued->deployed is refused after the
// agent already installed the certificate.
//
// Before this, the report was answered with a gRPC error. The agent discards
// report errors (the claim lease is its safety net), the lease lapsed, the job
// was re-offered on the next poll, and every re-execution generated a new key,
// a new CSR and a new certificate from the customer's CA: an unbounded issuance
// loop with nothing in the console or the log to explain it. The effect has
// already happened, so the right terminal state is a failed job with a closed
// reason, the retained receipt and event, and a WARN with routing metadata. An
// operator fixes the cause (re-attest the owner) and re-runs the lifecycle on
// purpose instead of the fleet doing it by accident.
func (a *agentService) refuseExecutedReportPermanently(ctx context.Context, info mtls.PeerCertInfo, agentID string,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest, now time.Time, cause error) (*transport.ReportJobResultResponse, error) {
	const reason = "lifecycle_transition_refused"
	if err := a.recordVerifiedReceipt(ctx, info, req, claim.Destination, now); err != nil {
		return nil, status.Error(codes.Unavailable, "signed job receipt could not be stored; retry the same report")
	}
	if err := a.recordAgentLifecycleRefusal(ctx, info, claim, req, reason, cause); err != nil {
		return nil, status.Error(codes.Unavailable, "refused lifecycle outcome could not be recorded; retry the same report")
	}
	if a.logger != nil {
		a.logger.Warn("host lifecycle job finished on the host but its lifecycle transition was refused; job failed terminally to stop re-execution",
			slog.String("tenant_id", info.TenantID), slog.Int64("job_id", req.JobID), slog.Any("attempt", req.Attempt),
			slog.String("outcome", strings.TrimSpace(req.Outcome)), slog.String("reason", reason), slog.String("cause", cause.Error()))
	}
	ok, err := a.store.FailAgentJobTerminally(ctx, info.TenantID, agentID, req.JobID, req.Attempt, reason, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "fail refused host lifecycle job: %v", err)
	}
	if ok {
		failed := map[string]any{"agent": info.CommonName, "job_id": req.JobID, "detail": reason, "outcome": strings.TrimSpace(req.Outcome)}
		a.attachJobReceipt(failed, info, req)
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.failed", failed)
		if err := a.recordHostRotationResult(ctx, info.TenantID, req.JobID); err != nil && !errors.Is(err, errHostRotationLookupPending) {
			return nil, status.Errorf(codes.Internal, "record refused host rotation: %v", err)
		}
	}
	return &transport.ReportJobResultResponse{Accepted: ok}, nil
}

func (a *agentService) acceptFailedReport(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, req *transport.ReportJobResultRequest, now time.Time) (*transport.ReportJobResultResponse, error) {
	claim, held, err := a.store.AgentJobClaimForResult(ctx, info.TenantID, agentID, req.JobID, req.Attempt, now)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load failed agent job claim: %v", err)
	}
	if !held {
		return a.acceptLateTerminalReceipt(ctx, info, agentID, req, now)
	}
	if req, err = a.takeHeldHSMReport(ctx, info, req); err != nil {
		return nil, err
	}
	if claim.Destination == relay.KindWindowsDependentRotation {
		if err := a.ingestServiceDependentRotation(ctx, info, agentID, claim, req); err != nil {
			return nil, status.Error(codes.Unavailable, "native dependent failure observation could not be retained")
		}
	}
	// A268-O1: a host's uncertain, refused or not-applied rotation report is a
	// failed outcome and carries the signed observation the generation needs.
	if claim.Destination == relay.KindWindowsLocalAccountRotation || claim.Destination == relay.KindWindowsLocalAccountRestore {
		if err := a.ingestWindowsLocalRotation(ctx, info, agentID, claim, req); err != nil {
			return nil, status.Error(codes.Unavailable, "native local rotation observation could not be retained")
		}
	}
	if claim.Destination == relay.KindWindowsLocalAccountsInventory {
		if err := a.recordWindowsLocalInventoryFailure(ctx, info, agentID, claim, req, "agent_execution_failed"); err != nil {
			return nil, status.Error(codes.Unavailable, "local inventory failure could not be retained")
		}
	}
	if claim.Destination == relay.KindWindowsDependentInventory {
		if err := a.recordServiceDependentFailure(ctx, info, claim, req, "agent_execution_failed"); err != nil {
			return nil, status.Error(codes.Unavailable, "native inventory failure could not be retained")
		}
	}
	// The run of an ordered rollout says why its key home failed, in the agent's
	// words; the lifecycle below only hears that it failed.
	if claim.Destination == agentJobKindEndpointRenew && a.keyHomeFailed != nil {
		if err := a.keyHomeFailed(ctx, info.TenantID, claim.Payload, a.agentDetailForHistory(ctx, info.TenantID, agentID, req)); err != nil {
			return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "take the failed renewal into its run")
		}
	}
	migrationHandled, detail, err := a.recordFailedJobOutcome(ctx, info, agentID, claim, req)
	if err != nil {
		return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "record failed agent job outcome")
	}
	a.reportHeldKeyFailure(ctx, info, claim, req.JobID, detail)
	if err := a.recordRefusedKey(ctx, info.TenantID, claim, req); err != nil {
		return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "record where the key is held")
	}
	permanent, terminalReason := a.failedJobDisposition(ctx, info, claim, req, migrationHandled, detail)
	if claim.Destination == "connector.rollback" && a.recordRollback != nil {
		// The agent's reported detail is a closed-set reason for this kind, so it
		// classifies contact. It is not free text and is not rendered as the
		// agent's words.
		if err := a.recordRollbackFromJob(ctx, info.TenantID, info.CommonName, req.JobID, req.Attempt, claim.IdempotencyKey,
			transport.JobOutcomeFailed, strings.TrimSpace(req.Detail)); err != nil {
			return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "record failed restore result")
		}
	}
	if err := a.recordVerifiedReceipt(ctx, info, req, claim.Destination, now); err != nil {
		return nil, status.Error(codes.Unavailable, "signed job receipt could not be stored; retry the same report")
	}
	// The run hears before the job is closed, as for an executed one: a job that
	// is closed while its run still waits is never answered.
	if isRolloutJob(claim.Destination) && a.rolloutJobReport != nil {
		if err := a.rolloutJobReport(ctx, info.TenantID, claim.Destination, claim.Payload, req.Detail, true); err != nil {
			return a.resultNotRecorded(ctx, info, agentID, claim, req, now, err, "take the failed rollout job into its run")
		}
	}
	var ok bool
	var releaseErr error
	if permanent {
		// C0483: a reason that is still the agent's raw text is redacted the
		// way the event log is (a credential-bearing attempt gets the closed
		// marker) and capped before it reaches outbox.last_error.
		if reported, _ := transport.SplitHostDetail(req.Detail); terminalReason == strings.TrimSpace(reported) {
			if claim.Destination == relay.KindMDMCheckIn {
				// The check-in's failure reason is the operator-facing
				// answer by design (N9); it is still secret-redacted and
				// capped.
				terminalReason = boundedTerminalReason(redactAgentDetail(req.Detail))
			} else {
				terminalReason = boundedTerminalReason(a.agentDetailForHistory(ctx, info.TenantID, agentID, req))
			}
		}
		ok, releaseErr = a.store.FailAgentJobTerminally(ctx, info.TenantID, agentID, req.JobID, req.Attempt, terminalReason, now)
	} else {
		ok, releaseErr = a.store.ReleaseAgentJob(ctx, info.TenantID, agentID, req.JobID, req.Attempt, req.Detail, now)
	}
	if releaseErr != nil {
		return nil, status.Errorf(codes.Internal, "release agent job: %v", releaseErr)
	}
	if ok && !permanent && claim.Destination == agentJobKindEndpointRenew && a.parkKeyHomeJob != nil {
		a.parkKeyHomeJob(ctx, info.TenantID, claim.IdempotencyKey, claim.Payload)
	}
	if ok && permanent && claim.Destination == agentJobKindEndpointRenew {
		// A host renewal that ended before delivering closes its run now. If
		// this fails, the recovery worker derives the same result from history.
		if err := a.recordHostRotationResult(ctx, info.TenantID, req.JobID); err != nil && !errors.Is(err, errHostRotationLookupPending) && a.logger != nil {
			a.logger.Warn("record failed host rotation", slog.String("tenant_id", info.TenantID), slog.Int64("job_id", req.JobID), slog.String("error", err.Error()))
		}
	}

	if ok {
		history := a.agentDetailForHistory(ctx, info.TenantID, agentID, req)
		a.logFailedJob(info, claim, req, history, permanent)
		failed := map[string]any{
			"agent": info.CommonName, "job_id": req.JobID,
			"detail": history,
		}
		// A failure receipt matters more than a success one, not less: it is
		// the record that says a machine tried and could not, and it is the
		// record somebody will dispute.
		a.attachJobReceipt(failed, info, req)
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.failed", failed)
	}
	return &transport.ReportJobResultResponse{Accepted: ok}, nil
}

// logFailedJob writes one line per failed attempt, so a renewal that keeps
// failing is visible in the server's own log and not only in the agent's.
// history is the detail the tenant's history keeps, already redacted.
func (a *agentService) logFailedJob(info mtls.PeerCertInfo, claim store.AgentJobResultClaim,
	req *transport.ReportJobResultRequest, history string, ended bool) {
	if a.logger == nil {
		return
	}
	intent, _ := deployIntentForVerificationReceipt(claim.Payload)
	a.logger.Warn("agent job attempt failed",
		slog.String("tenant_id", info.TenantID), slog.String("agent", info.CommonName), slog.String("kind", claim.Destination),
		slog.String("identity_id", intent.IdentityID), slog.String("target_id", intent.TargetID),
		slog.Int64("job_id", req.JobID), slog.Int("attempt", req.Attempt), slog.Bool("retries", !ended), slog.String("reason", history))
}

// recordFailedJobOutcome runs every per-kind receiver for a failed report
// before the claim is released: migration, PQC posture and certificate
// results, containment/purge/takedown, the identity timeline, host-managed
// renewal, CMDB and ticket pages. It returns whether a migration receiver
// handled the report and the trimmed detail the disposition stage keys on.
func (a *agentService) recordFailedJobOutcome(ctx context.Context, info mtls.PeerCertInfo, agentID string,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) (bool, string, error) {
	var err error
	migrationHandled := false
	if a.recordMigrationResult == nil {
		if _, handled, decodeErr := decodeMigrationReceiptClaim(claim.Destination, claim.Payload); decodeErr != nil {
			return false, "", fmt.Errorf("decode failed migration result: %w", decodeErr)
		} else if handled {
			return false, "", status.Error(codes.Internal, "migration result receiver is not configured")
		}
	} else {
		migrationHandled, err = a.recordMigrationResult(ctx, info.TenantID, agentID, claim.Destination,
			claim.IdempotencyKey, req.Attempt, claim.Payload, req.Outcome, req.Detail, req.EvidenceDigest,
			req.CredentialFingerprint)
		if err != nil {
			return false, "", fmt.Errorf("ingest signed failed migration result: %w", err)
		}
	}

	if claim.Destination == sshtrustrollout.Destination {
		if err := a.recordSSHTrustFleetResult(ctx, info, claim, req); err != nil {
			return false, "", status.Error(codes.Internal, "record SSH trust failure")
		}
	}
	phrase, _ := transport.SplitHostDetail(req.Detail)
	detail := strings.TrimSpace(phrase)
	if claim.Destination == relay.KindPQCPosture || claim.Destination == relay.KindPQCPostureRollback {
		if a.recordPQCPostureResult == nil {
			return false, "", status.Error(codes.Internal, "PQC host posture result receiver is not configured")
		}
		if err := a.recordPQCPostureResult(ctx, info.TenantID, agentID, claim, req,
			string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256); err != nil {
			return false, "", fmt.Errorf("ingest signed failed PQC host posture: %w", err)
		}
	}
	if err := a.recordFailedPQCCertificateResult(ctx, info, agentID, claim, req); err != nil {
		return false, "", err
	}
	if claim.Destination == relay.KindEndpointContain {
		if err := a.recordEndpointContainmentFailure(ctx, info, claim, req); err != nil {
			return false, "", fmt.Errorf("record failed endpoint containment: %w", err)
		}
	}
	if claim.Destination == relay.KindEndpointPurge {
		if err := a.recordEndpointPurgeFailure(ctx, info, claim, req); err != nil {
			return false, "", fmt.Errorf("record failed endpoint purge: %w", err)
		}
	}
	if claim.Destination == relay.KindConnectorTakedown {
		if err := a.recordConnectorTakedownFailure(ctx, info, claim, req); err != nil {
			return false, "", fmt.Errorf("record failed connector takedown: %w", err)
		}
	}
	if claim.Destination == relay.KindEndpointRecoveryCheck {
		if err := a.recordEndpointRecoveryCheckFailure(ctx, info, claim, req); err != nil {
			return false, "", fmt.Errorf("record failed recovery check: %w", err)
		}
	}
	if claim.Destination == relay.KindEndpointInstallationCheck {
		if err := a.recordInstallationCheckFailure(ctx, info, claim, req); err != nil {
			return false, "", fmt.Errorf("record failed installation check: %w", err)
		}
	}
	if err := a.recordDistrustRemovalFailure(ctx, info, claim, req); err != nil {
		return false, "", fmt.Errorf("record failed distrusted root removal: %w", err)
	}
	if claim.Destination == relay.KindConnectorRightSize && a.recordRightSize != nil {
		// A64: a relay's failure closes the operation; the operator re-runs the
		// playbook rather than the queue retrying a mutation the endpoint
		// already refused.
		if err := a.recordRightSize(ctx, info.TenantID, req.JobID, req.Attempt, claim.Payload, nil, strings.TrimSpace(req.Detail)); err != nil {
			return false, "", fmt.Errorf("record failed connector right-size: %w", err)
		}
	}
	// Keep the exact failed attempt in the identity timeline before releasing
	// its lease. A projection failure leaves the signed result retryable;
	// response loss reuses the same event ID instead of duplicating history.
	if err := a.recordAgentConnectorDelivery(ctx, info, claim, req); err != nil {
		return false, "", fmt.Errorf("record failed agent connector delivery: %w", err)
	}
	if claim.Destination == agentJobKindEndpointRenew && a.completeHostRenewal != nil {
		if err := a.completeHostRenewal(ctx, info.TenantID, claim.Payload, req.Outcome, &store.RenewalAttempt{JobID: req.JobID, Attempt: req.Attempt}); err != nil {
			return false, "", fmt.Errorf("record failed host-managed lifecycle: %w", err)
		}
	}
	if claim.Destination == inspectiondiscovery.Destination {
		if a.recordInspectionDiscovery == nil {
			return false, "", errors.New("inspection discovery failure receiver is unavailable")
		}
		if err := a.recordInspectionDiscovery(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, "", ""); err != nil {
			return false, "", err
		}
	}
	if claim.Destination == sshcollection.Destination {
		if a.recordSSHCollection == nil {
			return false, "", errors.New("SSH collection failure receiver is unavailable")
		}
		if err := a.recordSSHCollection(ctx, info.TenantID, info.CommonName, claim.IdempotencyKey, claim.Payload, "", ""); err != nil {
			return false, "", err
		}
	}
	if claim.Destination == agentJobKindCMDBSync {
		if a.recordCMDBSyncFailure == nil {
			return false, "", status.Error(codes.Internal, "CMDB failure receiver is not configured")
		}
		cmdbDetail := redactAgentDetail(detail)
		if cmdbDetail == "" {
			cmdbDetail = "cmdb relay attempt failed without a safe detail"
		}
		if err := a.recordCMDBSyncFailure(ctx, info.TenantID, claim.IdempotencyKey,
			claim.Payload, req.Attempt, time.Unix(req.IssuedAtUnix, 0).UTC(), cmdbDetail); err != nil {
			return false, "", fmt.Errorf("record CMDB page failure: %w", err)
		}
	}
	if claim.Destination == agentJobKindTicketSync {
		if a.recordTicketSyncFailure == nil {
			return false, "", status.Error(codes.Internal, "ticket failure receiver is not configured")
		}
		ticketDetail := redactAgentDetail(detail)
		if ticketDetail == "" {
			ticketDetail = "ticket relay attempt failed without a safe detail"
		}
		if err := a.recordTicketSyncFailure(ctx, info.TenantID, claim.IdempotencyKey,
			claim.Payload, req.Attempt, time.Unix(req.IssuedAtUnix, 0).UTC(), ticketDetail); err != nil {
			return false, "", fmt.Errorf("record ticket page failure: %w", err)
		}
	}
	return migrationHandled, detail, nil
}

// Only return a fixed public phrase for the exact matching failure and job
// kind. Do not retain any extra agent text after a credential redemption.
func deviceSaveFailure(kind, detail string) string {
	switch kind {
	case "connector.deploy", agentJobKindEndpointRenew, relay.KindConnectorRollback:
		switch detail {
		case transport.DeviceSaveBlocked:
			return transport.DeviceSaveBlocked
		case transport.DeviceSaveUnconfirmed:
			return transport.DeviceSaveUnconfirmed
		}
	case relay.KindConnectorTakedown:
		if detail == transport.DeviceSaveUnconfirmed {
			return transport.DeviceSaveUnconfirmed
		}
	}
	return ""
}

// failedJobDisposition decides whether a failed report retires the job or
// releases it for another attempt, and the terminal reason recorded when it
// retires.
func (a *agentService) failedJobDisposition(ctx context.Context, info mtls.PeerCertInfo, claim store.AgentJobResultClaim,
	req *transport.ReportJobResultRequest, migrationHandled bool, detail string) (bool, string) {
	// A rollback that can never succeed leaves the queue instead of being
	// retried forever. The claim path has no attempts predicate, so a
	// requeued job is re-claimed every poll — and each rollback attempt
	// redeems an appliance credential out of the seal. Retrying an
	// impossible operation would hold material outside the seal
	// indefinitely, which is exactly what single-use redemption exists to
	// prevent.
	// A failed containment report may follow an attempted stop whose after
	// probes could not complete. Re-executing it without an operator review
	// would repeat an ambiguous emergency action indefinitely.
	permanent := migrationHandled || isRolloutJob(claim.Destination) || claim.Destination == sshcollection.Destination ||
		claim.Destination == inspectiondiscovery.Destination || claim.Destination == relay.KindEndpointContain ||
		claim.Destination == relay.KindEndpointPurge || claim.Destination == relay.KindConnectorTakedown ||
		claim.Destination == relay.KindPQCPosture || claim.Destination == relay.KindPQCPostureRollback
	terminalReason := detail
	// The key in use stops the next attempt the same way. The renewal is held
	// until a new reading of the destination says otherwise.
	if reading, ok := keyRefusalFor(req); ok {
		return true, keyStorageRefused(reading)
	}
	// Never replay a device-wide save across an operator review boundary.
	// A new deployment or rollback must be authorized after reconciliation.
	if reason := deviceSaveFailure(claim.Destination, req.Detail); reason != "" {
		return true, reason
	}
	if claim.Destination == relay.KindEndpointContain {
		terminalReason = "containment_failed"
	}
	if claim.Destination == relay.KindEndpointPurge {
		terminalReason = "purge_failed"
	}
	if claim.Destination == relay.KindConnectorTakedown {
		terminalReason = "takedown_failed"
	}
	// A210: a failed recovery check is answered, not retried; the person
	// fixes the host profile and asks again.
	if claim.Destination == relay.KindEndpointRecoveryCheck {
		permanent, terminalReason = true, "recovery_check_failed"
	}
	// A failed installation check is answered, not retried; the operator
	// corrects the installation or destination and checks again.
	if claim.Destination == relay.KindEndpointInstallationCheck {
		permanent, terminalReason = true, "installation_check_failed"
	}
	if _, removal := distrustRemovalJob(claim); removal {
		// A refused or failed removal is reviewed by an operator, never
		// retried against the host's trust store unattended.
		permanent, terminalReason = true, "trust_anchor_removal_failed"
	}
	if claim.Destination == relay.KindConnectorRightSize {
		permanent, terminalReason = true, "right_size_failed"
	}
	// A162: a failed CA database read is answered with the relay's reason, not
	// retried; the operator fixes the relay or the CA and reads again.
	if claim.Destination == relay.KindADCSDatabase {
		permanent = true
	}
	// A failed forest page is answered, not retried: the forest shows as
	// unknown and the next read starts again.
	if claim.Destination == relay.KindADCSForestRead {
		permanent = true
	}
	// A162: a failed AD CS revocation attempt is answered, not reclaimed; the
	// revocation's own outbox delivery queues the next attempt on its backoff.
	if claim.Destination == relay.KindADCSRevoke {
		permanent = true
	}
	// N1: a failed AD CS decision ends with the relay's reason (the CA no longer
	// holds the request as pending, certutil refused); it is never retried on
	// its own, because the CA's state may have moved.
	if claim.Destination == relay.KindADCSDecide {
		permanent = true
	}
	// N9: a failed MDM check-in ends with the relay's reason (the MDM refused
	// it or could not be reached); it is never retried on its own — another
	// check-in is another approval.
	if claim.Destination == relay.KindMDMCheckIn {
		permanent = true
	}
	// A268-O1: a local rotation the host reported uncertain or never applied is
	// not re-delivered by the queue. The control plane queues an uncertain
	// generation's one recovery delivery itself, and a generation that was
	// never applied is settled. A refusal is released, so a busy or
	// interrupted host tries again.
	if claim.Destination == relay.KindWindowsLocalAccountRotation || claim.Destination == relay.KindWindowsLocalAccountRestore {
		if report, err := hostaccounts.DecodeRotationReport([]byte(req.Detail)); err == nil {
			switch report.Status {
			case "uncertain":
				permanent, terminalReason = true, "local_rotation_uncertain"
			case "not_applied":
				permanent, terminalReason = true, "local_rotation_not_applied"
			}
		}
	}
	// A254: a gateway session that could not be held (its credential was not
	// redeemable, its deadline passed) is never retried: a new session is a
	// new approval.
	if relay.IsAccessGatewaySession(claim.Destination) {
		permanent = true
	}
	// A reclaimed host issuance whose retained key is gone cannot succeed on
	// any later attempt; requeueing it would claim the same job forever.
	if claim.Destination == agentJobKindEndpointRenew && detail == transport.HostRenewNoRetainedKeyDetail {
		permanent, terminalReason = true, store.OutboxLastErrorHostKeyNotRetained
	}
	// Another job's key holds the target's slot, so this job stopped before
	// creating a key. A later attempt of the same job could only meet the rule
	// above; end it now so the identity names the cause and Retry renewal
	// queues a fresh job that tells the agent which keys it may release.
	if claim.Destination == agentJobKindEndpointRenew && detail == transport.HostRenewSlotBusyDetail {
		permanent, terminalReason = true, store.OutboxLastErrorHostSlotBusy
	}
	// A host that refused the paths or the material, or has no profile for file deploys, refuses
	// them again on the next attempt. The job ends with that reason; a retry of the renewal
	// after the repair starts a new one.
	if claim.Destination == agentJobKindEndpointRenew && transport.HostRefusalAdvice(detail) != "" {
		permanent, terminalReason = true, store.OutboxLastErrorHostRefused
	}
	// One job has one certificate; once that has expired uninstalled, only a new
	// job can put a valid one on the host.
	if claim.Destination == agentJobKindEndpointRenew && detail == transport.HostRenewCertificateExpiredDetail {
		permanent, terminalReason = true, store.OutboxLastErrorHostCertificateExpired
	}
	if dest, derr := a.store.AgentJobDestination(ctx, info.TenantID, req.JobID); derr == nil &&
		dest == "connector.rollback" && transport.RollbackReasonIsPermanent(detail) {
		permanent = true
	}
	return permanent, terminalReason
}

// recordFailedPQCCertificateResult keeps the signed certificate outcome and
// its rollback lifecycle together before the failed claim is released.
func (a *agentService) recordFailedPQCCertificateResult(ctx context.Context, info mtls.PeerCertInfo,
	agentID string, claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error {
	if pqcCertificateJob(claim) {
		if a.recordPQCCertificateResult == nil {
			return status.Error(codes.Internal, "PQC host certificate receiver is not configured")
		}
		if err := a.recordPQCCertificateResult(ctx, info.TenantID, agentID, claim, req,
			string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256); err != nil {
			return status.Errorf(codes.Internal, "record failed PQC host certificate: %v", err)
		}
	}
	if !pqcCertificateRollbackJob(claim) {
		return nil
	}
	if a.recordPQCCertificateRollbackResult == nil {
		return status.Error(codes.Internal, "PQC host certificate rollback receiver is not configured")
	}
	if err := a.recordPQCCertificateRollbackResult(ctx, info.TenantID, agentID, claim, req,
		string(jobReceiptStatement(info, req).Canonical()), info.FingerprintSHA256); err != nil {
		return status.Errorf(codes.Internal, "record failed PQC host certificate rollback: %v", err)
	}
	if req.Outcome != transport.JobOutcomeVerified {
		return nil
	}
	if a.completePQCCertificateRollbackLifecycle == nil {
		return status.Error(codes.Internal, "PQC rollback lifecycle receiver is not configured")
	}
	if err := a.completePQCCertificateRollbackLifecycle(ctx, info.TenantID, claim.Payload); err != nil {
		return status.Errorf(codes.Internal, "record verified PQC rollback lifecycle: %v", err)
	}
	return nil
}

// receiptSkew bounds how far a receipt's own timestamp may sit from the
// server's clock.
//
// It is wide enough that ordinary drift on an unsynchronized host does not
// reject honest work, and narrow enough that a captured receipt cannot be held
// and replayed later in the day. A signature stays valid forever; this is what
// gives it an expiry.
const receiptSkew = 10 * time.Minute

// verifyJobReceipt checks that a terminal report was signed by the agent whose
// certificate is on this connection, over exactly the facts it is reporting.
//
// Everything identifying goes into the statement from the CERTIFICATE, not from
// the request: tenant and agent name. So there is no forged-receipt case to
// handle separately and no cross-tenant case to handle separately — both are
// the same check. A receipt signed by a different key does not verify. A receipt
// signed for a different tenant was signed over different bytes than the ones
// rebuilt here, and does not verify either. Fail-closed, with an audit event,
// because a rejected receipt is a security event whether it was an attack or a
// clock: somebody's agent believes it did work the ledger will not record.
func (a *agentService) verifyJobReceipt(ctx context.Context, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest, now time.Time) error {
	reject := func(reason string) error {
		a.recordAgentJobEvent(ctx, info.TenantID, "agent.job.receipt.rejected", map[string]any{
			"agent": info.CommonName, "job_id": req.JobID,
			"outcome": strings.TrimSpace(req.Outcome), "reason": reason,
			"agent_fingerprint": info.FingerprintSHA256,
		})
		// And into the read model, so a refusal is a number on the Operations
		// page rather than a line in a stream nobody replays. reason comes from
		// this closed set, never from the agent.
		//
		// Only for work this agent actually holds. The audit event above takes
		// every refusal unconditionally — it is the security record — but the
		// ledger drives an operator-facing count of refused work, and an agent
		// naming job ids it never claimed would fill that count with jobs that
		// do not exist.
		if a.store != nil {
			//
			// C0513: and only for the claim generation it holds now. The
			// attempt is part of the ledger key, so a report naming an
			// arbitrary attempt would otherwise add a row per number.
			if _, held, herr := a.store.AgentJobClaimForResult(ctx, info.TenantID,
				agentRowID(info.TenantID, info.CommonName), req.JobID, req.Attempt, now); herr == nil && held {
				_ = a.store.RecordAgentJobReceipt(ctx, info.TenantID, store.AgentJobReceipt{
					JobID: req.JobID, Attempt: req.Attempt, Agent: info.CommonName,
					Outcome: strings.TrimSpace(req.Outcome), State: store.AgentJobReceiptRejected,
					Reason: reason, SignerFingerprint: info.FingerprintSHA256, ObservedAt: now,
				})
			}
		}
		return status.Errorf(codes.PermissionDenied, "job receipt rejected: %s", reason)
	}
	if len(req.Signature) == 0 {
		return reject("unsigned")
	}
	if len(req.Signature) > 16<<10 {
		return reject("signature exceeds receipt limit")
	}
	if req.IssuedAtUnix <= 0 {
		return reject("no issued-at")
	}
	issued := time.Unix(req.IssuedAtUnix, 0).UTC()
	if delta := now.Sub(issued); delta > receiptSkew || delta < -receiptSkew {
		return reject("issued-at outside the accepted window")
	}
	statement := jobReceiptStatement(info, req)
	if err := statement.Validate(); err != nil {
		return reject("statement is not canonicalizable")
	}
	if err := mtls.VerifyStatement(info.LeafDER, statement.Canonical(), req.Signature); err != nil {
		return reject("signature does not verify against the presented certificate")
	}
	if reason := a.validateCertificateCustodyReceipt(ctx, info, req); reason != "" {
		return reject(reason)
	}
	return nil
}

func jobReceiptStatement(info mtls.PeerCertInfo, req *transport.ReportJobResultRequest) transport.JobReceiptStatement {
	record := custody.Record{}
	if req.Custody != nil {
		record = *req.Custody
	}
	// The agent signed the job ID it was given: the tenant-facing one. The
	// request here carries the row ID that stands for.
	signedJobID := agentWireJobID(info.TenantID, req.JobID)
	return transport.JobReceiptStatement{
		TenantID: info.TenantID, AgentCommonName: info.CommonName, JobID: signedJobID,
		Attempt: req.Attempt, Outcome: strings.TrimSpace(req.Outcome), EvidenceDigest: req.EvidenceDigest,
		DetailDigest: req.SignedDetailDigest(), CredentialFingerprint: req.CredentialFingerprint,
		Custody: record, AdoptedPredecessorFingerprint: strings.TrimSpace(req.AdoptedPredecessorFingerprint),
		IssuedAtUnix: req.IssuedAtUnix,
	}
}

// adoptedFromStranger reports whether a certificate found on the host belongs to an
// identity that the delivering one has nothing to do with. A replacement takes over the
// files of the identity it replaces, so that identity's certificate is its predecessor,
// and a rollback of the replacement restores it.
func (a *agentService) adoptedFromStranger(ctx context.Context, tenantID, identityID, fingerprint string) (bool, error) {
	bound, err := a.store.CertificateBoundToAnotherIdentity(ctx, tenantID, identityID, fingerprint)
	if err != nil || !bound {
		return bound, err
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return false, err
	}
	var attrs struct {
		Replaces string `json:"endpoint_replaces_identity_id"`
	}
	if len(identity.Attributes) > 0 {
		if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
			return false, err
		}
	}
	if attrs.Replaces == "" {
		return true, nil
	}
	return a.store.CertificateBoundToAnotherIdentity(ctx, tenantID, attrs.Replaces, fingerprint)
}

// recordAdoptedHostPredecessor records the pair a host agent found installed
// before its first deploy to the target and retained for rollback (A45). The
// signed fingerprint must match the public leaf that travels beside it; the
// leaf is recorded as an observation so the predecessor is named in the
// inventory and the rollback path can accept it. It returns the fingerprint
// the receipt records, or "" when the report carried no adoption, or adopted a
// certificate that belongs to another identity or shares no name with the
// delivered one.
func (a *agentService) recordAdoptedHostPredecessor(ctx context.Context, info mtls.PeerCertInfo,
	intent relay.DeployIntent, delivered string, req *transport.ReportJobResultRequest) (string, error) {
	fingerprint := strings.ToLower(strings.TrimSpace(req.AdoptedPredecessorFingerprint))
	if fingerprint == "" {
		return "", nil
	}
	if len(req.AdoptedPredecessorPEM) == 0 {
		return "", errors.New("adopted predecessor fingerprint arrived without its public leaf")
	}
	der, err := certinfo.LeafDER(req.AdoptedPredecessorPEM)
	if err != nil {
		return "", errors.New("adopted predecessor leaf does not parse")
	}
	leaf, err := certinfo.Inspect(der)
	if err != nil || strings.ToLower(leaf.SHA256Fingerprint) != fingerprint {
		return "", errors.New("adopted predecessor leaf does not match the signed fingerprint")
	}
	// A host serves an end-entity certificate. A CA certificate here would let the host
	// name an authority of its own, so it is not adopted; the delivery it reports stands.
	if leaf.IsCA {
		return "", nil
	}
	if ours, err := a.sharesADeliveredName(ctx, info.TenantID, delivered, leaf); err != nil || !ours {
		return "", err
	}
	if a.orch == nil {
		return "", errors.New("adopted predecessor recording is not configured")
	}
	// A pre-trstctl pair may already be in the inventory (discovered, or
	// delivered to another target); the receipt names it without re-recording.
	if known, err := a.store.GetCertificateByFingerprint(ctx, info.TenantID, fingerprint); err == nil {
		// A scan records a certificate without its bytes. Putting it back is checked
		// against them, so keep the ones the host read from the files it replaced.
		if len(known.CertificateDER) == 0 && a.orch != nil {
			eventID := orchestrator.DiscoveryRelayEventID(info.TenantID, "host-adopted:"+intent.TargetID, "certificate-bytes:"+fingerprint)
			if err := a.orch.RecordCertificateDERRecoveredWithEventID(ctx, info.TenantID, eventID, projections.CertificateDERRecovered{
				CertificateID: known.ID, Fingerprint: fingerprint, Method: store.DERRecoveredFromEndpoint,
				Evidence: "host-adopted:" + intent.TargetID, CertificateDER: der,
			}); err != nil {
				return "", fmt.Errorf("keep the adopted certificate's bytes: %w", err)
			}
		}
		if intent.IdentityID != "" {
			bound, err := a.adoptedFromStranger(ctx, info.TenantID, intent.IdentityID, fingerprint)
			if err != nil {
				return "", err
			}
			if bound {
				// The files at this path held the certificate of another identity, for example
				// of a site that was closed and is set up again. The delivery happened, so it is
				// recorded; the old certificate is not this identity's to restore or to revoke.
				return "", nil
			}
		}
		return fingerprint, nil
	} else if !store.IsNotFound(err) {
		return "", err
	}
	notBefore, notAfter := leaf.NotBefore, leaf.NotAfter
	if _, err := a.orch.RecordCertificate(ctx, info.TenantID, store.Certificate{
		Subject: leaf.Subject, SANs: leaf.Names(), Issuer: leaf.Issuer,
		Serial: leaf.SerialNumber, Fingerprint: fingerprint, KeyAlgorithm: leaf.KeyAlgorithm,
		NotBefore: &notBefore, NotAfter: &notAfter,
		DeploymentLocation: intent.Target, Source: store.HostAdoptedKeyPrefix + intent.Connector,
		ObservationOnly: true, CertificateDER: der, CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		IssuanceIdempotencyKey: store.HostAdoptedKeyPrefix + intent.TargetID + ":" + fingerprint,
	}); err != nil {
		return "", fmt.Errorf("record adopted predecessor: %w", err)
	}
	return fingerprint, nil
}

func (a *agentService) validateCertificateCustodyReceipt(ctx context.Context, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest) string {
	outcome := strings.TrimSpace(req.Outcome)
	if outcome != transport.JobOutcomeExecuted && outcome != transport.JobOutcomeVerified &&
		outcome != transport.JobOutcomeVerifyFailed {
		return ""
	}
	destination, err := a.store.AgentJobDestination(ctx, info.TenantID, req.JobID)
	if err != nil {
		return "certificate custody cannot be matched to the reported job"
	}
	if destination != agentJobKindEndpointRenew {
		return ""
	}
	if req.Custody == nil || strings.TrimSpace(req.CredentialFingerprint) == "" {
		return "certificate custody is required for a successful host renewal"
	}
	payload, _, err := a.store.AgentJobPayload(ctx, info.TenantID, req.JobID)
	if err != nil {
		return "certificate custody cannot be matched to the renewal job"
	}
	var intent RelayDeployIntent
	if err := decodeStrictJSON(payload, &intent); err != nil {
		return "certificate custody cannot be matched to the renewal connector"
	}
	origin := agentCSRKeyOrigin(intent)
	expected, err := relay.HostRenewCustody(intent.Connector, intent.KeyCustody, info.CommonName)
	if origin == custody.OriginAppliance {
		expected, err = relay.ApplianceRenewCustody(info.CommonName), nil
		if intent.NeedsApplianceHSM {
			expected.Exportable = custody.NonExportable
		}
	}
	if err != nil || *req.Custody != expected {
		return "certificate custody differs from the renewal connector and authenticated agent"
	}
	cert, err := a.store.GetCertificateByFingerprint(ctx, info.TenantID, req.CredentialFingerprint)
	if err != nil || cert.KeyOrigin != string(origin) ||
		cert.KeyGeneratedBy != info.CommonName ||
		!hostCSRKeyMatchesClaim(info.TenantID, cert.IssuanceIdempotencyKey, req.JobID, req.Attempt) {
		return "certificate custody names no certificate issued for this renewal attempt"
	}
	return ""
}

// The current signer keeps one CSR and issuance slot (0) for the durable job,
// even when the lease is reclaimed. A certificate signed by an older binary
// may use the exact current claim attempt instead. Both forms still bind the
// signed report's fingerprint to this job; another job or old claim cannot pass.
func hostCSRKeyMatchesClaim(tenantID, key string, jobID int64, attempt int) bool {
	// Whole segments in both key shapes (legacy raw job, tenant reference).
	if store.AgentCSRKeyMatches(tenantID, key, jobID, 0) {
		return true
	}
	return attempt > 0 && store.AgentCSRKeyMatches(tenantID, key, jobID, attempt)
}

// attachJobReceipt adds the verified receipt to an event payload.
//
// The statement is stored as the canonical bytes the agent actually signed,
// rebuilt from the certificate exactly as verifyJobReceipt rebuilt them, so a
// reader verifies what was signed rather than a paraphrase of it. The detail
// digest inside it is what lets an operator prove the failure text they are
// reading is the text the agent committed to — the text itself is stored
// separately and can be edited by anyone with database access; the digest
// cannot be edited to match without the agent's key.
func (a *agentService) attachJobReceipt(payload map[string]any, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest) {
	if len(req.Signature) == 0 {
		return
	}
	statement := jobReceiptStatement(info, req)
	payload["receipt_statement"] = string(statement.Canonical())
	payload["receipt_signature"] = base64.StdEncoding.EncodeToString(req.Signature)
	// The certificate fingerprint names WHICH key to verify against. An agent
	// re-enrolls and gets a new certificate; without this, a receipt signed by
	// the old one becomes unverifiable the moment the new one is issued.
	payload["receipt_signer_fingerprint"] = info.FingerprintSHA256
}

// recordRollbackFromJob reads the queued job's own payload and records the
// re-bind result from it.
//
// From the PAYLOAD, never from the agent's report. The payload is what this
// control plane queued; a receipt built from what an agent said would let an
// agent name a target it was never given and have that written into the
// tenant's evidence chain as fact.
func (a *agentService) recordRollbackFromJob(ctx context.Context, tenantID, agentName string, jobID int64, attempt int, idemKey, outcome, reason string) error {
	if a.store == nil || a.recordRollback == nil {
		return errors.New("restore result receiver is not configured")
	}
	payload, key, err := a.store.AgentJobPayload(ctx, tenantID, jobID)
	if err != nil {
		return err
	}
	if idemKey == "" {
		idemKey = key
	}
	return a.recordRollback(ctx, tenantID, agentName, jobID, attempt, idemKey, string(payload), outcome, reason)
}

// recordVerifiedReceipt stores the verified statement, signature and signer
// fingerprint before a claim is retired or released. A storage failure keeps
// the same claim retryable; reporting success without this evidence could strand
// lifecycle operations behind an unresolved remote executor.
func (a *agentService) recordVerifiedReceipt(ctx context.Context, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest, kind string, now time.Time) error {
	return a.recordVerifiedReceiptWithAudit(ctx, info, req, kind, now, nil)
}

func (a *agentService) recordVerifiedReceiptWithAudit(ctx context.Context, info mtls.PeerCertInfo,
	req *transport.ReportJobResultRequest, kind string, now time.Time, audit func(context.Context, store.AgentJobReceipt) (store.AgentJobReceipt, error)) error {
	if a.store == nil || len(req.Signature) == 0 {
		return errors.New("server: signed job receipt requires storage and a signature")
	}
	statement := jobReceiptStatement(info, req)
	return a.store.RecordAgentJobReceiptFromEvent(ctx, info.TenantID, store.AgentJobReceipt{
		JobID: req.JobID, Attempt: req.Attempt, Agent: info.CommonName, Kind: kind,
		Outcome: strings.TrimSpace(req.Outcome), State: store.AgentJobReceiptVerified,
		SignerFingerprint: info.FingerprintSHA256,
		Statement:         string(statement.Canonical()),
		Signature:         base64.StdEncoding.EncodeToString(req.Signature),
		ObservedAt:        now,
	}, audit)
}

// recordAgentLifecycleRefusal puts a refused lifecycle transition on the
// identity's delivery timeline. The host finished the job and its signed
// receipt is retained, but the identity never reached the state that job was
// meant to prove, so the timeline must not end on a verified delivery: the
// operator needs the cause (an unattested owner, a drifted policy) and the job
// id here, where the console and deployment evidence read.
func (a *agentService) recordAgentLifecycleRefusal(ctx context.Context, info mtls.PeerCertInfo,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest, reason string, cause error) error {
	if claim.Destination != "connector.deploy" && claim.Destination != agentJobKindEndpointRenew {
		return nil
	}
	intent, rollback := deployIntentForVerificationReceipt(claim.Payload)
	if rollback || strings.TrimSpace(intent.Connector) == "" || a.orch == nil {
		return nil
	}
	var identityID *string
	if value := strings.TrimSpace(intent.IdentityID); value != "" {
		identityID = &value
	}
	why := strings.TrimSpace(cause.Error())
	if len(why) > 400 {
		why = why[:400]
	}
	detail := fmt.Sprintf("enrolled agent %s completed job %d (%s) on the host, but the identity lifecycle refused the transition: %s. "+
		"The job will not run again; repair the cause, then deploy or renew again",
		info.CommonName, agentWireJobID(info.TenantID, req.JobID), strings.TrimSpace(req.Outcome), why)
	eventKey := fmt.Sprintf("%s:attempt:%d:refused", claim.IdempotencyKey, req.Attempt)
	eventID, err := a.retainedEvidenceID(ctx, "connector-delivery-refusal-event", info.TenantID, eventKey, req.JobID)
	if err != nil {
		return err
	}
	_, err = a.orch.RecordConnectorDeliveryWithEventID(ctx, info.TenantID,
		eventID, store.ConnectorDeliveryReceipt{
			ID:         evidenceID("connector-delivery-refusal", info.TenantID, claim.IdempotencyKey, req.JobID),
			IdentityID: identityID,
			// Same operator-facing destination as the delivery it follows, so the
			// lifecycle selector and the timeline read one connector.deploy story.
			Destination: "connector.deploy", Connector: intent.Connector, Target: intent.Target,
			Status: servedstatus.ConnectorFailed, Attempts: req.Attempt, Reason: reason, Detail: detail,
			IdempotencyKey: claim.IdempotencyKey + ":lifecycle-refused",
		})
	return err
}

func (a *agentService) recordCertificateCustodyFromJob(ctx context.Context, info mtls.PeerCertInfo,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error {
	if claim.Destination != agentJobKindEndpointRenew {
		return nil
	}
	if a.orch == nil || req.Custody == nil {
		return errors.New("host renewal custody projector is not configured")
	}
	statement := jobReceiptStatement(info, req)
	return a.orch.AttestCertificateCustody(ctx, info.TenantID, projections.CertificateCustodyAttested{
		Fingerprint: req.CredentialFingerprint,
		KeyOrigin:   string(req.Custody.Origin), KeyStorage: string(req.Custody.Storage),
		KeyExportable: string(req.Custody.Exportable), KeyGeneratedBy: req.Custody.GeneratedBy,
		Agent: info.CommonName, JobRef: projections.EventOutboxRef(info.TenantID, req.JobID), Attempt: req.Attempt,
		ReceiptStatement:         string(statement.Canonical()),
		ReceiptSignature:         base64.StdEncoding.EncodeToString(req.Signature),
		ReceiptSignerFingerprint: info.FingerprintSHA256,
	})
}

func pqcCertificateJob(claim store.AgentJobResultClaim) bool {
	if claim.Destination != agentJobKindEndpointRenew {
		return false
	}
	var intent RelayDeployIntent
	return json.Unmarshal(claim.Payload, &intent) == nil && intent.PQCRunID != ""
}

func hostReprotectJob(claim store.AgentJobResultClaim) bool {
	if claim.Destination != agentJobKindEndpointRenew {
		return false
	}
	var intent RelayDeployIntent
	return json.Unmarshal(claim.Payload, &intent) == nil &&
		(intent.ReprotectJobID != "" || intent.ReprotectPredecessorFingerprint != "" ||
			intent.ReprotectPredecessorSPKISHA256 != "" || intent.ReprotectTTLSeconds != 0)
}

func pqcCertificateRollbackJob(claim store.AgentJobResultClaim) bool {
	if claim.Destination != "connector.rollback" {
		return false
	}
	var intent relay.RollbackIntent
	return json.Unmarshal(claim.Payload, &intent) == nil && intent.PQCRunID != ""
}

func (a *agentService) recordAgentJobEvent(ctx context.Context, tenantID, eventType string, data map[string]any) {
	if a.log == nil && a.appendAuditEvent == nil {
		return
	}
	data = maskedAgentEventData(tenantID, data)
	body, err := json.Marshal(data)
	if err != nil {
		return
	}
	// A host that was refused may ask again as fast as it likes; its refusals are bounded too.
	if (eventType == "agent.jobs.role_refused" || eventType == "agent.job.receipt.rejected" || eventType == "agent.jobs.key_proof_refused") && a.store != nil {
		info, peerErr := peerInfo(ctx)
		if peerErr == nil {
			// A malformed receipt can carry a large attacker-chosen outcome. Keep
			// one bounded audit signal without retaining its untrusted contents.
			if len(body) > 4<<10 {
				var summary map[string]any
				if eventType == "agent.job.receipt.rejected" {
					// Job ID and reason are the closed, bounded fields an operator
					// needs to locate a refused receipt. Omit the agent-chosen outcome.
					summary = map[string]any{
						"agent": info.CommonName, "job_id": data["job_id"],
						"outcome": "[oversized omitted]", "reason": data["reason"],
						"agent_fingerprint": info.FingerprintSHA256,
					}
				} else {
					summary = map[string]any{
						"agent": info.CommonName, "roles": []string{"[omitted]"},
						"refused_kinds": []string{"[oversized omitted]"},
					}
				}
				body, err = json.Marshal(summary)
				if err != nil {
					return
				}
			}
			// One identical refusal per minute remains evidence; the second
			// bucket bounds novel refusals from one enrolled certificate too.
			digest := crypto.SHA256Hex(append(append([]byte(eventType), 0), body...))
			allowed, _, rateErr := a.store.RateLimitTake(ctx, tenantID,
				"agent:audit:repeat:"+info.FingerprintSHA256+":"+digest, 1, 1.0/60.0)
			if rateErr != nil || !allowed {
				return
			}
			allowed, _, rateErr = a.store.RateLimitTake(ctx, tenantID,
				"agent:audit:total:"+info.FingerprintSHA256, 16, 1.0/15.0)
			if rateErr != nil || !allowed {
				return
			}
		}
	}
	// The identity, time and actor are fixed before the first attempt (A65), so a
	// retry after an unacknowledged publish is the same JetStream message and the
	// stream's duplicate window, not a second record, answers it.
	event := events.Event{ID: events.NewID(), Type: eventType, TenantID: tenantID, Time: time.Now().UTC(), Data: body}
	if actor, ok := events.ActorFromContext(ctx); ok {
		event.Actor = &actor
	}
	appendEvent := a.appendAuditEvent
	if appendEvent == nil {
		appendEvent = a.log.Append
	}
	if _, err := appendEvent(ctx, event); err != nil {
		a.queueAgentAuditRetry(ctx, event, err)
	}
}

// GetKinds is the nil-safe read the handler uses.
func agentClaimKinds(req *transport.ClaimJobsRequest) []string {
	if req == nil {
		return nil
	}
	return req.Kinds
}

// agentJobPosture reads live job-ledger health for the operations surface (A1).
//
// It separates three things an empty queue could mean: the channel is not
// mounted at all, it is mounted but no kind is enabled, or it is mounted and
// enabled and the work has simply drained. An operator staring at zeros needs to
// know which.
func (s *Server) agentJobPosture(ctx context.Context) (api.AgentJobPosture, error) {
	out := api.AgentJobPosture{
		GeneratedAt: time.Now().UTC(),
		Served:      s.AgentChannelServed(),
		Queues:      []api.AgentJobQueue{},
	}
	svc, _ := s.agentSvc.(*bulkheadedAgentService)
	var enabled map[string]bool
	if svc != nil {
		if inner, ok := svc.next.(*agentService); ok {
			enabled = inner.claimableJobKinds
		}
	}
	for kind := range enabled {
		out.ClaimableKinds = append(out.ClaimableKinds, kind)
	}
	sort.Strings(out.ClaimableKinds)

	if s.store == nil {
		return out, nil
	}
	// Every allowlisted kind is reported, enabled or not: a kind that exists but
	// is switched off should read as switched off, not as absent.
	kinds := make([]string, 0, len(agentJobKindAllowlist))
	for kind := range agentJobKindAllowlist {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)

	// Credential custody first: how much material is outside the seal right now
	// is the number an operator most needs when relays hold credentials (A3).
	now := time.Now().UTC()
	if redemptions, redErr := s.store.AgentJobRedemptions(ctx, now); redErr == nil {
		out.Redemptions = api.AgentJobRedemptions{Live: redemptions.Live, Total: redemptions.Total}
		if redemptions.OldestLiveAt != nil {
			if age := int(now.Sub(*redemptions.OldestLiveAt).Seconds()); age > 0 {
				out.Redemptions.OldestLiveSeconds = age
			}
		}
	}

	// Receipt integrity (A1). It sits beside credential custody because the two
	// answer the same kind of question about the fabric: what is outside the
	// seal right now, and is what comes back trustworthy.
	if receipts, recErr := s.store.AgentJobReceiptSummary(ctx); recErr == nil {
		out.Receipts = api.AgentJobReceipts{
			Verified: receipts.Verified, Rejected: receipts.Rejected,
			LastRejectedReason: receipts.LastRejectedReason,
			LastRejectedAt:     receipts.LastRejectedAt,
		}
	}

	depths, err := s.store.AgentJobQueueDepths(ctx, kinds)
	if err != nil {
		return out, err
	}
	byKind := make(map[string]store.AgentJobQueueDepth, len(depths))
	for _, d := range depths {
		byKind[d.Destination] = d
	}
	for _, kind := range kinds {
		q := api.AgentJobQueue{Kind: kind, Enabled: enabled[kind]}
		if d, ok := byKind[kind]; ok {
			q.Pending, q.Claimed = d.Pending, d.Claimed
			if d.OldestUnclaimedAt != nil {
				if age := now.Sub(d.OldestUnclaimedAt.UTC()); age > 0 {
					q.OldestUnclaimedSeconds = int(age.Seconds())
				}
			}
		}
		out.Queues = append(out.Queues, q)
	}
	// A6: publish the same levels this read just computed, so the Prometheus
	// series and the Operations console can never disagree about what the fabric
	// is doing. Reusing the posture read rather than adding a second query also
	// means the metrics carry the same tenant-free shape the API surface does.
	s.agentMetrics.observeJobLedger(out)
	return out, nil
}

// projectClaimedJobPayload builds the envelope an agent actually receives.
//
// Connector jobs are projected to a reference-only intent: what to deploy and
// where, with every credential replaced by the name of a reference the agent can
// redeem for one attempt. Everything else passes through — no other job kind
// carries credential material, and rewriting their payloads would break A1's
// contract for no gain.
func (a *agentService) projectClaimedJobPayload(job store.AgentJob) ([]byte, error) {
	return a.projectClaimedJobPayloadContext(context.Background(), job)
}

func (a *agentService) projectClaimedJobPayloadContext(ctx context.Context, job store.AgentJob) ([]byte, error) {
	payload, err := a.projectJobIntent(ctx, job)
	if err != nil {
		return nil, err
	}
	if payload, err = a.withApplianceHSMPlan(ctx, job, payload); err != nil {
		return nil, err
	}
	return a.withSoftwareKeyPermission(ctx, job, payload)
}

func (a *agentService) projectJobIntent(ctx context.Context, job store.AgentJob) ([]byte, error) {
	if job.Destination == ticketintake.NoteJobKind {
		return a.nameTicketDecider(ctx, job)
	}
	if job.Destination == relay.KindADCSNestedGroups || job.Destination == relay.KindADCSEndpointProbe {
		if a.orch == nil {
			return nil, errors.New("AD CS nested source verifier is unavailable")
		}
		command, err := a.orch.BoundADCSNestedCommand(ctx, job.TenantID, job.IdempotencyKey, job.Payload)
		if err != nil {
			return nil, err
		}
		return json.Marshal(command)
	}

	if job.Destination == inspectiondiscovery.Destination {
		if a.orch == nil {
			return nil, errors.New("inspection discovery source verifier is unavailable")
		}
		command, err := a.orch.BoundInspectionCommand(ctx, job.TenantID, job.IdempotencyKey, job.Payload)
		if err != nil {
			return nil, err
		}
		return json.Marshal(command)
	}
	if job.Destination == sshcollection.Destination {
		if a.orch == nil {
			return nil, errors.New("SSH collection source verifier is unavailable")
		}
		command, err := a.orch.BoundSSHCollectionCommand(ctx, job.TenantID, job.IdempotencyKey, job.Payload)
		if err != nil {
			return nil, err
		}
		return json.Marshal(command)
	}
	if job.Destination == sshtrustrollout.Destination {
		return a.projectSSHTrustFleetClaim(ctx, job)
	}
	if job.Destination == relay.KindWindowsLocalAccountRotation || job.Destination == relay.KindWindowsLocalAccountRestore || job.Destination == relay.KindWindowsLocalAccountsInventory || job.Destination == relay.KindWindowsDependentInventory || job.Destination == relay.KindWindowsDependentRotation {
		return nil, errors.New("native inventory claim requires a certificate-bound host identity")
	}

	if job.Destination == relay.KindPQCPosture || job.Destination == relay.KindPQCPostureRollback {
		if a.openPQCPostureJob == nil {
			return nil, errors.New("PQC host posture job opener is not configured")
		}
		return a.openPQCPostureJob(ctx, job.TenantID, job.Destination, job.IdempotencyKey, job.Payload)
	}
	if job.Destination == agentJobKindEndpointRenew {
		// Older host jobs already pinned the target's reference-only config but
		// did not enumerate its management credentials. Project the names from
		// that immutable snapshot without changing the queued job or its policy.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(job.Payload, &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("decode host renewal intent")
		}
		refs, err := json.Marshal(collectSecretRefs(fields["target_config"]))
		if err != nil {
			return nil, err
		}
		fields["credential_refs"] = refs
		return json.Marshal(fields)
	}
	// D4: a rollback payload is a different shape and carries no key material by
	// construction — that is the whole reason it is executable. It is projected
	// separately so the predecessor fingerprint, which is the ONE thing a
	// rollback needs, is not dropped by a projection built for deploys.
	if job.Destination == "connector.rollback" {
		return projectRollbackIntent(job)
	}
	switch job.Destination {
	case "connector.deploy", "connector.test":
	default:
		// Every other kind's payload is already reference-only by construction:
		// a sweep names ranges, a revocation probe names URLs, an AD CS
		// inventory names a directory and a credential REFERENCE. None carries
		// material, so none needs projecting.
		return job.Payload, nil
	}
	intent, err := relayDeployIntentFromSealed(job)
	if err != nil {
		return nil, err
	}
	return json.Marshal(intent)
}

// agentDetailForHistory decides what an agent's own words may become in the
// tenant's permanent event log (epic A3).
//
// The rule is about what the agent was HOLDING, not about what it wrote. If this
// attempt redeemed a credential, the agent's free text is untrusted in a way no
// redactor can repair: an appliance password is short and word-shaped, so it is
// indistinguishable from ordinary prose, and an appliance that echoes it back in
// an error body would write it into history that cannot be wiped (AN-8). No
// entropy floor catches "hunter2-lab", and pretending otherwise would be the
// kind of control that reads as protection while providing none.
//
// A credential-bearing attempt records a closed-set marker instead. A known
// host-signing failure can retain its stage because its output is a fixed public
// string, not copied free text. Unknown text stays withheld. The redemption
// audit ref and evidence digest remain; a local transcript is not guaranteed.
//
// An attempt that redeemed nothing never held a secret to echo, so its detail
// flows through redaction as before.
// agentDetailForHistory is the part of an agent's detail that history keeps:
// the classified or redacted phrase, then the host's own bounded lines. An
// attempt that redeemed a credential keeps neither.
func (a *agentService) agentDetailForHistory(ctx context.Context, tenantID, agentID string, req *transport.ReportJobResultRequest) string {
	phrase, lines := transport.SplitHostDetail(req.Detail)
	kept := a.agentPhraseForHistory(ctx, tenantID, agentID, req, phrase)
	if kept == "" || kept == agentDetailCredentialBearing || len(lines) == 0 {
		return kept
	}
	for i := range lines {
		lines[i] = redactAgentDetail(lines[i])
	}
	return transport.JoinHostDetail(kept, lines)
}

func (a *agentService) agentPhraseForHistory(ctx context.Context, tenantID, agentID string, req *transport.ReportJobResultRequest, phrase string) string {
	// A stopped key change is a closed word and object names, checked field by
	// field, so it is kept for an attempt that redeemed a credential too.
	if reading, ok := keyRefusalFor(req); ok {
		return connector.KeyRefusalPhrase + ". " + reading.Words()
	}
	if a.store != nil {
		if req.Outcome == transport.JobOutcomeFailed && (phrase == transport.DeviceSaveBlocked || phrase == transport.DeviceSaveUnconfirmed) {
			kind, err := a.store.AgentJobDestination(ctx, tenantID, req.JobID)
			if reason := deviceSaveFailure(kind, phrase); err == nil && reason != "" {
				return reason
			}
		}
		if req.Outcome == transport.JobOutcomeFailed && phrase == transport.CSRValidityRefusalDetail {
			kind, err := a.store.AgentJobDestination(ctx, tenantID, req.JobID)
			if err == nil && kind == agentJobKindEndpointRenew {
				return k8stls.SigningValidityRefused
			}
		}
		// Old and current host agents send this exact static phrase when the
		// signing RPC returns no usable result. The CA may already have issued
		// a leaf, so do not claim that no certificate was minted. Require the
		// stored job kind and failed outcome; never trim, match a prefix or
		// append agent-supplied bytes to this public classification.
		if req.Outcome == transport.JobOutcomeFailed && phrase == "the control plane did not sign this host's request" {
			kind, err := a.store.AgentJobDestination(ctx, tenantID, req.JobID)
			if err == nil && kind == agentJobKindEndpointRenew {
				return k8stls.SigningResultUnavailable
			}
		}
		redeemed, err := a.store.AgentJobAttemptRedeemedCredential(ctx, tenantID, req.JobID)
		if err != nil || redeemed {
			// A classification error fails closed: unknown custody is treated as
			// credential-bearing.
			return agentDetailCredentialBearing
		}
	}
	return redactAgentDetail(phrase)
}

// redactAgentDetail strips secret-shaped material out of agent-supplied text
// before it becomes durable history.
//
// It deliberately uses only the secret redactor, NOT the PII redactor: an
// operator debugging a failed deploy needs to read "connect to
// lb-01.prod.internal:443 refused", and rewriting hostnames and addresses would
// turn the one field that explains a failure into noise. If the redactor still
// leaves secret-like material, the text is dropped entirely rather than stored —
// the same fail-closed stance the support bundle takes with a whole artifact.
func redactAgentDetail(detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return ""
	}
	if len(detail) > agentDetailMaxRunes {
		detail = detail[:agentDetailMaxRunes]
	}
	redacted := aimodel.DefaultRedactor(detail)
	if aimodel.ResidualSecret(redacted) {
		return agentDetailWithheld
	}
	return redacted
}

const (
	// agentDetailMaxRunes bounds how much agent-supplied text becomes durable.
	// An appliance that returns its whole configuration in an error body should
	// not be able to write it into the event log.
	agentDetailMaxRunes = 2048
	// agentDetailWithheld replaces text that still looks secret-bearing after
	// redaction. It is a closed-set marker, like the failure reasons.
	agentDetailWithheld = "withheld: agent detail still contained secret-like material after redaction"
	// agentDetailCredentialBearing replaces the detail of an attempt that
	// redeemed a credential. See agentDetailForHistory.
	agentDetailCredentialBearing = "withheld: this job redeemed credentials, so free-text failure details are not retained; inspect its failure reason, redemption audit record and attached evidence"
)

// leaseRemainingMillis is a lease's time left by this server's clock, at
// least one millisecond for a lease handed out (A227-L1): an agent schedules
// from it on its own monotonic clock instead of comparing wall clocks.
func leaseRemainingMillis(until time.Time) int64 {
	if remaining := time.Until(until).Milliseconds(); remaining > 0 {
		return remaining
	}
	return 1
}

// maxFailedDetailBytes bounds the free text of a failed report at the entry,
// before it is stored, parsed or signed over (C0483).
const maxFailedDetailBytes = 256 << 10

func checkFailedDetailSize(req *transport.ReportJobResultRequest) error {
	if req.Outcome == transport.JobOutcomeFailed && len(req.Detail) > maxFailedDetailBytes {
		return status.Error(codes.InvalidArgument, "failed-job detail is too large")
	}
	return nil
}

// maxTerminalReasonRunes bounds an agent-derived terminal failure reason.
const maxTerminalReasonRunes = 256

func boundedTerminalReason(reason string) string {
	if r := []rune(reason); len(r) > maxTerminalReasonRunes {
		return string(r[:maxTerminalReasonRunes])
	}
	return reason
}

// roleRefusalWindow is how long an identical role refusal stays recorded.
const roleRefusalWindow = time.Hour

// refusalWindow remembers when each refusal key was last recorded. It is
// bounded: past refusalWindowMax keys it forgets those older than the window,
// and if every key is fresh it starts over (a refusal is then recorded again,
// never lost).
type refusalWindow struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

const refusalWindowMax = 4096

// first reports whether key should be recorded now: the first time, or once
// the window has passed since it was last recorded.
func (w *refusalWindow) first(key string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if last, ok := w.seen[key]; ok && now.Sub(last) < roleRefusalWindow {
		return false
	}
	if w.seen == nil || len(w.seen) >= refusalWindowMax {
		kept := make(map[string]time.Time)
		for k, at := range w.seen {
			if now.Sub(at) < roleRefusalWindow && len(kept) < refusalWindowMax/2 {
				kept[k] = at
			}
		}
		w.seen = kept
	}
	w.seen[key] = now
	return true
}

// roleRefusalKey names one agent asking for one set of kinds with one role set.
func roleRefusalKey(tenantID, agent string, roles, refused []string) string {
	r := slices.Clone(roles)
	slices.Sort(r)
	k := slices.Clone(refused)
	slices.Sort(k)
	return tenantID + "\x00" + agent + "\x00" + strings.Join(r, ",") + "\x00" + strings.Join(k, ",")
}

// withOwnReason replaces the host's lines under a refused proof with the control plane's
// own reason, which the host's fixed phrase does not carry.
func (a *agentService) withOwnReason(ctx context.Context, tenantID string, jobID int64, detail string) (string, error) {
	phrase, _ := transport.SplitHostDetail(detail)
	if phrase != transport.HostHeldKeyRefusedDetail || a.store == nil {
		return detail, nil
	}
	reason, err := a.store.AgentJobRefusal(ctx, tenantID, jobID)
	if err != nil || reason == "" {
		return detail, err
	}
	return transport.JoinHostDetail(phrase, []string{reason}), nil
}
