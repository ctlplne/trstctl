// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// Channel is the slice of the agent channel a relay uses. It is an interface
// held here — not an import of the transport package — so this package stays
// testable without a gRPC server and so the agent core keeps its existing
// no-transport-import shape.
type Channel interface {
	// ClaimJobs leases work. The returned payloads are reference-only intents.
	ClaimJobs(ctx context.Context, kinds []string, limit, leaseSeconds int) ([]Job, error)
	// RedeemJobCredential redeems this attempt's material, once.
	RedeemJobCredential(ctx context.Context, jobID int64, attempt int) (map[string][]byte, error)
	// ReportJobResult reports the outcome. detail must never carry credential
	// material; the control plane withholds it from durable history anyway when
	// the attempt redeemed anything, but the relay does not rely on that.
	//
	// attempt is the claim generation the report belongs to. It travels because
	// the report is SIGNED over it (epic A1): without the attempt, a receipt for
	// one attempt at a job would verify against a later attempt at the same job
	// after a lease lapse requeued it.
	ReportJobResult(ctx context.Context, jobID int64, attempt int, outcome, detail, evidenceDigest string) (bool, error)
}

// CustodyReceiptChannel is the v2 report capability used only by
// host-generated certificate issuance. Keeping it separate preserves the v1
// report contract for every non-issuance executor while making a build that
// cannot sign custody fail before it generates a key.
type CustodyReceiptChannel interface {
	ReportJobResultWithCustody(ctx context.Context, jobID int64, attempt int, outcome, detail,
		evidenceDigest, credentialFingerprint string, record custody.Record) (bool, error)
}

// HostRenewReceiptChannel binds successful terminal-report recovery to the
// encrypted host key slot. A channel lacking this capability cannot safely
// start an ordinary host issuance with a durable rollback store.
type HostRenewReceiptChannel interface {
	ReportHostRenewResultWithCustody(ctx context.Context, jobID int64, attempt int, outcome, detail,
		evidenceDigest, credentialFingerprint string, record custody.Record,
		connectorName, targetID, payloadBinding string) (bool, error)
}

// AdoptionReceiptChannel reports a control-plane issued host deploy together
// with the pre-trstctl predecessor the first deploy adopted (A45).
type AdoptionReceiptChannel interface {
	ReportJobResultWithAdoption(ctx context.Context, jobID int64, attempt int, outcome, detail,
		evidenceDigest, adoptedFingerprint string, adoptedPEM []byte) (bool, error)
}

// HostRenewAdoptionReceiptChannel is HostRenewReceiptChannel plus the adopted
// predecessor (A45).
type HostRenewAdoptionReceiptChannel interface {
	ReportHostRenewResultWithAdoption(ctx context.Context, jobID int64, attempt int, outcome, detail,
		evidenceDigest, credentialFingerprint string, record custody.Record,
		connectorName, targetID, payloadBinding, adoptedFingerprint string, adoptedPEM []byte) (bool, error)
}

// Job is one claimed unit of work as the relay sees it.
type Job struct {
	LeaseExpiresUnix int64
	JobID            int64
	Kind             string
	Attempt          int
	Payload          []byte
	// ApplianceReference is the appliance's own reference for this job's key
	// request, recorded by an earlier attempt (A122); empty when none was.
	ApplianceReference string
	// LeaseDeadline is when the claim lapses on this host's clock (A227-L1):
	// the server's remaining lease added to when its answer arrived. Zero
	// from a server that sends no remaining time; LeaseUntil falls back then.
	LeaseDeadline time.Time
}

// Outcome values the relay reports.
const (
	OutcomeExecuted = "executed"
	OutcomeFailed   = "failed"
)

// ClaimableKinds are the job kinds the shared agent executor asks for. The
// server's row-level role and exact-agent demands decide whether this process
// receives host-local or network-relay work; the executor then independently
// refuses a connector it cannot run.
func ClaimableKinds() []string {
	kinds := claimableKinds()
	if attachedApplianceHSM() != nil {
		kinds = append(kinds, connector.ApplianceHSMRemoveKind)
	}
	return kinds
}

func claimableKinds() []string {
	return []string{
		"connector.deploy", "connector.test", KindConnectorRollback, KindWindowsLocalAccountsInventory, KindWindowsLocalAccountRotation, KindWindowsLocalAccountRestore, KindWindowsDependentInventory, KindWindowsDependentRotation,
		KindRevocationProbe, KindDiscoveryRun, KindADCSInventory, KindADCSNestedGroups, KindADCSEndpointProbe, KindSSHTrustCollect, KindInspectionDiscover, KindEndpointVerify,
		// I2: the CMDB read. Network-vantage work like the sweeps above; the
		// server's role gate refuses it to host agents.
		KindCMDBSync,
		// I5: the MDM read, for the on-prem Jamf the control plane cannot
		// reach. Same vantage rules as the CMDB read.
		KindMDMSync,
		// A162: the CA database read through certutil on a domain-joined
		// Windows relay; counts return, rows stay on the relay.
		KindADCSDatabase,
		// One page of a forest read for a migration across forests.
		KindADCSForestRead,
		// A162: AD CS revocation through certutil on the issuer's relay.
		KindADCSRevoke,
		// N1: approve or deny a pending AD CS request through certutil on the
		// issuer's relay, after trstctl's approval.
		KindADCSDecide,
		// N9: an approved device check-in at the MDM, on the schedule's relay.
		KindMDMCheckIn,
		KindTicketSync,
		// P13: ServiceNow change-request approvals for intake-opened requests.
		KindTicketStatus,
		// P13-L1: trstctl's decisions written back to the ticket as work notes.
		KindTicketNote,
		KindTrustDistribute,
		// A71: the post-upgrade functional check; every polling agent answers
		// the one pinned to it.
		KindAgentSelfCheck,
		// B2: host-generated renewal. Asked for by every agent and granted only
		// to host-role ones — the vantage gate is the server's, not the agent's,
		// which is why this list is not split by role. A network relay asking
		// for it is refused and the reach recorded, exactly as it already is for
		// the three network-only kinds above when a host agent asks.
		KindEndpointRenew,
		// The agent's part of an ordered rollout: a one-time key to receive a
		// copy, one phase at one destination, and one connection from here.
		orderedrollout.JobOffer, orderedrollout.JobStep, orderedrollout.JobObserve,
		KindEndpointContain,
		KindEndpointPurge,
		KindEndpointRecoveryCheck,
		KindEndpointInstallationCheck,
		KindEndpointLocalVerify,
		KindConnectorTakedown,
		KindPQCPosture, KindPQCPostureRollback,
		// A64: an entitlement right-size whose binding names a network relay.
		KindConnectorRightSize,
	}
}

// KindConnectorRightSize is the usage-backed entitlement reduction (A64): the
// relay redeems the binding's bearer token for one attempt, runs the shared
// mutate-and-readback conversation against the entitlement endpoint inside
// its segment, and reports the mutation evidence. Nothing is cached.
const KindConnectorRightSize = "connector.right_size"

// KindConnectorTest is the dry-run kind (epic D5): resolve everything a deploy
// needs, probe the target, describe what would change, mutate nothing.
const KindConnectorTest = "connector.test"

// KindConnectorRollback is the executed inverse: appliance object re-bind or
// host-agent local predecessor restore/reload/reverify.
//
// It is a separate kind from connector.deploy because an operator must be able
// to enable rolling back without enabling deploying, and because the payload is
// genuinely different — a rollback names a fingerprint and carries no
// certificate at all.
const KindConnectorRollback = "connector.rollback"

// RunOnce claims up to limit jobs, executes each, and reports. It returns how
// many it executed. One pass, no timers: the caller owns the schedule, so a
// relay's poll cadence stays with the agent's other loops rather than becoming
// a second scheduler with its own opinions.
func RunOnce(ctx context.Context, ch Channel, client *http.Client, limit, leaseSeconds int) (int, error) {
	return RunOnceWithHost(ctx, ch, client, connector.LocalOpsConfig{}, limit, leaseSeconds)
}

// RunOnceWithHost is RunOnce with a host exec profile, so one agent can serve
// both roles in a single pass (epic D1). A relay claims appliance work, a host
// agent claims file/exec work, and an agent granted both roles claims both —
// which is the topology the roles were designed to describe.
//
// An empty profile means this agent executes no host-local connectors, which is
// the correct default: without an operator-owned allowlist there is no
// authorized set of commands, and inventing one would be the failure mode the
// profile exists to prevent.
func RunOnceWithHost(
	ctx context.Context,
	ch Channel,
	client *http.Client,
	hostProfile connector.LocalOpsConfig,
	limit, leaseSeconds int,
) (int, error) {
	return RunOnceWithPlugins(ctx, ch, client, hostProfile, nil, limit, leaseSeconds)
}

// RunOnceWithPlugins is RunOnceWithHost plus this relay's verified third-party
// connectors (epic E4).
//
// A separate entry point rather than another parameter on the existing one:
// every caller that does not carry plugins keeps working unchanged, and a nil
// runtime is safe to interrogate, so the plugin path costs nothing where it is
// not configured.
func RunOnceWithPlugins(
	ctx context.Context,
	ch Channel,
	client *http.Client,
	hostProfile connector.LocalOpsConfig,
	plugins *PluginRuntime,
	limit, leaseSeconds int,
) (int, error) {
	return RunOnceWithSelfUpgrade(ctx, ch, client, hostProfile, plugins, nil, limit, leaseSeconds)
}

// RunOnceSelfUpgradeOnly claims NOTHING but this agent's own agent.upgrade
// jobs (epic A5). It exists for the agent that opted into self-upgrade without
// opting into relay or host execution: asking for connector kinds from a box
// with no exec profile would spend the queue's attempts proving it cannot do
// any of it.
func RunOnceSelfUpgradeOnly(ctx context.Context, ch Channel, selfUp *SelfUpgrade, limit, leaseSeconds int) (int, error) {
	if ch == nil {
		return 0, errors.New("relay: no channel")
	}
	if selfUp == nil {
		return 0, errors.New("relay: self-upgrade loop needs a SelfUpgrade config")
	}
	// A71: the post-upgrade self-check is claimed beside the upgrade itself,
	// so the same agent that took the order answers whether it still works.
	jobs, handed, err := claimBesideFetch(ctx, ch, selfUp, []string{KindAgentUpgrade, KindAgentSelfCheck}, limit, leaseSeconds)
	if err != nil {
		return 0, fmt.Errorf("relay: claim: %w", err)
	}
	if handed {
		return 1, nil
	}
	executed := 0
	for _, job := range jobs {
		if runJob(ctx, ch, nil, connector.LocalOpsConfig{}, nil, selfUp, nil, job) {
			executed++
		}
	}
	return executed, nil
}

// RunOnceWithSelfUpgrade is RunOnceWithPlugins plus this agent's own upgrade
// executor (epic A5).
//
// The kind is ASKED FOR only when selfUp is non-nil: an agent whose operator
// did not opt into self-upgrade never claims its own upgrade job, so the job
// sits unclaimed until the ring's grace expires and the campaign halts with
// silence — an actionable verdict naming the ring, rather than a binary
// replaced under an operator who never agreed to it.
func RunOnceWithSelfUpgrade(
	ctx context.Context,
	ch Channel,
	client *http.Client,
	hostProfile connector.LocalOpsConfig,
	plugins *PluginRuntime,
	selfUp *SelfUpgrade,
	limit, leaseSeconds int,
) (int, error) {
	return RunOnceWithSelfUpgradeAndHostRollback(ctx, ch, client, hostProfile, plugins, selfUp, nil, limit, leaseSeconds)
}

// RunOnceWithSelfUpgradeAndHostRollback is the host-agent runner.
// hostRollback is the machine-local encrypted predecessor ledger; passing nil
// preserves the library entry points used by network-only relays.
func RunOnceWithSelfUpgradeAndHostRollback(
	ctx context.Context,
	ch Channel,
	client *http.Client,
	hostProfile connector.LocalOpsConfig,
	plugins *PluginRuntime,
	selfUp *SelfUpgrade,
	hostRollback *HostRollbackStore,
	limit, leaseSeconds int,
) (int, error) {
	return RunOnceWithRoles(ctx, ch, client, hostProfile, plugins, selfUp, hostRollback, nil, limit, leaseSeconds)
}

// RunOnceWithRoles is the production runner: the assembled trstctl-agent
// passes its enrolled roles and supplies hostRollback whenever it executes
// host work or is a network relay. A host agent with no exec profile claims
// only its co-resident Envoy posture work and its self-check; a network relay
// keeps its whole claim set, since its store serves remote Envoy posture
// (A104) beside appliance work no exec profile governs.
func RunOnceWithRoles(
	ctx context.Context,
	ch Channel,
	client *http.Client,
	hostProfile connector.LocalOpsConfig,
	plugins *PluginRuntime,
	selfUp *SelfUpgrade,
	hostRollback *HostRollbackStore,
	roles []string,
	limit, leaseSeconds int,
) (int, error) {
	if ch == nil {
		return 0, errors.New("relay: no channel")
	}
	kinds := ClaimableKinds()
	if !ProfileGrantsHostWork(hostProfile) && hostRollback != nil && !slices.Contains(roles, mtls.AgentRoleNetwork) {
		// A host with no exec profile may still manage its co-resident Envoy
		// posture. Do not claim file/exec work it cannot perform — but it
		// still answers its post-upgrade self-check (A71).
		// The one connection from the clients' side needs no host authority either.
		kinds = []string{KindPQCPosture, KindPQCPostureRollback, KindAgentSelfCheck, orderedrollout.JobObserve}
		if len(hostProfile.WindowsLocalAccountWrites) > 0 {
			kinds = append(kinds, KindWindowsLocalAccountRotation, KindWindowsLocalAccountRestore)
		}
		if hostProfile.WindowsLocalAccountsInventory {
			kinds = append(kinds, KindWindowsLocalAccountsInventory)
		}
		if len(hostProfile.WindowsDependentSIDs) > 0 {
			kinds = append(kinds, KindWindowsDependentInventory)
		}
		if len(hostProfile.WindowsDependentWrites) > 0 {
			kinds = append(kinds, KindWindowsDependentRotation)
		}
	}
	if selfUp != nil {
		kinds = append(kinds, KindAgentUpgrade)
	}
	jobs, handed, err := claimBesideFetch(ctx, ch, selfUp, kinds, limit, leaseSeconds)
	if err != nil {
		return 0, fmt.Errorf("relay: claim: %w", err)
	}
	if handed {
		return 1, nil
	}
	executed := 0
	for _, job := range jobs {
		if runJob(ctx, ch, client, hostProfile, plugins, selfUp, hostRollback, job) {
			executed++
		}
	}
	return executed, nil
}

// runJob is one job's whole life. It reports true only when the deploy actually
// happened.
//
// Every failure path reports, so the job returns to the queue promptly rather
// than waiting out its lease: a relay that dies silently is indistinguishable
// from a slow one, and the difference matters to whoever is waiting for the
// certificate to land.
func runJob(ctx context.Context, ch Channel, client *http.Client, hostProfile connector.LocalOpsConfig, plugins *PluginRuntime, selfUp *SelfUpgrade, hostRollback *HostRollbackStore, job Job) bool {
	if hostRollback == nil {
		return dispatchJob(ctx, ch, client, hostProfile, plugins, selfUp, nil, job)
	}
	files := job
	if job.Kind == orderedrollout.JobStep {
		files = stepFiles(job)
	}
	var destination jobFiles
	_ = json.Unmarshal(files.Payload, &destination)
	hostProfile = hostRollback.destination(hostProfile, destination.Connector, destination.TargetID)
	switch job.Kind {
	case KindConnectorDeploy, KindEndpointRenew, KindConnectorRollback, connector.ApplianceHSMRemoveKind, KindPQCPosture, KindPQCPostureRollback, KindEndpointPurge, KindConnectorTakedown, orderedrollout.JobStep:
		return runWatched(hostProfile, hostRollback, files, func(profile connector.LocalOpsConfig) (bool, bool) {
			if job.Kind == orderedrollout.JobStep {
				return runRolloutStepWithFiles(ctx, ch, client, profile, hostRollback, job)
			}
			done := dispatchJob(ctx, ch, client, profile, plugins, selfUp, hostRollback, job)
			return done, done
		})
	}
	return dispatchJob(ctx, ch, client, hostProfile, plugins, selfUp, hostRollback, job)
}

func dispatchJob(ctx context.Context, ch Channel, client *http.Client, hostProfile connector.LocalOpsConfig, plugins *PluginRuntime, selfUp *SelfUpgrade, hostRollback *HostRollbackStore, job Job) bool {
	// A5: a self-upgrade redeems nothing — the artifact URL travels in the
	// payload and its sha256 is the trust anchor. Routed first because it is
	// the one kind whose executor is about to replace this process.
	if job.Kind == KindAgentUpgrade {
		return runSelfUpgrade(ctx, ch, selfUp, job)
	}
	// A71: the functional check after an upgrade redeems nothing either.
	if job.Kind == KindAgentSelfCheck {
		return runSelfCheck(ctx, ch, hostProfile, plugins, selfUp, job)
	}
	// A revocation probe carries a different payload and needs no credential at
	// all — it reads public distribution points. Routing it before the deploy
	// path keeps it from redeeming material it has no use for (R1).
	if job.Kind == KindWindowsDependentRotation {
		return runWindowsDependentRotation(ctx, ch, hostProfile, job)
	}
	if job.Kind == KindWindowsLocalAccountRotation || job.Kind == KindWindowsLocalAccountRestore {
		return runWindowsLocalAccountRotation(ctx, ch, hostProfile, job)
	}
	if job.Kind == KindWindowsLocalAccountsInventory {
		return runWindowsLocalAccountsInventory(ctx, ch, hostProfile, job)
	}
	if job.Kind == KindWindowsDependentInventory {
		return runWindowsDependentInventory(ctx, ch, hostProfile, job)
	}
	if job.Kind == KindRevocationProbe {
		return runRevocationProbe(ctx, ch, client, job)
	}
	// A segment sweep needs no credential either — it reads what hosts serve
	// publicly. Routing it before the deploy path keeps it from redeeming
	// material it has no use for (C2).
	if job.Kind == KindInspectionDiscover {
		return runInspectionDiscovery(ctx, ch, client, job)
	}
	if job.Kind == KindSSHTrustCollect {
		return runSSHTrustCollection(ctx, ch, job)
	}
	if job.Kind == KindDiscoveryRun {
		return runDiscoverySweep(ctx, ch, job)
	}
	// A verification sweep reads what listeners publicly present, so like the
	// two above it redeems nothing and is routed before the credential step
	// (D2).
	if job.Kind == KindEndpointVerify || job.Kind == KindEndpointLocalVerify {
		return runEndpointVerify(ctx, ch, job)
	}
	// I2: the CMDB read manages its own redemption — the token reference it
	// resolves is named in its intent, not in a sealed deploy container — so
	// it routes before the deploy path's generic decode.
	if job.Kind == KindCMDBSync {
		return runCMDBSync(ctx, ch, client, job)
	}
	// I5: same custody shape as the CMDB read — its token reference is named
	// in the intent, so it manages its own redemption.
	if job.Kind == KindMDMSync {
		return runMDMSync(ctx, ch, client, job)
	}
	// A162: certutil runs as the relay's own domain identity; nothing is
	// redeemed, so the read routes before the credential step.
	if job.Kind == KindADCSDatabase {
		return runADCSDatabase(ctx, ch, job)
	}
	// A forest read redeems its directory password itself, on its first page.
	if job.Kind == KindADCSForestRead {
		return runADCSForestRead(ctx, ch, job)
	}
	if job.Kind == KindADCSRevoke {
		return runADCSRevoke(ctx, ch, job)
	}
	if job.Kind == KindADCSDecide {
		return runADCSDecide(ctx, ch, job)
	}
	if job.Kind == KindMDMCheckIn {
		return runMDMCheckIn(ctx, ch, client, job)
	}
	// I3: ServiceNow ticket intake is the same read-only, JIT-token custody
	// shape as CMDB sync. The relay observes typed ticket fields; the control
	// plane opens requests through its event-sourced lifecycle.
	if job.Kind == KindTicketStatus {
		return runTicketStatus(ctx, ch, client, job)
	}
	if job.Kind == KindTicketNote {
		return runTicketNote(ctx, ch, client, job)
	}
	if job.Kind == KindTicketSync {
		return runTicketSync(ctx, ch, client, job)
	}
	// B2: a host-generated renewal redeems NOTHING. It is routed before the
	// credential step because there is no credential to redeem — the key it
	// installs does not exist yet, and this agent is about to make it. A
	// renewal that fell through to the deploy path would burn the attempt's one
	// redemption asking for material the control plane deliberately does not
	// hold.
	switch job.Kind {
	case orderedrollout.JobOffer:
		return runRolloutOffer(ctx, ch, hostRollback, job)
	case orderedrollout.JobStep:
		return runRolloutStep(ctx, ch, client, hostProfile, hostRollback, job)
	case orderedrollout.JobObserve:
		return runRolloutObserve(ctx, ch, job)
	}
	if job.Kind == KindEndpointRenew {
		return runHostRenew(ctx, ch, client, hostProfile, hostRollback, job)
	}
	if job.Kind == KindEndpointContain {
		return runContainment(ctx, ch, hostProfile, job)
	}
	if job.Kind == KindEndpointPurge {
		return runPurge(ctx, ch, hostProfile, hostRollback, job)
	}
	if job.Kind == KindEndpointInstallationCheck {
		return runInstallationCheck(ctx, ch, hostProfile, job)
	}
	if job.Kind == KindEndpointRecoveryCheck {
		return runRecoveryCheck(ctx, ch, hostProfile, job)
	}
	if job.Kind == connector.ApplianceHSMRemoveKind {
		return runHSMRemove(ctx, ch, client, job)
	}
	if job.Kind == KindConnectorTakedown {
		return runTakedown(ctx, ch, client, job)
	}
	if job.Kind == KindConnectorRightSize {
		return runRightSize(ctx, ch, client, job)
	}
	// H2: trust distribution is public anchor material and host-local I/O. It
	// redeems no credential, and routing it before deploy is what enforces that.
	if job.Kind == KindTrustDistribute {
		return runTrustDistribution(ctx, ch, hostProfile, hostRollback, job)
	}
	if job.Kind == KindPQCPosture || job.Kind == KindPQCPostureRollback {
		return runHostPQCPosture(ctx, ch, client, hostRollback, hostProfile.TLSProbeOpenSSL, job)
	}

	// A rollback carries a rollback intent, not a deploy intent — no
	// certificate and no key, by design. Routing it here keeps the deploy path
	// from trying to decode a payload that will never have the fields it
	// expects.
	if job.Kind == KindConnectorRollback {
		return runRollback(ctx, ch, client, hostProfile, hostRollback, job)
	}

	var intent DeployIntent
	if err := decodeIntent(job.Payload, &intent); err != nil {
		failDeploy(ctx, ch, job, intent, DeployStepIntent, "job payload is not a deploy intent", err, nil)
		return false
	}
	// Refuse work this build cannot perform BEFORE redeeming anything. A
	// credential redeemed for an attempt that was never going to run is a
	// credential outside the seal for no reason, and it burns the attempt's one
	// redemption.
	// Which executor this job needs is decided by the connector, and refused
	// before anything is redeemed. A host agent handed appliance work, or a
	// relay handed a filesystem deploy, must not burn the attempt's one
	// credential redemption discovering that.
	// E4: a verified third-party connector, if this relay carries one for this
	// name. Checked BEFORE the native-connector refusal below, because a plugin
	// connector is not a native one and would otherwise be rejected as
	// unexecutable by a relay that is in fact carrying it.
	pluginJob := plugins.Has(intent.Connector)

	// A61: a host-default family whose target declared the relay (a remote
	// Envoy) is relay work on this agent, not host work.
	hostJob := ExecutesOnHost(intent.Connector) && !relayVantageOverride(intent.Connector, intent.TargetConfig)
	if job.Kind == KindConnectorTest {
		// A target test is terminal whether its plan is ready or blocked. Its
		// whole purpose is to explain a deterministic prerequisite without
		// changing the target. Routing it before deploy-only rollback identity
		// checks also matters: connector.test intentionally carries no certificate
		// fingerprint, because it is testing a target path rather than claiming a
		// credential was deployed.
		return runConnectorTest(ctx, ch, client, hostProfile, plugins, job, intent, hostJob, pluginJob)
	}
	if job.Kind == KindADCSInventory || job.Kind == KindADCSNestedGroups || job.Kind == KindADCSEndpointProbe {
		// An AD CS inventory names no connector; its executor is the directory
		// reader. Skip the connector checks rather than failing it for not
		// naming one it has no use for.
		hostJob = false
	} else if !hostJob && !pluginJob && !executesIntent(intent.Connector, intent.TargetConfig) {
		failDeploy(ctx, ch, job, intent, DeployStepExecutor, "connector is not executable by this agent", nil, nil)
		return false
	}
	if pluginJob {
		// A module awaiting its operator's approval, or one this relay cannot
		// run, is refused before anything is redeemed, naming its state (A242).
		if err := plugins.Ready(intent.Connector); err != nil {
			failDeploy(ctx, ch, job, intent, DeployStepExecutor, err.Error(), nil, nil)
			return false
		}
	}
	if RequiresHostExecProfile(intent.Connector) && len(hostProfile.AllowedRoots) == 0 {
		// The connector is host-executable but this agent has no operator
		// profile, so it has no authorized command set. Saying so is the point:
		// silently doing nothing would look identical to a healthy agent.
		failDeploy(ctx, ch, job, intent, DeployStepExecutor, "this agent has no host exec profile configured for file and reload deploys", nil, nil)
		return false
	}
	if hostJob && hostRollback != nil &&
		(strings.TrimSpace(intent.TargetID) == "" || strings.TrimSpace(intent.Fingerprint) == "") {
		failDeploy(ctx, ch, job, intent, DeployStepIntent, "host deploy is missing target or fingerprint rollback identity", nil, nil)
		return false
	}
	// A network deploy can spend its initial lease compiling the connector
	// sandbox or waiting for the appliance. Keep the exact attempt current
	// through redemption, the external write, readback and the signed report.
	var deployClaim *hostRenewClaim
	if hostJob || job.Kind == "connector.deploy" {
		if maintainer, ok := ch.(JobLeaseMaintainer); ok {
			claim, err := maintainHostRenewClaim(ctx, maintainer, job)
			if err != nil {
				failDeploy(ctx, ch, job, intent, DeployStepRedeem, "the deploy job claim could not be maintained", err, nil)
				return false
			}
			defer claim.stop()
			ctx = claim.ctx
			deployClaim = claim
		}
	}

	items, err := ch.RedeemJobCredential(ctx, job.JobID, job.Attempt)
	if err != nil {
		// A refused or unavailable redemption is not this relay's failure to
		// explain: the control plane holds the reason and has already recorded
		// it. Reporting a closed phrase keeps the relay from guessing; the
		// channel's answer stays in this host's failure log.
		failDeploy(ctx, ch, job, intent, DeployStepRedeem, "credential redemption was not granted", err, nil)
		return false
	}
	material, destroy, err := AdoptMaterial(items)
	if err != nil {
		failDeploy(ctx, ch, job, intent, DeployStepMaterial, "redeemed material could not be taken into locked memory", err, nil)
		return false
	}
	// The material's life ends here, on every path out — including a panic
	// inside a connector, which must not leave an appliance password sitting in
	// unlocked memory for the rest of the process's life.
	defer destroy()

	if job.Kind == KindADCSInventory || job.Kind == KindADCSNestedGroups || job.Kind == KindADCSEndpointProbe {
		// Unlike the other probe kinds this one redeems: reading a domain's
		// template posture needs a directory bind, and anonymous reads are
		// refused. So it runs here, after the material is in locked memory.
		return runADCSInventory(ctx, ch, job, material)
	}

	var stats connector.Stats
	// A45: before this agent's first deploy to a host target, keep what the
	// host already serves so a rollback can restore it. Read only; the bytes
	// are saved alongside the active generation after a successful deploy.
	adopted := readAdoptablePredecessor(ctx, hostProfile, hostRollback, hostJob, intent)
	defer adopted.wipe()
	if hostJob && ctx.Err() != nil {
		return false
	}

	var execErr error
	var deployStarted time.Time
	if pluginJob {
		// The module runs under the operator's grant, on this machine, inside
		// the customer's network. It never reads the redeemed credential
		// material: the relay adds the credential to the module's HTTP requests
		// and splices the key into the body by reference (A193), because a
		// third-party module that could read the appliance password would make
		// the sandbox a formality.
		execErr = deployPlugin(ctx, plugins, job, PluginCall{Intent: intent, Material: material, Client: client})
	} else if hostJob {
		deployStarted = time.Now()
		stats, execErr = ExecuteOnHost(ctx, hostProfile, intent, material, client)
	} else {
		intent.Redelivery = job.Attempt > 1
		stats, execErr = Execute(ctx, client, intent, material)
	}
	var moduleFailure *ModuleFailure
	if errors.As(execErr, &moduleFailure) {
		// A module's failure is what the host observed — its identity, entry
		// point and class — which the control plane may carry exactly (A242).
		step := DeployStepConnector
		if moduleFailure.Class == FailureGrantDenied {
			step = DeployStepSandbox
		}
		failDeploy(ctx, ch, job, intent, step, moduleFailure.Error(), nil, nil)
		return false
	}
	if execErr != nil {
		// The connector's own error text can contain whatever the appliance
		// echoed back, including the credential. It is never forwarded: the
		// relay reports a closed phrase and keeps the step and the scrubbed
		// detail in its own failure log.
		if hostJob && !pluginJob && hostInstallFailurePhrase(execErr) != transport.RenewInstallFailed {
			detail := recordHostInstallFailure(job, intent, execErr, material)
			phrase := "connector deploy failed against the target"
			if errors.Is(execErr, connector.ErrSignInRefused) {
				phrase = transport.RenewInstallSignInRefused
			}
			report(ctx, ch, job, OutcomeFailed, transport.JoinHostDetail(phrase, detail))
		} else {
			failDeploy(ctx, ch, job, intent, DeployStepConnector, applianceFailurePhrase(execErr, "connector deploy failed against the target"), execErr, material)
		}
		return false
	}
	if stats.Denied > 0 {
		// The sandbox refused something the connector tried. That is a
		// capability-declaration bug, not a target problem, and it must not read
		// as a clean deploy.
		failDeploy(ctx, ch, job, intent, DeployStepSandbox, "connector attempted an operation outside its declared capabilities", nil, nil)
		return false
	}
	if hostJob && hostRollback != nil {
		servingCertPEM, servingErr := servingCertificatePEM(material)
		if servingErr != nil {
			failDeploy(ctx, ch, job, intent, DeployStepPredecessor, "host predecessor state could not be assembled", servingErr, material)
			return false
		}
		if err := hostRollback.recordHostDeploy(intent.Connector, intent.TargetID, intent.Fingerprint,
			servingCertPEM, material["credential.key_pem"], adopted, job); err != nil {
			// The target changed but its predecessor could not be retained. Do not
			// claim a complete deploy: a retry is idempotent and gets another chance
			// to durably bind the rollback state before verification is reported.
			failDeploy(ctx, ch, job, intent, DeployStepPredecessor, "host predecessor state could not be committed", err, material)
			return false
		}
	}
	// D2: the deploy applied. Whether the listener is SERVING it is a different
	// question, and this is the only moment it can be asked — the redeemed
	// certificate's life ends when this function returns.
	nativeProbe := ""
	if hostJob {
		nativeProbe = hostProfile.TLSProbeOpenSSL
	}
	outcome, detail, evidence := postDeployVerificationWithNative(ctx, intent, material, nativeProbe)
	if hostJob && outcome == transport.OutcomeVerified {
		// A245-L2: whether a process older than this deploy still holds
		// connections on the listener, which may carry sessions opened with
		// the certificate this deploy replaced.
		detail, evidence = withListenerSessions(intent, detail, evidence, deployStarted)
	}
	detail = hostProfile.Notes.AppendTo(detail)

	// E2: and whether the APPLIANCE agrees. The handshake says what a client
	// gets; this says what the device thinks it has, and the two together
	// separate "the deploy did not take" from "the deploy took and the binding
	// did not" — which look identical from the client side and send an operator
	// to different places.
	if !hostJob {
		verdict, readback := applianceReadback(ctx, client, intent, material)
		if pluginJob {
			// A module's readback entry point answers the same question, read-only.
			verdict, readback = plugins.Readback(ctx, intent.Connector, PluginCall{Intent: intent, Material: material, Client: client})
		}
		if readback != "" {
			detail = withApplianceReadback(detail, verdict, readback)
			// A readback that contradicts a passing handshake downgrades the
			// outcome. The handshake can pass against a cached session or a
			// second listener while the object this deploy installed is not the
			// one bound, and reporting verified on that evidence would put a
			// green receipt over a device nobody actually updated.
			if !readbackConfirms(verdict) && outcome == transport.OutcomeVerified {
				outcome = transport.OutcomeVerifyFailed
			}
		}
	}

	if outcome == transport.OutcomeVerifyFailed {
		// The deploy applied and did not verify. The detail goes to the control
		// plane as it always has; the relay keeps the step beside it.
		recordDeployFailure(job, intent, DeployStepVerify, scrubFailure(detail, material))
	}
	// All writes and readbacks have finished. Accepting either terminal
	// report can retire the job before the reply reaches us. Allow that
	// reply to arrive within the last confirmed lease.
	if deployClaim != nil {
		deployClaim.reporting.Store(true)
	}
	if adopted.retained {
		if adoptive, ok := ch.(AdoptionReceiptChannel); ok {
			accepted, err := adoptive.ReportJobResultWithAdoption(ctx, job.JobID, job.Attempt, outcome, detail, evidence, adopted.fingerprint, adopted.leafPEM)
			logReportOutcome(job, outcome, accepted, err)
			return outcome != transport.OutcomeVerifyFailed
		}
		log.Printf("trstctl-agent: job %d: this channel cannot report the adopted predecessor; the control plane will not name it as rollback evidence", job.JobID)
	}
	reportWithEvidence(ctx, ch, job, outcome, detail, evidence)
	return outcome != transport.OutcomeVerifyFailed
}

// runConnectorTest executes the zero-write test path for both agent vantages.
// A blocked plan is reported as OutcomeExecuted so the queue closes and the
// operator receives the answer. Reporting a deterministic refusal as
// OutcomeFailed would requeue it immediately; in a one-second poll loop that is
// an unbounded claim/redemption storm, not resilience.
func runConnectorTest(
	ctx context.Context,
	ch Channel,
	client *http.Client,
	hostProfile connector.LocalOpsConfig,
	plugins *PluginRuntime,
	job Job,
	intent DeployIntent,
	hostJob, pluginJob bool,
) bool {
	if pluginJob {
		return runPluginTest(ctx, ch, client, plugins, job, intent)
	}
	// The first host preview compiles the shipped WASM module before probing
	// the listener. Keep this attempt leased through its signed receipt.
	if maintainer, ok := ch.(JobLeaseMaintainer); hostJob && ok {
		claim, err := maintainHostRenewClaim(ctx, maintainer, job)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, "the host preview job claim could not be maintained")
			return false
		}
		defer claim.stop()
		ctx = claim.ctx
	}
	if !hostJob && !executesIntent(intent.Connector, intent.TargetConfig) {
		return reportConnectorTestPlan(ctx, ch, job, Plan{
			Connector: intent.Connector, Target: intent.Target,
			Steps: []PlanStep{{
				Name: "connector", Status: StepFailed,
				Detail: "connector is not executable by this agent",
			}},
		})
	}

	// A host target with no management-secret references needs no redemption.
	// Its certificate and key are supplied only after a deploy is authorized.
	// Appliance relays still redeem because proving their username/token works is
	// part of the test; Java keystore targets redeem their password reference for
	// the same reason.
	needsRedemption := !hostJob || len(intent.CredentialRefs) > 0
	material := Material{}
	destroy := func() {}
	if needsRedemption {
		items, err := ch.RedeemJobCredential(ctx, job.JobID, job.Attempt)
		if err != nil {
			return reportConnectorTestPlan(ctx, ch, job, blockedConnectorTestPlan(intent,
				"credentials", "credential redemption was not granted for this test attempt"))
		}
		var adoptErr error
		material, destroy, adoptErr = AdoptMaterial(items)
		if adoptErr != nil {
			return reportConnectorTestPlan(ctx, ch, job, blockedConnectorTestPlan(intent,
				"credentials", "redeemed material could not be protected in locked memory"))
		}
	}
	defer destroy()

	var plan Plan
	var err error
	if hostJob {
		plan, err = DryRunOnHost(ctx, client, hostProfile, intent, material)
	} else {
		plan, err = DryRun(ctx, client, intent, material)
	}
	if err != nil {
		plan = blockedConnectorTestPlan(intent, "evaluation", "dry-run could not be evaluated safely")
	}
	return reportConnectorTestPlan(ctx, ch, job, plan)
}

func blockedConnectorTestPlan(intent DeployIntent, step, detail string) Plan {
	return Plan{
		Connector: intent.Connector,
		Target:    intent.Target,
		Steps:     []PlanStep{{Name: step, Status: StepFailed, Detail: detail}},
	}
}

func reportConnectorTestPlan(ctx context.Context, ch Channel, job Job, plan Plan) bool {
	detail, err := json.Marshal(plan)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, "dry-run plan could not be encoded")
		return false
	}
	report(ctx, ch, job, OutcomeExecuted, string(detail))
	return plan.Ready
}

// runRollback executes one appliance re-bind or host-local restore (D4/G1).
//
// An appliance re-bind still redeems its management credential. A host restore
// redeems NOTHING: it opens the encrypted predecessor held only by this exact
// agent, uses the key inside the restore callback, and wipes it afterward.
func runRollback(ctx context.Context, ch Channel, client *http.Client, hostProfile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job) bool {
	var intent RollbackIntent
	if err := decodeJobPayload(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedBadPayload)
		return false
	}
	// Refuse before redeeming, same discipline as a deploy: a credential
	// redeemed for an attempt that was never going to run is material outside
	// the seal for nothing, and it burns the attempt's one redemption.
	hostJob := ExecutesOnHost(intent.Connector)
	if !hostJob && !Executes(intent.Connector) {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNotExecutable)
		return false
	}
	if !hostJob && !connector.CanRollback(intent.Connector) {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedCannotRebind)
		return false
	}
	// A166-L2-T1: a re-bind-capable family whose target names no binding
	// (an aws-acm target without listener_arn, a fortigate without bind_to)
	// re-binds nothing; refuse it here, as its readiness already says, rather
	// than redeem the appliance credential and let the connector refuse.
	if !hostJob && connector.RebindBindingMissing(intent.Connector, intent.TargetConfig) != "" {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoRebindBinding)
		return false
	}
	if strings.TrimSpace(intent.PredecessorFingerprint) == "" {
		// A first deployment has no predecessor. Saying so is the useful answer;
		// retrying would never produce one.
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoPredecessor)
		return false
	}
	if hostJob {
		if !connector.CanRollbackOnHost(intent.Connector) {
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoHostRestore)
			return false
		}
		if hostRollback == nil {
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoHostState)
			return false
		}
		if RequiresHostExecProfile(intent.Connector) && len(hostProfile.AllowedRoots) == 0 {
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoHostProfile)
			return false
		}
		if strings.TrimSpace(intent.TargetID) == "" {
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedBadPayload)
			return false
		}
		if !confirmRollback(ctx, ch, job) {
			return false
		}
		if maintainer, ok := ch.(JobLeaseMaintainer); ok {
			claim, err := maintainHostRenewClaim(ctx, maintainer, job)
			if err != nil {
				report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedAuthorizationUnavailable)
				return false
			}
			defer claim.stop()
			ctx = claim.ctx
		}
		management, destroyManagement, err := redeemHostManagement(ctx, ch, job, intent.CredentialRefs)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoCredential)
			return false
		}
		defer destroyManagement()
		var outcome, detail, evidence string
		var denied, restoreStarted bool
		restore := func(certPEM, keyPEM []byte) (bool, error) {
			restoreStarted = true
			material := Material{
				"credential.cert_pem": certPEM,
				"credential.key_pem":  keyPEM,
			}
			for ref, value := range management {
				material[ref] = value
			}
			if hostRollback.Files() != nil {
				if path := hostRollback.Files().linkedFolder(intent.TargetID); path != "" {
					return false, fmt.Errorf("the folder of %s is now a link: nothing was written. Restore the folder, or hand the file over", path)
				}
				if err := hostRollback.Files().reapplyAccess(hostProfile, intent.TargetID, true); err != nil {
					return false, err
				}
			}
			stats, execErr := ExecuteOnHost(ctx, hostProfile, DeployIntent{
				Connector: intent.Connector, Target: intent.Target, TargetID: intent.TargetID,
				Fingerprint: intent.PredecessorFingerprint, TargetConfig: intent.TargetConfig,
				VerifyAddress: intent.VerifyAddress, VerifyServerName: intent.VerifyServerName,
			}, material, client)
			if execErr != nil {
				return false, execErr
			}
			if hostRollback.Files() != nil {
				// A file that was gone is new now: give it the owner it had.
				if err := hostRollback.Files().reapplyAccess(hostProfile, intent.TargetID, false); err != nil {
					return false, err
				}
			}
			if stats.Denied > 0 {
				denied = true
				return false, errors.New("host rollback capability denied")
			}
			outcome, detail, evidence = postDeployVerificationWithNative(ctx, DeployIntent{
				Connector: intent.Connector, Target: intent.Target, TargetID: intent.TargetID,
				Fingerprint: intent.PredecessorFingerprint, TargetConfig: intent.TargetConfig,
				VerifyAddress: intent.VerifyAddress, VerifyServerName: intent.VerifyServerName,
			}, material, hostProfile.TLSProbeOpenSSL)
			if intent.PQCRunID != "" {
				return outcome == transport.OutcomeVerified, nil
			}
			return outcome != transport.OutcomeVerifyFailed, nil
		}
		if intent.PQCRunID != "" || intent.PQCAssetID != "" {
			if intent.PQCRunID == "" || intent.PQCAssetID == "" || intent.SuccessorFingerprint == "" ||
				intent.VerifyAddress == "" || intent.VerifyServerName == "" {
				report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedBadPayload)
				return false
			}
			err = hostRollback.RestorePQC(intent.Connector, intent.TargetID, intent.PQCRunID,
				intent.PredecessorFingerprint, restore)
		} else {
			err = hostRollback.Restore(intent.Connector, intent.TargetID, intent.PredecessorFingerprint, restore)
		}
		switch {
		case errors.Is(err, ErrHostRollbackPredecessorMissing):
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedHostPredecessorMissing)
			return false
		case denied:
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedCapability)
			return false
		case err != nil && !restoreStarted:
			// Decryption, format, or local disk errors happen before the restore
			// callback. Calling them a target failure would claim contact that did
			// not occur.
			report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedHostStateUnavailable)
			return false
		case err != nil:
			report(ctx, ch, job, OutcomeFailed, transport.RollbackFailedAtTarget)
			return false
		}
		accepted, reportErr := ch.ReportJobResult(ctx, job.JobID, job.Attempt, outcome, detail, evidence)
		logReportOutcome(job, outcome, accepted, reportErr)
		if intent.PQCRunID != "" && accepted && reportErr == nil && outcome == transport.OutcomeVerified {
			if err := hostRollback.FinalizePQCRestore(intent.Connector, intent.TargetID, intent.PQCRunID, intent.PredecessorFingerprint); err != nil {
				return false
			}
		} else if intent.PQCRunID == "" && accepted && reportErr == nil && outcome != transport.OutcomeVerifyFailed {
			// The predecessor is back; the rolled-back successor's sealed key
			// no longer has a job that can resume it.
			if err := hostRollback.ClearRolledBackHostRenewPending(intent.Connector, intent.TargetID, intent.SuccessorFingerprint); err != nil {
				return false
			}
		}
		return outcome != transport.OutcomeVerifyFailed
	}

	if !confirmRollback(ctx, ch, job) {
		return false
	}
	items, err := ch.RedeemJobCredential(ctx, job.JobID, job.Attempt)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoCredential)
		return false
	}
	material, destroy, err := AdoptMaterial(items)
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedNoLockedMemory)
		return false
	}
	defer destroy()

	if intent.NeedsApplianceHSM {
		return runHSMRollback(ctx, ch, client, job, intent, material)
	}
	stats, result, execErr := RollbackWithResult(ctx, client, intent, material)
	switch {
	case errors.Is(execErr, connector.ErrNoPredecessorInstalled):
		// The distinction an operator acts on: the object is not there, so no
		// retry will help and somebody has to reissue rather than restore.
		report(ctx, ch, job, OutcomeFailed, transport.RollbackFailedPredecessorGone)
		return false
	case execErr != nil:
		// The connector's error can carry whatever the appliance echoed,
		// including the credential. Never forwarded.
		report(ctx, ch, job, OutcomeFailed, applianceFailurePhrase(execErr, transport.RollbackFailedAtTarget))
		return false
	}
	if stats.Denied > 0 {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedCapability)
		return false
	}
	if result.LegacyObject {
		// A45: the re-bind went to the object from before fingerprint naming.
		// Say so in the signed report; the receipt must not read as a verified
		// predecessor restore.
		report(ctx, ch, job, OutcomeExecuted, transport.RollbackExecutedLegacyObject)
		return true
	}
	report(ctx, ch, job, OutcomeExecuted, "")
	return true
}

func applianceFailurePhrase(err error, fallback string) string {
	var refusal *connector.KeyStorageError
	switch {
	case errors.Is(err, errSoftwareKeyToHSM):
		return connector.SoftwareKeyToHSMRefusal
	case errors.As(err, &refusal):
		return connector.KeyRefusalDetail(refusal.Reading)
	case errors.Is(err, connector.ErrSaveUnconfirmed):
		return transport.DeviceSaveUnconfirmed
	case errors.Is(err, connector.ErrSaveBlocked):
		return transport.DeviceSaveBlocked
	default:
		return fallback
	}
}

// Ask immediately before opening local predecessor material or redeeming an
// appliance credential. A distinct outcome makes older servers fail closed:
// their ordinary lease extension did not check revocation.
func confirmRollback(ctx context.Context, ch Channel, job Job) bool {
	accepted, err := ch.ReportJobResult(ctx, job.JobID, job.Attempt, transport.JobOutcomeAuthorizeRollback, "", "")
	if err != nil {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedAuthorizationUnavailable)
		return false
	}
	if !accepted {
		report(ctx, ch, job, OutcomeFailed, transport.RollbackRefusedAuthorization)
		return false
	}
	return true
}

func report(ctx context.Context, ch Channel, job Job, outcome, detail string) {
	reportWithEvidence(ctx, ch, job, outcome, detail, "")
}

// reportWithEvidence reports an outcome together with the digest of whatever
// transcript backs it (epic D2).
//
// The evidence digest travels inside the agent's signed statement, so a
// verification verdict is not merely asserted by the agent: an operator reading
// the receipt can prove the transcript they are looking at is the one that was
// signed. Every other kind still passes "" — an empty digest means no
// transcript was kept, which is the honest value for work that produced none.
func reportWithEvidence(ctx context.Context, ch Channel, job Job, outcome, detail, evidence string) {
	// The shipping channel performs bounded retries of the same signed terminal
	// report. Log any remaining failure: lease expiry may re-offer the work, but
	// does not prove that the original external effect stopped or was recorded.
	detail = connector.AppendHSMReport(detail, connector.HSMReportFrom(ctx))
	accepted, err := ch.ReportJobResult(ctx, job.JobID, job.Attempt, outcome, detail, evidence)
	logReportOutcome(job, outcome, accepted, err)
}

func logReportOutcome(job Job, outcome string, accepted bool, err error) {
	switch {
	case err != nil:
		log.Printf("trstctl-agent: job %d attempt %d outcome %s: the control plane did not take the report: %v. This is no fault of the host. If it repeats, check that the control plane is reachable; the job is offered again when the report does not arrive", job.JobID, job.Attempt, outcome, err)
	case !accepted:
		log.Printf("trstctl-agent: job %d attempt %d outcome %s: the control plane did not take the report because this agent no longer holds the job; nothing is wrong. The job is offered again, and the next attempt finishes it", job.JobID, job.Attempt, outcome)
	}
}

func decodeIntent(payload []byte, out *DeployIntent) error {
	return decodeJobPayload(payload, out)
}

// decodeJobPayload decodes any job intent. Generic because a rollback intent is
// a different shape from a deploy intent — deliberately, since a rollback
// carries no certificate — and both need the same empty-payload refusal.
func decodeJobPayload[T any](payload []byte, out *T) error {
	if len(payload) == 0 {
		return errors.New("relay: empty job payload")
	}
	return json.Unmarshal(payload, out)
}

// connectorStatsDenied exists so the sandbox contract is referenced by name in
// this package's godoc: a relay reports a denied operation as a failure, never
// as a success with a footnote.
var _ = connector.Stats{}

// LocalLeaseDeadline is when a claim lapses on this host's clock (A227-L1):
// the server's remaining lease added to when its answer arrived, which keeps
// the monotonic reading, so a relay whose wall clock is skewed from the
// server's neither gives up fresh authority early nor keeps working past the
// lease. An answer without the remaining time (an older server) falls back
// to the absolute expiry.
func LocalLeaseDeadline(received time.Time, expiresUnix, remainingMillis int64) time.Time {
	if remainingMillis > 0 {
		return received.Add(time.Duration(remainingMillis) * time.Millisecond)
	}
	if expiresUnix > 0 {
		return time.Unix(expiresUnix, 0)
	}
	return time.Time{}
}

// LeaseUntil is when the job's claim lapses on this host's clock.
func (j Job) LeaseUntil() time.Time {
	if !j.LeaseDeadline.IsZero() {
		return j.LeaseDeadline
	}
	return LocalLeaseDeadline(time.Time{}, j.LeaseExpiresUnix, 0)
}
