// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/upgradeguard"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/netsec"
)

// KindAgentUpgrade is the self-upgrade job kind (epic A5). Each row is
// narrowed to one agent by the control plane's claim SQL; this executor only
// ever replaces ITS OWN binary.
const KindAgentUpgrade = "agent.upgrade"

// maxUpgradeArtifactBytes bounds one download. An agent binary is tens of
// megabytes; a server that streams forever is either misconfigured or hostile,
// and either way the answer is a refusal, not a full disk (AN-7 in miniature).
const maxUpgradeArtifactBytes = 512 << 20

// SelfUpgrade is what the executor needs to hand a new build to the upgrade
// guard. nil disables the kind entirely: the loop does not even ask for it.
type SelfUpgrade struct {
	// Guard names the folders of the upgrade guard, which alone replaces the
	// program, so that an agent without root can be upgraded and a build that
	// does not come back is taken back.
	Guard upgradeguard.Layout
	// CurrentVersion is buildinfo.Version(); a job targeting it is already
	// satisfied and reports executed without downloading anything.
	CurrentVersion string
	// PublisherKeys are the Ed25519 public keys (PKIX DER) that this machine
	// trusts. An artifact that none of them signed is refused before any
	// download. The guard checks again with its own reading of the keys.
	PublisherKeys [][]byte
	// Client fetches artifacts. The agent binary injects one whose egress
	// posture matches the deployment (private mirrors allowed: an air-gapped
	// estate's artifact host is RFC1918 by construction). Nil falls back to
	// the SSRF-safe public-only client.
	Client *http.Client
	// ControlPlaneURL and ControlPlaneClient fetch the builds that the control
	// plane serves itself, under the address this agent already enrolls at.
	ControlPlaneURL    string
	ControlPlaneClient *http.Client
	// ControlPlane is the agent channel address, which the guard probes to
	// tell a broken build from a control plane that is down.
	ControlPlane string
	// Start wakes the guard after the request is written, where no service
	// manager watches for it.
	Start func() error
	// DownloadWait, DownloadStall and DownloadLimit bound a download; zero
	// takes the defaults. Tests shorten them.
	DownloadWait, DownloadStall, DownloadLimit time.Duration
	// Fetch, when set, runs the download beside the agent's other jobs.
	Fetch *UpgradeFetch
	// Now and WindowPoll time the wait for a maintenance window; zero takes
	// the wall clock and half a minute. Tests replace them.
	Now        func() time.Time
	WindowPoll time.Duration
}

// source picks the address and client for one artifact. A build served by the
// control plane is fetched from the address that this agent knows it by,
// whatever host name the campaign was opened with.
func (su *SelfUpgrade) source(artifactURL string) (string, *http.Client) {
	if u, err := url.Parse(artifactURL); err == nil && strings.HasPrefix(u.Path, fleet.ReleasePath) &&
		su.ControlPlaneURL != "" && su.ControlPlaneClient != nil {
		return strings.TrimRight(su.ControlPlaneURL, "/") + u.Path, su.ControlPlaneClient
	}
	return artifactURL, su.client()
}

func (su *SelfUpgrade) client() *http.Client {
	if su != nil && su.Client != nil {
		return su.Client
	}
	// SEC-005: the guarded client, never an ambient one. Redirects are
	// followed same-origin only and every hop is re-checked; a cross-origin
	// redirect (e.g. a release page bouncing to a CDN) fails the download,
	// which the operator fixes by publishing the direct or mirrored URL.
	return netsec.SafeClient(5 * time.Minute)
}

// runSelfUpgrade executes one agent.upgrade job: pick this platform's
// artifact, download, verify it, report, and hand it to the upgrade guard.
//
// Report BEFORE the hand-over, always: the guard restarts this agent. The
// receipt therefore means "the new build is checked and handed over". That the
// build actually runs is the version the reconnected agent reports, and that it
// was taken back is what the guard tells the next heartbeats.
func runSelfUpgrade(ctx context.Context, ch Channel, su *SelfUpgrade, job Job) bool {
	if su == nil {
		// Defensive: the kind is only claimed when su != nil, but a report is
		// still owed if a row arrives — silence would hold the job to lease
		// expiry and then hand it back for the same refusal.
		report(ctx, ch, job, OutcomeFailed, "self-upgrade is not enabled on this agent")
		return false
	}
	if len(su.PublisherKeys) == 0 {
		report(ctx, ch, job, OutcomeFailed, "upgrade publisher key is not pinned on this agent")
		return false
	}
	var intent fleet.UpgradeIntent
	if err := decodeJobPayload(job.Payload, &intent); err != nil {
		report(ctx, ch, job, OutcomeFailed, "job payload is not an upgrade intent")
		return false
	}
	if strings.TrimSpace(intent.TargetVersion) == "" {
		report(ctx, ch, job, OutcomeFailed, "upgrade intent names no target version")
		return false
	}
	if intent.TargetVersion == su.CurrentVersion {
		// A redelivered job after a completed upgrade, or an operator
		// re-running a ring the agent already crossed. Nothing to do IS the
		// success case, and reporting it keeps the redelivery from cycling.
		report(ctx, ch, job, OutcomeExecuted, "already on the target version")
		return true
	}
	// A redelivery of an order that the guard has already settled here. The
	// same round would only fail the same way.
	if last, ok := su.Guard.LatestResult(); ok && last.CampaignID == intent.CampaignID && last.Round == intent.Round &&
		(last.Status == upgradeguard.ResultRolledBack || last.Status == upgradeguard.ResultRefused) {
		report(ctx, ch, job, OutcomeFailed, "the upgrade was already tried and taken back on this machine")
		return false
	}
	// Somebody upgraded this machine past the whole rollout: installing the
	// target would take that back.
	if fleet.NewerThanRollout(su.CurrentVersion, intent.TargetVersion, intent.PreviousVersion) && intent.PreviousVersion != "" {
		report(ctx, ch, job, OutcomeExecuted, "left alone: this machine runs the newer release "+su.CurrentVersion)
		return true
	}
	artifact, ok := fleet.ArtifactFor(intent.Artifacts, runtime.GOOS, runtime.GOARCH)
	if !ok {
		// The campaign published builds, none for this platform. The closed
		// phrase names the gap the operator can act on; a generic failure
		// would send them to the artifact host's logs.
		report(ctx, ch, job, OutcomeFailed, "no artifact published for this agent's platform")
		return false
	}
	if err := fleet.VerifyWithAnyKey(fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: artifact.SHA256, Signature: artifact.Signature},
		intent.TargetVersion, su.PublisherKeys); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade:", err)
		report(ctx, ch, job, OutcomeFailed, upgradePublisherRefusal)
		return false
	}

	address, client := su.source(artifact.URL)
	artifact.URL = address
	order := upgradeOrder{job: job, intent: intent, artifact: artifact}
	if su.Fetch != nil {
		su.Fetch.start(su, client, order)
		return false
	}
	maintainer, _ := ch.(JobLeaseMaintainer)
	run := su.fetchWhileClaimed(ctx, maintainer, client, order)
	defer run.release()
	for {
		handed, later := su.handOver(ctx, ch, run)
		if !later {
			return handed
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(orElse(su.WindowPoll, 30*time.Second)):
		}
	}
}

// upgradeOrder is one claimed order whose build is to be fetched.
type upgradeOrder struct {
	job      Job
	intent   fleet.UpgradeIntent
	artifact fleet.Artifact
}

// handOver gives a fetched build to the upgrade guard. The download may have
// ended long ago, so it looks at the window again and asks the control plane at
// this moment: only an order that the control plane still gives, and whose
// report it took, goes to the guard. later keeps the build for another try.
func (su *SelfUpgrade) handOver(ctx context.Context, ch Channel, run *fetching) (handed, later bool) {
	job, intent := run.order.job, run.order.intent
	maintainer, _ := ch.(JobLeaseMaintainer)
	if run.err == nil && !fleet.WindowOpen(intent.Windows, su.now()) {
		return false, true
	}
	if maintainer != nil {
		if _, err := maintainer.ExtendJobClaim(ctx, job.JobID, job.Attempt); err != nil {
			if run.err == nil && retryableClaimTransport(err) {
				return false, true
			}
			if errors.Is(err, ErrJobClaimLost) {
				takenBack(run.staged, err)
				return false, false
			}
		}
	}
	if run.err != nil {
		// The error detail stays local (stderr); the report carries a closed
		// phrase. A download error can echo URLs with embedded tokens, and
		// the queue is the wrong place for those to become durable.
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade:", run.err)
		report(ctx, ch, job, OutcomeFailed, upgradeFailurePhrase(run.err))
		return false, false
	}
	if err := os.Rename(run.staged, su.Guard.Staged()); err != nil {
		_ = os.Remove(run.staged)
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade:", err)
		report(ctx, ch, job, OutcomeFailed, "could not hand the new build to the upgrade guard")
		return false, false
	}
	run.staged = su.Guard.Staged()

	accepted, err := reportHandOver(ctx, ch, job, "checked "+intent.TargetVersion+"; the upgrade guard installs it")
	if err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade: the build waits until the control plane takes the report:", err)
		return false, true
	}
	if !accepted {
		takenBack(run.staged, ErrJobClaimLost)
		return false, false
	}
	err = su.Guard.Submit(upgradeguard.Request{CampaignID: intent.CampaignID, Round: intent.Round,
		Version: intent.TargetVersion, Signature: run.order.artifact.Signature, ControlPlane: su.ControlPlane,
		Previous: intent.PreviousVersion})
	if err == nil && su.Start != nil {
		err = su.Start()
	}
	if err != nil {
		// The report is already gone. The machine stays on its old build, and
		// the campaign halts when the new version never appears.
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade: the upgrade guard was not started:", err)
	}
	return true, false
}

// takenBack drops the build of an order that the control plane no longer gives.
func takenBack(staged string, cause error) {
	if staged != "" {
		_ = os.Remove(staged)
	}
	fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade: nothing is installed; the control plane no longer gives this order:", cause)
}

// HandOverReporter sends the report that hands a build over and keeps no copy
// for later: a report that arrives after the agent gave up would tell the
// control plane of an installation that never happens.
type HandOverReporter interface {
	ReportHandOver(ctx context.Context, jobID int64, attempt int, detail string) (accepted bool, err error)
}

func reportHandOver(ctx context.Context, ch Channel, job Job, detail string) (bool, error) {
	if once, ok := ch.(HandOverReporter); ok {
		return once.ReportHandOver(ctx, job.JobID, job.Attempt, detail)
	}
	return ch.ReportJobResult(ctx, job.JobID, job.Attempt, OutcomeExecuted, detail, "")
}

// maxWindowWait is longer than the longest gap between two maintenance windows,
// which name days of a week.
const maxWindowWait = 8 * 24 * time.Hour

// fetchWhileClaimed downloads the build and then waits for the rollout's
// maintenance window, keeping the job's claim alive all the while, so that the
// control plane sees a machine at work and not a silent one. The claim stays
// alive until the caller releases the run.
func (su *SelfUpgrade) fetchWhileClaimed(ctx context.Context, maintainer JobLeaseMaintainer, client *http.Client, order upgradeOrder) *fetching {
	limit := orElse(su.DownloadLimit, fleet.DownloadLimit)
	work, cancel := context.WithTimeout(ctx, limit+maxWindowWait)
	run := &fetching{order: order, release: cancel}
	if maintainer != nil {
		claim, err := maintainClaim(work, maintainer, order.job, limit+maxWindowWait)
		if err != nil {
			run.err = err
			return run
		}
		run.release = func() { claim.stop(); cancel() }
		work = claim.ctx
	}
	run.staged, run.err = su.downloadUpgradeArtifact(work, client, order.artifact, su.Guard.Staged())
	if run.err == nil {
		run.err = su.awaitWindow(work, order)
	}
	return run
}

// awaitWindow holds a fetched build back while the rollout's maintenance
// windows are closed.
func (su *SelfUpgrade) awaitWindow(ctx context.Context, order upgradeOrder) error {
	waited := false
	for !fleet.WindowOpen(order.intent.Windows, su.now()) {
		if !waited {
			fmt.Printf("trstctl-agent: self-upgrade: %s is fetched; it is installed in the next maintenance window\n", order.intent.TargetVersion)
			waited = true
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the maintenance window: %w", ctx.Err())
		case <-time.After(orElse(su.WindowPoll, 30*time.Second)):
		}
	}
	return nil
}

func (su *SelfUpgrade) now() time.Time {
	if su.Now != nil {
		return su.Now()
	}
	return time.Now()
}

// upgradePublisherRefusal is the closed phrase for an artifact that is the
// pinned bytes but not the pinned publisher's: the campaign must be re-opened
// with a signature this agent's key verifies.
const upgradePublisherRefusal = "artifact publisher signature missing or invalid for this agent's pinned publisher key"

// errUpgradeDigestMismatch marks the one failure that must be phrased apart:
// the bytes arrived and they are not the published build.
var errUpgradeDigestMismatch = errors.New("artifact digest mismatch")

func upgradeFailurePhrase(err error) string {
	if errors.Is(err, errUpgradeDigestMismatch) {
		return "artifact digest did not match the campaign's pinned sha256"
	}
	return "artifact download failed"
}
