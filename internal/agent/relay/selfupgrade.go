// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/upgradeguard"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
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
		last.Status != upgradeguard.ResultUpgraded {
		report(ctx, ch, job, OutcomeFailed, "the upgrade was already tried and taken back on this machine")
		return false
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
	staged, err := downloadUpgradeArtifact(ctx, client, artifact, su.Guard.Staged())
	if err != nil {
		// The error detail stays local (stderr); the report carries a closed
		// phrase. A download error can echo URLs with embedded tokens, and
		// the queue is the wrong place for those to become durable.
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade:", err)
		report(ctx, ch, job, OutcomeFailed, upgradeFailurePhrase(err))
		return false
	}
	if err := os.Rename(staged, su.Guard.Staged()); err != nil {
		_ = os.Remove(staged)
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade:", err)
		report(ctx, ch, job, OutcomeFailed, "could not hand the new build to the upgrade guard")
		return false
	}

	report(ctx, ch, job, OutcomeExecuted, "checked "+intent.TargetVersion+"; the upgrade guard installs it")
	err = su.Guard.Submit(upgradeguard.Request{CampaignID: intent.CampaignID, Round: intent.Round,
		Version: intent.TargetVersion, Signature: artifact.Signature, ControlPlane: su.ControlPlane})
	if err == nil && su.Start != nil {
		err = su.Start()
	}
	if err != nil {
		// The report is already gone. The machine stays on its old build, and
		// the campaign halts when the new version never appears.
		fmt.Fprintln(os.Stderr, "trstctl-agent: self-upgrade: the upgrade guard was not started:", err)
	}
	return true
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

// downloadUpgradeArtifact fetches the artifact next to its destination and
// verifies its digest. It returns the staged temp path.
func downloadUpgradeArtifact(ctx context.Context, client *http.Client, artifact fleet.Artifact, destination string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, artifact.URL, nil)
	if err != nil {
		return "", fmt.Errorf("build artifact request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch artifact: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch artifact: unexpected status %d", resp.StatusCode)
	}

	dir := filepath.Dir(destination)
	tmp, err := os.CreateTemp(dir, ".trstctl-agent-upgrade-*")
	if err != nil {
		return "", fmt.Errorf("stage artifact: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	// +1 so a body exactly at the cap is distinguishable from one that was cut.
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxUpgradeArtifactBytes+1))
	if err != nil {
		cleanup()
		return "", fmt.Errorf("download artifact: %w", err)
	}
	if n > maxUpgradeArtifactBytes {
		cleanup()
		return "", fmt.Errorf("artifact exceeds the %d-byte bound", int64(maxUpgradeArtifactBytes))
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return "", err
	}
	// AN-3: hashing goes through internal/crypto like everything else. The
	// digest decides whether these bytes become this machine's agent — a
	// mismatch is a refusal, whatever the transport said about success.
	digest, _, err := crypto.SHA256ReaderHex(tmp)
	if err != nil {
		cleanup()
		return "", fmt.Errorf("hash artifact: %w", err)
	}
	if !strings.EqualFold(digest, artifact.SHA256) {
		cleanup()
		return "", fmt.Errorf("%w: got %s", errUpgradeDigestMismatch, digest)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Chmod(tmpPath, 0o700); err != nil { // #nosec G302 -- the guard copies it before it installs it; 0700 keeps it private until then (CWE-276)
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}
