// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/upgradeguard"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
)

func upgradeJob(t *testing.T, intent fleet.UpgradeIntent) relay.Job {
	t.Helper()
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	return relay.Job{JobID: 7, Kind: relay.KindAgentUpgrade, Attempt: 1, Payload: payload}
}

// guardFolders stands in for the folders of the upgrade guard.
func guardFolders(t *testing.T) upgradeguard.Layout {
	t.Helper()
	layout := upgradeguard.Layout{Root: t.TempDir()}
	for _, dir := range []string{layout.Inbox(), layout.Outbox()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return layout
}

// untouched fails when anything was left for the guard.
func untouched(t *testing.T, layout upgradeguard.Layout) {
	t.Helper()
	entries, err := os.ReadDir(layout.Inbox())
	if err != nil || len(entries) != 0 {
		t.Fatalf("the guard's inbox holds %v (%v), want nothing", entries, err)
	}
}

func runUpgrade(t *testing.T, ch relay.Channel, su *relay.SelfUpgrade) {
	t.Helper()
	if _, err := relay.RunOnceSelfUpgradeOnly(t.Context(), ch, su, 4, 30); err != nil {
		t.Fatal(err)
	}
}

func signedUpgradeArtifact(t *testing.T, artifact fleet.Artifact) (fleet.Artifact, []byte) {
	t.Helper()
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.ParsePublicKeyPEM(public)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Signature, err = fleet.SignArtifact(artifact, "2.0.0", private)
	if err != nil {
		t.Fatal(err)
	}
	return artifact, key.DER
}

func TestSelfUpgradeWithoutPublisherKeyRefusesBeforeFetchingBinary(t *testing.T) {
	var downloads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads++
		_, _ = w.Write([]byte("attacker-binary"))
	}))
	defer srv.Close()
	guard := guardFolders(t)
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{
		TargetVersion: "9.9.9",
		Artifacts: []fleet.Artifact{{OS: runtime.GOOS, Arch: runtime.GOARCH,
			URL: srv.URL, SHA256: crypto.SHA256Hex([]byte("attacker-binary"))}},
	})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0", Client: srv.Client()})
	if downloads != 0 || len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed ||
		!strings.Contains(ch.reports[0].detail, "publisher key") {
		t.Fatalf("unsigned upgrade without a trust anchor: downloads=%d reports=%+v", downloads, ch.reports)
	}
	untouched(t, guard)
}

func TestSelfUpgradeAlreadyOnTargetReportsExecutedWithoutDownloading(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the artifact host was contacted for a version this agent already runs")
	}))
	defer srv.Close()
	guard := guardFolders(t)
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{
		TargetVersion: "2.0.0",
		Artifacts: []fleet.Artifact{{OS: runtime.GOOS, Arch: runtime.GOARCH,
			URL: srv.URL, SHA256: strings.Repeat("a", 64)}},
	})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "2.0.0", PublisherKeys: [][]byte{{1}}})
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatalf("reports = %+v, want one executed. A redelivered job after a completed upgrade "+
			"must close, not cycle", ch.reports)
	}
}

func TestSelfUpgradeRefusesDigestMismatchAndLeavesBinaryAlone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-the-published-build"))
	}))
	defer srv.Close()
	guard := guardFolders(t)
	artifact, publisherKey := signedUpgradeArtifact(t, fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH,
		URL: srv.URL, SHA256: crypto.SHA256Hex([]byte("the-published-build"))})
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{
		TargetVersion: "2.0.0",
		Artifacts:     []fleet.Artifact{artifact},
	})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0",
		Client:        srv.Client(),
		PublisherKeys: [][]byte{publisherKey},
		Start:         func() error { t.Error("started the guard for bytes that failed verification"); return nil }})

	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed ||
		!strings.Contains(ch.reports[0].detail, "digest did not match") {
		t.Fatalf("reports = %+v, want one failed naming the digest.\n\n"+
			"The digest is what stops a compromised artifact host substituting bytes for the signed build on every "+
			"agent in the ring; a generic failure phrase would send the operator to the wrong log", ch.reports)
	}
	untouched(t, guard)
}

func TestSelfUpgradeReportsThePlatformGapByName(t *testing.T) {
	guard := guardFolders(t)
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{
		TargetVersion: "2.0.0",
		Artifacts:     []fleet.Artifact{{OS: "plan9", Arch: "mips", URL: "https://dl.example/x", SHA256: strings.Repeat("a", 64)}},
	})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0", PublisherKeys: [][]byte{{1}}})
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed ||
		!strings.Contains(ch.reports[0].detail, "platform") {
		t.Fatalf("reports = %+v; the closed phrase must say the campaign published no build for "+
			"this platform — that is the gap the operator can act on", ch.reports)
	}
}

func TestSelfUpgradeReportsThenHandsTheCheckedBuildToTheGuard(t *testing.T) {
	newBinary := []byte("new-binary-2.0.0")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBinary)
	}))
	defer srv.Close()
	guard := guardFolders(t)
	artifact, publisherKey := signedUpgradeArtifact(t, fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH,
		URL: srv.URL, SHA256: crypto.SHA256Hex(newBinary)})
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{
		CampaignID: "c1", Round: 3, TargetVersion: "2.0.0", Artifacts: []fleet.Artifact{artifact},
	})}}
	reportsAtStart := -1
	executed, err := relay.RunOnceSelfUpgradeOnly(t.Context(), ch, &relay.SelfUpgrade{
		Guard: guard, CurrentVersion: "1.0.0", Client: srv.Client(), PublisherKeys: [][]byte{publisherKey},
		ControlPlane: "cp.example:9443",
		Start: func() error {
			reportsAtStart = len(ch.reports)
			return os.ErrPermission
		},
	}, 4, 30)
	if err != nil || executed != 1 {
		t.Fatalf("executed = %d, %v", executed, err)
	}
	if reportsAtStart != 1 || len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatalf("reports at the start of the guard = %d, all = %+v; the guard restarts the agent, so the report goes first",
			reportsAtStart, ch.reports)
	}
	got, err := os.ReadFile(guard.Staged()) // #nosec G304 -- test reads its own tempdir fixture path (CWE-22)
	if err != nil || string(got) != string(newBinary) {
		t.Fatalf("staged build = %q, %v", got, err)
	}
	request, err := os.ReadFile(guard.RequestFile()) // #nosec G304 -- test reads its own tempdir fixture path (CWE-22)
	if err != nil || !strings.Contains(string(request), `"round":3`) || !strings.Contains(string(request), artifact.Signature) {
		t.Fatalf("request = %s, %v", request, err)
	}
}

// kindRecordingChannel proves what the loop ASKS for, which is the opt-in.
type kindRecordingChannel struct {
	asked [][]string
}

func (k *kindRecordingChannel) ClaimJobs(_ context.Context, kinds []string, _, _ int) ([]relay.Job, error) {
	k.asked = append(k.asked, append([]string(nil), kinds...))
	return nil, nil
}
func (k *kindRecordingChannel) RedeemJobCredential(context.Context, int64, int) (map[string][]byte, error) {
	return nil, nil
}
func (k *kindRecordingChannel) ReportJobResult(context.Context, int64, int, string, string, string) (bool, error) {
	return true, nil
}

func TestUpgradeKindIsClaimedOnlyWithTheOptIn(t *testing.T) {
	ch := &kindRecordingChannel{}
	if _, err := relay.RunOnceWithPlugins(t.Context(), ch, nil, connector.LocalOpsConfig{}, nil, 4, 30); err != nil {
		t.Fatal(err)
	}
	for _, kind := range ch.asked[0] {
		if kind == relay.KindAgentUpgrade {
			t.Fatal("an agent with no self-upgrade opt-in asked for agent.upgrade; the flag is the " +
				"machine operator's consent and asking without it would claim a binary replacement " +
				"nobody on this host approved")
		}
	}
	if _, err := relay.RunOnceWithSelfUpgrade(t.Context(), ch, nil, connector.LocalOpsConfig{}, nil,
		&relay.SelfUpgrade{CurrentVersion: "1"}, 4, 30); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, kind := range ch.asked[1] {
		found = found || kind == relay.KindAgentUpgrade
	}
	if !found {
		t.Fatal("the opted-in loop never asked for agent.upgrade, so no campaign could ever reach this agent")
	}
}

// A68: with a publisher key pinned on the agent, the pinned bytes alone are not
// enough — the campaign's artifact must carry that publisher's signature. An
// unsigned artifact is refused by name and the running binary is untouched; the
// signed one stages as before.
func TestSelfUpgradeRequiresThePublisherSignatureWhenAKeyIsPinned(t *testing.T) {
	newBinary := []byte("new-binary-3.0.0")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBinary)
	}))
	defer srv.Close()
	privPEM, pubPEM, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	artifact := fleet.Artifact{OS: runtime.GOOS, Arch: runtime.GOARCH, URL: srv.URL, SHA256: crypto.SHA256Hex(newBinary)}

	guard := guardFolders(t)
	ch := &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{TargetVersion: "3.0.0", Artifacts: []fleet.Artifact{artifact}})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0", Client: srv.Client(), PublisherKeys: [][]byte{pub.DER}})
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed || !strings.Contains(ch.reports[0].detail, "publisher signature") {
		t.Fatalf("reports = %+v, want one failed naming the publisher signature", ch.reports)
	}
	untouched(t, guard)

	signature, err := fleet.SignArtifact(artifact, "3.0.0", privPEM)
	if err != nil {
		t.Fatal(err)
	}
	signed := artifact
	signed.Signature = signature
	ch = &fakeChannel{jobs: []relay.Job{upgradeJob(t, fleet.UpgradeIntent{TargetVersion: "3.0.0", Artifacts: []fleet.Artifact{signed}})}}
	runUpgrade(t, ch, &relay.SelfUpgrade{Guard: guard, CurrentVersion: "1.0.0", Client: srv.Client(), PublisherKeys: [][]byte{pub.DER}})
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatalf("reports = %+v, want the signed artifact staged", ch.reports)
	}
	if current, _ := os.ReadFile(guard.Staged()); string(current) != string(newBinary) { // #nosec G304 -- the test reads its own temp fixture (CWE-22)
		t.Fatal("the signed artifact was not handed to the guard")
	}
}
