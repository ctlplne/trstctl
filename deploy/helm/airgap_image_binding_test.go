// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	bindingDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	bindingOther  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func writeFakeTool(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil { // #nosec G306 -- a disposable fake tool inside this test's private temporary directory must be executable (CWE-276)
		t.Fatal(err)
	}
}

// TestN0287VerifyImageBindsTheRequestedReleaseTag: the signature must come from
// the release workflow run for the tag in the reference, the attestation is
// checked on the digest the signature covered, and that digest is printed.
func TestN0287VerifyImageBindsTheRequestedReleaseTag(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "cosign.log")
	writeFakeTool(t, bin, "cosign", `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FAKE_COSIGN_LOG"
case "$1" in
  verify) printf '[{"critical":{"image":{"docker-manifest-digest":"%s"}}}]\n' "$FAKE_COSIGN_DIGEST" ;;
  verify-attestation) ;;
  *) exit 43 ;;
esac
`)
	run := func(ref, signed string) (string, string, error) {
		if err := os.WriteFile(log, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(filepath.Join(repo, "scripts", "verify-image.sh"), ref) // #nosec G204 -- fixed repository script under test with a test-chosen argument (CWE-78)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"FAKE_COSIGN_LOG="+log, "FAKE_COSIGN_DIGEST="+signed)
		out, err := cmd.CombinedOutput()
		calls, readErr := os.ReadFile(log) // #nosec G304 -- the call log is inside this test's private temporary directory (CWE-22)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(out), string(calls), err
	}

	out, calls, err := run("ghcr.io/ctlplne/trstctl:v0.5.4", bindingDigest)
	if err != nil {
		t.Fatalf("verify a tagged release: %v\n%s", err, out)
	}
	identity := "--certificate-identity https://github.com/ctlplne/trstctl/.github/workflows/release.yml@refs/tags/v0.5.4"
	if strings.Count(calls, identity) != 2 || strings.Contains(calls, "identity-regexp") {
		t.Fatalf("both checks must pin the exact release tag identity:\n%s", calls)
	}
	if !strings.Contains(calls, "verify-attestation ghcr.io/ctlplne/trstctl@"+bindingDigest) {
		t.Fatalf("the attestation was not checked on the signed digest:\n%s", calls)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "verified: ghcr.io/ctlplne/trstctl@"+bindingDigest) {
		t.Fatalf("the verified digest is not the last line:\n%s", out)
	}

	// A digest-only reference is checked against the release named beside it.
	if err := os.Setenv("TRSTCTL_RELEASE_TAG", "v0.5.4"); err != nil {
		t.Fatal(err)
	}
	out, calls, err = run("ghcr.io/ctlplne/trstctl@"+bindingDigest, bindingDigest)
	_ = os.Unsetenv("TRSTCTL_RELEASE_TAG")
	if err != nil || strings.Count(calls, identity) != 2 {
		t.Fatalf("digest-only reference with a named release: %v\n%s\n%s", err, out, calls)
	}

	for name, ref := range map[string]string{
		"no tag":           "ghcr.io/ctlplne/trstctl",
		"a moving tag":     "ghcr.io/ctlplne/trstctl:latest",
		"a branch":         "ghcr.io/ctlplne/trstctl:main",
		"digest, no tag":   "ghcr.io/ctlplne/trstctl@" + bindingDigest,
		"registry port":    "localhost:5000/trstctl",
		"wrong digest":     "ghcr.io/ctlplne/trstctl:v0.5.4@" + bindingOther,
		"malformed digest": "ghcr.io/ctlplne/trstctl:v0.5.4@sha256:abc",
	} {
		if out, _, err := run(ref, bindingDigest); err == nil {
			t.Fatalf("%s: %q was accepted:\n%s", name, ref, out)
		}
	}
}

// TestN0286AirGapBundlePullsTheVerifiedDigest: registry mode refuses to run
// without the verified digest, pulls by that digest and never by the tag, and
// records it.
func TestN0286AirGapBundlePullsTheVerifiedDigest(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "docker.log")
	writeFakeTool(t, bin, "docker", `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$AIRGAP_DOCKER_LOG"
case "$*" in
  pull*) ;;
  *'image inspect'*RepoDigests*) printf '%s\n' "$AIRGAP_DOCKER_REPO_DIGEST" ;;
  *'image inspect'*'{{.Id}}'*) printf 'sha256:9538a65497203467f056d2b9e89c13cf856bdd49bd827fd45ed40020c0929372\n' ;;
  'image tag'*) ;;
  *'image save'*)
    while [ "$#" -gt 0 ]; do
      if [ "$1" = '-o' ]; then shift; printf 'saved image\n' > "$1"; exit 0; fi
      shift
    done
    exit 42 ;;
  *) exit 43 ;;
esac
`)
	run := func(digest, repoDigest string) (string, string, string, error) {
		if err := os.WriteFile(log, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		out := t.TempDir()
		cmd := exec.Command(filepath.Join(repo, "scripts", "airgap-bundle.sh")) // #nosec G204 -- fixed repository script under test (CWE-78)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"AIRGAP_DOCKER_LOG="+log, "AIRGAP_DOCKER_REPO_DIGEST="+repoDigest,
			"VERSION=v0.5.4", "PLATFORM=linux/amd64", "IMAGE=ghcr.io/ctlplne/trstctl:v0.5.4", "OUT_DIR="+out,
			"TRSTCTL_AIRGAP_IMAGE_DIGEST="+digest)
		output, err := cmd.CombinedOutput()
		calls, readErr := os.ReadFile(log) // #nosec G304 -- the call log is inside this test's private temporary directory (CWE-22)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(output), string(calls), out, err
	}
	pinned := "ghcr.io/ctlplne/trstctl@" + bindingDigest

	output, calls, out, err := run(bindingDigest, pinned)
	if err != nil {
		t.Fatalf("bundle by verified digest: %v\n%s", err, output)
	}
	if !strings.Contains(calls, "pull --platform linux/amd64 "+pinned) || strings.Contains(calls, "pull --platform linux/amd64 ghcr.io/ctlplne/trstctl:v0.5.4") {
		t.Fatalf("the image was not pulled by the verified digest alone:\n%s", calls)
	}
	manifest, err := os.ReadFile(filepath.Join(out, "trstctl-0.5.4-linux-amd64-airgap", "MANIFEST.txt")) // #nosec G304 -- the bundle is inside this test's private temporary directory (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "image_digest: "+bindingDigest) {
		t.Fatalf("the manifest does not record the verified digest:\n%s", manifest)
	}

	if output, calls, _, err := run("", pinned); err == nil || strings.Contains(calls, "pull") {
		t.Fatalf("registry mode ran without a verified digest:\n%s\n%s", output, calls)
	}
	if output, calls, _, err := run(bindingDigest, "ghcr.io/ctlplne/trstctl@"+bindingOther); err == nil || strings.Contains(calls, "image save") {
		t.Fatalf("an image that does not carry the verified digest was saved:\n%s\n%s", output, calls)
	}
}
