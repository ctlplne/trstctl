// SPDX-License-Identifier: BUSL-1.1

package agentupgrade

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Artifact is one downloadable build of the agent for one platform.
//
// The digest pins downloaded bytes, and a signature from the pinned publisher
// authenticates who published them. The campaign opener supplies the digest,
// so that digest alone cannot authorize executable code on agent hosts.
type Artifact struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	URL  string `json:"url"`
	// SHA256 is the lowercase hex digest of the artifact bytes.
	SHA256 string `json:"sha256"`
	// Signature is the publisher's base64 Ed25519 signature over
	// ArtifactSignedMessage: product, version, platform and digest (A68, C0058). Required for a staged upgrade: the digest pins the bytes,
	// and the signature says who published them.
	Signature string `json:"signature,omitempty"`
}

// UpgradeIntent is the payload of one agent.upgrade job. It is decoded by the
// agent, so the shape lives here where both sides import it — a drift between
// what the campaign enqueues and what the agent expects would fail every
// upgrade while both halves passed their own tests.
type UpgradeIntent struct {
	CampaignID    string     `json:"campaign_id"`
	Ring          string     `json:"ring"`
	Round         int        `json:"round"`
	TargetVersion string     `json:"target_version"`
	Artifacts     []Artifact `json:"artifacts"`
	// PreviousVersion is the release that the rollout takes the fleet away
	// from. A machine that runs one newer than it and than the target is left
	// alone. An older agent ignores it.
	PreviousVersion string `json:"previous_version,omitempty"`
	// Windows are the rollout's maintenance windows. An agent installs only
	// inside one, however long its download took. An older agent ignores them.
	Windows []Window `json:"maintenance_windows,omitempty"`
}

// NewerThanRollout says whether a machine on release current is ahead of the
// whole rollout: newer than the target and newer than the release that the
// rollout takes the fleet away from. Somebody upgraded it further, and a
// rollout never takes that back.
func NewerThanRollout(current, target, previous string) bool {
	newer := func(than string) bool {
		order, ok := CompareVersions(current, than)
		return ok && order > 0
	}
	return newer(target) && (previous == "" || newer(previous))
}

// DownloadLimit is how long an agent keeps trying to fetch a build before it
// reports that the order failed. A control plane hands out a bounded number of
// downloads at once, so a large batch waits its turn.
const DownloadLimit = time.Hour

// ValidateArtifacts refuses an artifact list a campaign could not act on.
//
// Every refusal here is one an operator hits at campaign start, with the field
// named — the alternative is a canary halt ten minutes later with "silent",
// which is true and useless.
func ValidateArtifacts(artifacts []Artifact) error {
	seen := map[string]bool{}
	for i, a := range artifacts {
		if strings.TrimSpace(a.OS) == "" || strings.TrimSpace(a.Arch) == "" {
			return fmt.Errorf("artifact %d: os and arch are required; the agent picks its build by platform and an unlabeled artifact matches nothing", i)
		}
		key := strings.ToLower(strings.TrimSpace(a.OS)) + "/" + strings.ToLower(strings.TrimSpace(a.Arch))
		if seen[key] {
			return fmt.Errorf("artifact %d: %s is listed twice; the agent would install whichever came first and the operator would not know which", i, key)
		}
		seen[key] = true
		u, err := url.Parse(strings.TrimSpace(a.URL))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("artifact %d (%s): url must be an absolute http(s) URL the agent can fetch", i, key)
		}
		if !isHexSHA256(a.SHA256) {
			return fmt.Errorf("artifact %d (%s): sha256 must be 64 hex characters; the digest is what stops a substituted build, so it cannot be optional or approximate", i, key)
		}
	}
	return nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// ArtifactFor picks the build for one platform, matching case-insensitively.
// The second return is false when the campaign published nothing for it —
// which the agent reports as its own platform's gap, not as a generic failure.
func ArtifactFor(artifacts []Artifact, goos, goarch string) (Artifact, bool) {
	for _, a := range artifacts {
		if strings.EqualFold(strings.TrimSpace(a.OS), goos) && strings.EqualFold(strings.TrimSpace(a.Arch), goarch) {
			return a, true
		}
	}
	return Artifact{}, false
}

// EncodeArtifacts round-trips the list for the campaign row's jsonb column.
// nil in, nil out: an observe-only campaign stores NULL, never "[]", so the
// column cannot show an empty publication where there was no publication.
func EncodeArtifacts(artifacts []Artifact) ([]byte, error) {
	if len(artifacts) == 0 {
		return nil, nil
	}
	return json.Marshal(artifacts)
}

// DecodeArtifacts is EncodeArtifacts' inverse; NULL/empty decodes to nil.
func DecodeArtifacts(raw []byte) ([]Artifact, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []Artifact
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// artifactSignatureDomain separates an agent upgrade signature from anything
// else the publisher key signs.
const artifactSignatureDomain = "trstctl.agent-upgrade.v1"

// ArtifactSignedMessage is the exact bytes a publisher signs for one artifact
// (C0058): a domain tag, the product, the version the build is, its platform
// and its SHA-256 digest, each ended by a zero byte. A signature therefore
// says "this digest is agent version V for OS/ARCH"; it cannot be replayed
// under another version, another platform label or for another product.
func ArtifactSignedMessage(a Artifact, version string) ([]byte, error) {
	if !isHexSHA256(a.SHA256) {
		return nil, fmt.Errorf("agentupgrade: sha256 must be 64 hex characters")
	}
	version = strings.TrimSpace(version)
	osName, arch := strings.ToLower(strings.TrimSpace(a.OS)), strings.ToLower(strings.TrimSpace(a.Arch))
	for _, field := range []string{version, osName, arch} {
		if field == "" || strings.ContainsRune(field, 0) {
			return nil, fmt.Errorf("agentupgrade: a signed artifact names its version, os and arch")
		}
	}
	var msg []byte
	for _, field := range []string{artifactSignatureDomain, "trstctl-agent", version, osName, arch, strings.ToLower(a.SHA256)} {
		msg = append(append(msg, field...), 0)
	}
	return msg, nil
}

// VerifyArtifactSignature checks the artifact's publisher signature (A68): a
// base64 Ed25519 signature over ArtifactSignedMessage for version, against the pinned
// publisher public key (PKIX DER). It fails closed on a missing, malformed or
// mismatched signature; the digest pin alone is not enough once a key is pinned.
func VerifyArtifactSignature(a Artifact, version string, publisherKeyDER []byte) error {
	if len(publisherKeyDER) == 0 {
		return fmt.Errorf("agentupgrade: no publisher key pinned")
	}
	if strings.TrimSpace(a.Signature) == "" {
		return fmt.Errorf("agentupgrade: artifact %s/%s carries no publisher signature", a.OS, a.Arch)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.Signature))
	if err != nil {
		return fmt.Errorf("agentupgrade: artifact %s/%s signature is not base64: %w", a.OS, a.Arch, err)
	}
	msg, err := ArtifactSignedMessage(a, version)
	if err != nil {
		return err
	}
	if err := crypto.VerifyEd25519(publisherKeyDER, msg, sig); err != nil {
		return fmt.Errorf("agentupgrade: artifact %s/%s publisher signature does not verify against the pinned key", a.OS, a.Arch)
	}
	return nil
}

// ValidateArtifactSignatures refuses a campaign whose artifacts are not all
// signed by a trusted publisher: the key the operator pinned, or else the
// official release keys. An observe-only campaign needs no key, but a campaign
// publishing executable artifacts fails closed without one.
func ValidateArtifactSignatures(artifacts []Artifact, version string, publisherKeyDER ...[]byte) error {
	if len(artifacts) == 0 {
		return nil
	}
	keys := slices.DeleteFunc(slices.Clone(publisherKeyDER), func(k []byte) bool { return len(k) == 0 })
	if len(keys) == 0 {
		return fmt.Errorf("agentupgrade: a staged upgrade requires a configured publisher key; the campaign's own sha256 cannot authorize executable code")
	}
	for i, a := range artifacts {
		if err := VerifyWithAnyKey(a, version, keys); err != nil {
			return fmt.Errorf("artifact %d: %w; this control plane pins an upgrade publisher key, so every artifact must carry that publisher's Ed25519 signature for this target version, platform and sha256", i, err)
		}
	}
	return nil
}

// SignArtifact produces the publisher signature VerifyArtifactSignature
// checks, from a PEM-encoded Ed25519 private key. Release tooling and tests
// use it; the control plane and the agent only ever verify.
func SignArtifact(a Artifact, version string, publisherPrivatePEM []byte) (string, error) {
	msg, err := ArtifactSignedMessage(a, version)
	if err != nil {
		return "", err
	}
	sig, err := crypto.SignEd25519(publisherPrivatePEM, msg)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}
