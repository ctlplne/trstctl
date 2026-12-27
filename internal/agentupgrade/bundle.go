// SPDX-License-Identifier: BUSL-1.1

package agentupgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// ReleasePath is where the control plane serves official builds.
const ReleasePath = "/agent-releases/"

// ManifestName is the signed list of one release's builds.
const ManifestName = "manifest.json"

// Manifest lists the agent builds of one release. Each is signed on its own,
// by the message of ArtifactSignedMessage, so the manifest itself needs no
// signature: nothing that it says is believed beyond a signed build.
type Manifest struct {
	Version   string          `json:"version"`
	Artifacts []ManifestEntry `json:"artifacts"`
}

// ManifestEntry is one build file beside the manifest.
type ManifestEntry struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// PlainName says whether a release or file name is a single, ordinary path
// element.
func PlainName(name string) bool { return plainName.MatchString(name) && !strings.Contains(name, "..") }

// Releases is a folder of releases, one folder per version, that the control
// plane serves. It holds no signing key.
type Releases string

// Versions lists the releases that have a readable manifest, oldest first.
func (r Releases) Versions() []string {
	if r == "" {
		return nil
	}
	entries, err := os.ReadDir(string(r))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if _, err := r.Manifest(e.Name()); e.IsDir() && err == nil {
			out = append(out, e.Name())
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if order, ok := CompareVersions(a, b); ok {
			return order
		}
		return strings.Compare(a, b)
	})
	return out
}

// Manifest reads one release.
func (r Releases) Manifest(version string) (Manifest, error) {
	var m Manifest
	if r == "" || !PlainName(version) {
		return m, fs.ErrNotExist
	}
	raw, err := os.ReadFile(filepath.Join(string(r), version, ManifestName)) // #nosec G304 -- version is one plain path element under the operator's folder (CWE-22)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("release %s: %w", version, err)
	}
	if m.Version != version || len(m.Artifacts) == 0 {
		return m, fmt.Errorf("release %s: the manifest names another version or no build", version)
	}
	for _, a := range m.Artifacts {
		if !PlainName(a.File) || !isHexSHA256(a.SHA256) || a.Signature == "" {
			return m, fmt.Errorf("release %s: build %s/%s is incomplete", version, a.OS, a.Arch)
		}
	}
	return m, nil
}

// File returns the path of a build that the release lists, and nothing else.
func (r Releases) File(version, name string) (string, error) {
	m, err := r.Manifest(version)
	if err != nil {
		return "", err
	}
	for _, a := range m.Artifacts {
		if a.File == name {
			return filepath.Join(string(r), version, name), nil
		}
	}
	return "", fs.ErrNotExist
}

// CampaignArtifacts are the release's builds as a campaign publishes them,
// fetched from the control plane at origin.
func (m Manifest) CampaignArtifacts(origin string) []Artifact {
	out := make([]Artifact, 0, len(m.Artifacts))
	for _, a := range m.Artifacts {
		out = append(out, Artifact{OS: a.OS, Arch: a.Arch, SHA256: a.SHA256, Signature: a.Signature,
			URL: strings.TrimRight(origin, "/") + ReleasePath + m.Version + "/" + a.File})
	}
	return out
}

// Check reads every build of a release and verifies its digest and signature
// against the trusted keys. The release tooling runs it before it publishes.
func (r Releases) Check(version string, keys [][]byte) error {
	m, err := r.Manifest(version)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return ErrNoPublisherKey
	}
	for _, a := range m.Artifacts {
		f, err := os.Open(filepath.Join(string(r), version, a.File)) // #nosec G304 -- a plain name listed in the manifest (CWE-22)
		if err != nil {
			return err
		}
		digest, _, err := crypto.SHA256ReaderHex(f)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(digest, a.SHA256) {
			return errors.New("release " + version + ": " + a.File + " does not match its manifest digest")
		}
		if err := VerifyWithAnyKey(Artifact{OS: a.OS, Arch: a.Arch, SHA256: digest, Signature: a.Signature}, version, keys); err != nil {
			return fmt.Errorf("release %s: %w", version, err)
		}
	}
	return nil
}
