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

// PackagedReleasesDir is where the control-plane package puts agent releases,
// and where a container or an archive installation may mount them.
const PackagedReleasesDir = "/usr/share/trstctl/agent-releases"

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

// Releases are folders of releases, one folder per version, that the control
// plane serves: the operator's own and the one of the package, side by side.
// The first folder that has a release wins. They hold no signing key.
type Releases []string

// Versions lists the releases that have a readable manifest, oldest first.
func (r Releases) Versions() []string {
	var out []string
	for _, folder := range r {
		entries, err := os.ReadDir(folder)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if _, err := readManifest(folder, e.Name()); e.IsDir() && err == nil && !slices.Contains(out, e.Name()) {
				out = append(out, e.Name())
			}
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
	_, m, err := r.find(version)
	return m, err
}

// find returns the first folder that holds the release. A damaged copy is
// reported only when no other folder has a good one.
func (r Releases) find(version string) (string, Manifest, error) {
	failed := fs.ErrNotExist
	for _, folder := range r {
		m, err := readManifest(folder, version)
		if err == nil {
			return folder, m, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			failed = err
		}
	}
	return "", Manifest{}, failed
}

// openReleaseDir keeps both the version directory and its contents under
// the selected release tree. Plain file names alone do not confine symlinks.
func openReleaseDir(folder, version string) (*os.Root, error) {
	if !PlainName(version) {
		return nil, fs.ErrNotExist
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.OpenRoot(version)
}

func readManifest(folder, version string) (Manifest, error) {
	var m Manifest
	dir, err := openReleaseDir(folder, version)
	if err != nil {
		return m, err
	}
	defer func() { _ = dir.Close() }()
	raw, err := dir.ReadFile(ManifestName)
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

// File returns the declared path for display. Use Open to read a build.
func (r Releases) File(version, name string) (string, error) {
	folder, m, err := r.find(version)
	if err != nil {
		return "", err
	}
	for _, a := range m.Artifacts {
		if a.File == name {
			return filepath.Join(folder, version, name), nil
		}
	}
	return "", fs.ErrNotExist
}

// Open returns a listed build through the release directory handle. The
// caller must serve the open file without resolving its path a second time.
func (r Releases) Open(version, name string) (*os.File, error) {
	folder, m, err := r.find(version)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(m.Artifacts, func(a ManifestEntry) bool { return a.File == name }) {
		return nil, fs.ErrNotExist
	}
	dir, err := openReleaseDir(folder, version)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return dir.Open(name)
}

// ArchiveName is the download of an official release that holds its signed
// agent builds.
func ArchiveName(version string) string {
	return "trstctl-agent-releases_" + strings.TrimPrefix(version, "v") + ".tar.gz"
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
	folder, m, err := r.find(version)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return ErrNoPublisherKey
	}
	dir, err := openReleaseDir(folder, version)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	for _, a := range m.Artifacts {
		f, err := dir.Open(a.File)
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
