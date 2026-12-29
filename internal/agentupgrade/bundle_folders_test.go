// SPDX-License-Identifier: BUSL-1.1

package agentupgrade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The operator's folder and the packaged one are served side by side.
func TestReleaseFoldersSideBySide(t *testing.T) {
	put := func(folder, version, file string) {
		t.Helper()
		raw, err := json.Marshal(Manifest{Version: version, Artifacts: []ManifestEntry{
			{OS: "linux", Arch: "amd64", File: file, SHA256: strings.Repeat("a", 64), Signature: "s"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(folder, version), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, version, ManifestName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	own, packaged := t.TempDir(), t.TempDir()
	put(own, "v1.0.0", "old")
	put(packaged, "v1.1.0", "new")
	releases := Releases{own, packaged, filepath.Join(own, "absent")}
	if got := releases.Versions(); !slices.Equal(got, []string{"v1.0.0", "v1.1.0"}) {
		t.Fatalf("versions %v", got)
	}
	for version, want := range map[string]string{"v1.0.0": filepath.Join(own, "v1.0.0", "old"), "v1.1.0": filepath.Join(packaged, "v1.1.0", "new")} {
		if got, err := releases.File(version, filepath.Base(want)); err != nil || got != want {
			t.Fatalf("%s: %s, %v", version, got, err)
		}
	}
	// A damaged copy in one folder does not hide a good one in the other.
	if err := os.MkdirAll(filepath.Join(own, "v1.1.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(own, "v1.1.0", ManifestName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := releases.Manifest("v1.1.0"); err != nil {
		t.Fatal(err)
	}
	if got := ArchiveName("v1.0.0"); got != "trstctl-agent-releases_1.0.0.tar.gz" {
		t.Fatalf("archive %s", got)
	}
}
