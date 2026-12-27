// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"testing"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
)

func TestReleaseSigningAndTrustChecks(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, body []byte) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	_, testPublic, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	key, pub, testPub := write("release.key", private), write("release.pub", public), write("test.pub", testPublic)
	build := write("v1.2.3/trstctl-agent_linux_amd64", []byte("the build"))
	write("v1.2.3/trstctl-agent_windows_arm64.exe", []byte("the windows build"))

	if err := run([]string{"sign", "-releases", dir, "-version", "v1.2.3", "-key", key}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"check", "-releases", dir, "-version", "v1.2.3", "-pub", pub}); err != nil {
		t.Fatal(err)
	}
	m, err := (fleet.Releases{dir}).Manifest("v1.2.3")
	if err != nil || len(m.Artifacts) != 2 {
		t.Fatalf("manifest %+v, %v", m, err)
	}
	if got := m.CampaignArtifacts("https://cp:8443/")[0].URL; got != "https://cp:8443/agent-releases/v1.2.3/trstctl-agent_linux_amd64" {
		t.Fatalf("url %s", got)
	}
	if _, err := (fleet.Releases{dir}).File("v1.2.3", "../release.key"); err == nil {
		t.Fatal("served a file outside the release")
	}
	if err := run([]string{"check", "-releases", dir, "-version", "v1.2.3", "-pub", testPub}); err == nil {
		t.Fatal("a release signed by another key passed")
	}
	if err := os.WriteFile(build, []byte("another build"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"check", "-releases", dir, "-version", "v1.2.3", "-pub", pub}); err == nil {
		t.Fatal("a changed build passed")
	}
	if err := run([]string{"trust", "-pub", pub, "-test-pubs", testPub}); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"a test key": {"trust", "-pub", testPub, "-test-pubs", testPub},
		"no key":     {"trust", "-pub", filepath.Join(dir, "absent.pub"), "-test-pubs", testPub},
		"empty key":  {"trust", "-pub", write("empty.pub", nil), "-test-pubs", testPub},
	} {
		if err := run(args); err == nil {
			t.Fatalf("trust accepted %s", name)
		}
	}
}
