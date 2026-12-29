// SPDX-License-Identifier: BUSL-1.1

package deploy_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Run the actual release step bodies with offline stand-ins for GitHub and PyPI.
// A configured publisher failure must still fail, and a retried draft must not
// accidentally retain an installer that this run could not authenticate.
func TestOptionalReleasePublication(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow ghaWorkflow
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	step := func(job, name string) (string, string) {
		t.Helper()
		for _, step := range workflow.Jobs[job].Steps {
			if step.Name == name {
				return step.Run, step.If
			}
		}
		t.Fatalf("missing step %s in %s", name, job)
		return "", ""
	}
	_, verifyIf := step("agent-windows", "Verify the signatures (Authenticode)")
	_, uploadIf := step("agent-windows", "Publish Windows agent GitHub Release assets")
	if verifyIf != "${{ vars.WINDOWS_CODESIGN_URL != '' }}" || uploadIf != "${{ steps.authenticode.outcome == 'success' }}" {
		t.Fatal("Windows downloads require successful Authenticode verification")
	}
	build, _ := step("agent-windows", "Build, sign, and checksum the Windows agent (.exe + .msi)")
	t.Run("Windows build without signing endpoint", func(t *testing.T) {
		const fixture = `make() { [[ $# == 1 && "$1" == dist-windows ]] && touch built; }
`
		cmd := exec.Command("bash", "-s")
		cmd.Stdin = strings.NewReader(fixture + build)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "WINDOWS_CODESIGN_URL="}
		if log, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Windows packaging without a signer: %v: %s", err, log)
		}
		if _, err := fs.Stat(os.DirFS(cmd.Dir), "built"); err != nil {
			t.Fatalf("Windows packaging did not run: %v", err)
		}
	})
	windows, _ := step("agent-windows", "Verify Windows downloads on the draft release")
	pypi, _ := step("python-sdk", "Publish to PyPI when configured")
	const assets = "trstctl-agent.exe\ntrstctl-agent.msi\ntrstctl-agent-windows-licenses.zip\nSHA256SUMS"
	for _, tc := range []struct {
		name, script, artifactList, password, signed, uploadExit, wantNote string
	}{
		{"Windows without signer", windows, "", "", "false", "", "unavailable"},
		{"stale installer", windows, "trstctl-agent.msi", "", "false", "", ""},
		{"complete signed downloads", windows, assets, "", "true", "", "verified Authenticode signatures"},
		{"missing signed installer", windows, "trstctl-agent.exe\ntrstctl-agent-windows-licenses.zip\nSHA256SUMS", "", "true", "", ""},
		{"Python GitHub only", pypi, "", "", "", "97", "Install the wheel"},
		{"PyPI acknowledged upload", pypi, "", "fixture", "", "0", "available on PyPI"},
		{"PyPI refused upload", pypi, "", "fixture", "", "17", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const standIns = `gh() { printf '%s\n' "$ASSETS"; }
python3() { [[ "$1 $2 $3" == "-m twine upload" ]] || return 99; return "$UPLOAD_EXIT"; }
`
			cmd := exec.Command("bash", "-s")
			cmd.Stdin = strings.NewReader(standIns + tc.script)
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_REF_NAME=v0.0.1", "GITHUB_OUTPUT=outputs",
				"ASSETS=" + tc.artifactList, "SIGNED=" + tc.signed, "TWINE_PASSWORD=" + tc.password, "UPLOAD_EXIT=" + tc.uploadExit}
			log, err := cmd.CombinedOutput()
			if tc.wantNote == "" {
				if err == nil {
					t.Fatalf("inconsistent release passed: %s", log)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v: %s", err, log)
			}
			note, err := fs.ReadFile(os.DirFS(cmd.Dir), "outputs")
			if err != nil || !strings.Contains(string(note), tc.wantNote) {
				t.Fatalf("unexpected publication note %q, %v", note, err)
			}
		})
	}
}
