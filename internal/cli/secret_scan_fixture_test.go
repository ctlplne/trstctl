// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/secretscan"
)

func TestSecretScanGitleaksFixtureSeparatesVersionAndReport(t *testing.T) {
	const report = `[{"RuleID":"fixture-rule","File":"fixture.env","StartLine":1}]`
	bin := fakeGitleaksBinary(t, report)
	version := exec.CommandContext(t.Context(), bin, "version") // #nosec G204 -- test-owned fixture script queried only for its version without a shell (CWE-78)
	out, err := version.CombinedOutput()
	if err != nil || string(out) != secretscan.GitleaksPinnedVersion+"\n" {
		t.Fatalf("fixture version protocol: command_ok=%t exact_version=%t", err == nil, string(out) == secretscan.GitleaksPinnedVersion+"\n")
	}
	entries, err := os.ReadDir(filepath.Dir(bin))
	if err != nil || len(entries) != 1 || entries[0].Name() != "gitleaks" {
		t.Fatal("version-only query changed the fixture directory")
	}
	for _, args := range [][]string{nil, {"version", "extra"}} {
		out, err := exec.CommandContext(t.Context(), bin, args...).CombinedOutput() // #nosec G204 -- test-owned fixture script and literal argument vectors, without a shell (CWE-78)
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 2 || string(out) != "missing --report-path\n" {
			t.Fatalf("fixture accepted an incomplete scan invocation: exit_error=%t expected_output=%t", ok, string(out) == "missing --report-path\n")
		}
	}
	reportPath := filepath.Join(t.TempDir(), "report.json")
	out, err = exec.CommandContext(t.Context(), bin, "dir", "--report-path", reportPath).CombinedOutput() // #nosec G204 -- test-owned fixture script writes the report in this test's temporary directory (CWE-78)
	got, readErr := os.ReadFile(reportPath)                                                               // #nosec G304 -- reads the report this test just created in its owned temporary directory (CWE-22)
	if err != nil || len(out) != 0 || readErr != nil || string(got) != report+"\n" {
		t.Fatalf("fixture report protocol: command_ok=%t silent=%t readable=%t exact_report=%t", err == nil, len(out) == 0, readErr == nil, string(got) == report+"\n")
	}
}

func TestSecretScanStagedDiffRefusesUnprovedScannerBeforeInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe string
	}{
		{"older release", "printf '%s\\n' '8.27.2'\nexit 0\n"},
		{"extra output", "printf '%s\\n' '" + secretscan.GitleaksPinnedVersion + "' 'fixture-output-canary'\nexit 0\n"},
		{"failed query", "printf '%s\\n' '" + secretscan.GitleaksPinnedVersion + "'\nexit 2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := initCLIGitRepo(t)
			writeCLIGitFile(t, repo, "input.env", "ordinary-fixture-input\n")
			gitCLI(t, repo, "add", "input.env")
			bin := filepath.Join(t.TempDir(), "gitleaks")
			script := "#!/bin/sh\nset -eu\nif [ \"$#\" -eq 1 ] && [ \"$1\" = version ]; then\n" + tc.probe +
				"fi\n: > \"${0%/*}/input-scan-ran\"\nexit 0\n"
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { // #nosec G306 -- executable fixture in an owned test directory (CWE-276)
				t.Fatal(err)
			}
			code, stdout, stderr := run(t, []string{"secrets", "scans", "staged-diff", "--repo", repo, "--gitleaks-bin", bin}, cli.Env{}, "")
			if code != 1 || stdout != "" || !strings.Contains(stderr, "secretscan: incompatible Gitleaks version") ||
				!strings.Contains(stderr, secretscan.GitleaksPinnedVersion) || !strings.Contains(stderr, "tools/gitleaks/install.sh") ||
				strings.Contains(stderr, "fixture-output-canary") {
				t.Fatalf("CLI version refusal: exit=%d empty_stdout=%t fixed_instruction=%t output_redacted=%t", code, stdout == "", strings.Contains(stderr, "secretscan: incompatible Gitleaks version"), !strings.Contains(stderr, "fixture-output-canary"))
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(bin), "input-scan-ran")); !os.IsNotExist(err) {
				t.Fatalf("unproved scanner reached the input-scan command: %v", err)
			}
		})
	}
}

// This optional tool test follows the existing secretscan policy: a configured
// binary must work; absence is an explicit skip. Native qualification must set
// TRSTCTL_GITLEAKS_BIN to the separately checksum-verified pinned executable and
// require this test and both mode subtests to pass without skips.
func TestSecretScanStagedDiffPinnedGitleaksRedacts(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("TRSTCTL_GITLEAKS_BIN"))
	if bin == "" {
		t.Skip("set TRSTCTL_GITLEAKS_BIN to checksum-verified Gitleaks " + secretscan.GitleaksPinnedVersion + " for the real CLI scanner control")
	}
	info, err := os.Lstat(bin) // #nosec G703 -- metadata-only check of the test operator's scanner path, required below to be an absolute regular executable (CWE-22)
	if !filepath.IsAbs(bin) || err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		t.Fatal("TRSTCTL_GITLEAKS_BIN must be an absolute regular executable outside the owned scan repositories")
	}
	version, err := exec.CommandContext(t.Context(), bin, "version").Output() // #nosec G204 G702 -- test operator's configured scanner queried only for its version without a shell (CWE-78)
	if err != nil || strings.TrimPrefix(strings.TrimSpace(string(version)), "v") != strings.TrimPrefix(secretscan.GitleaksPinnedVersion, "v") {
		t.Fatal("configured scanner did not prove the required actual version")
	}
	// Public synthetic bytes chosen only to exercise the trstctl format rule.
	token := "trst_" + strings.Repeat("A1b2", 10) + "XyZ"
	for _, mode := range []string{"staged", "ci_diff"} {
		t.Run(mode, func(t *testing.T) {
			repo := initCLIGitRepo(t)
			args := []string{"secrets", "scans", "staged-diff", "--repo", repo, "--gitleaks-bin", bin}
			if mode == "ci_diff" {
				writeCLIGitFile(t, repo, "README.md", "ordinary base\n")
				gitCLI(t, repo, "add", "README.md")
				gitCLI(t, repo, "commit", "-m", "base")
				base := strings.TrimSpace(gitCLIOutput(t, repo, "rev-parse", "HEAD"))
				writeCLIGitFile(t, repo, "secret.env", "sample="+token+"\n")
				gitCLI(t, repo, "add", "secret.env")
				gitCLI(t, repo, "commit", "-m", "synthetic fixture")
				head := strings.TrimSpace(gitCLIOutput(t, repo, "rev-parse", "HEAD"))
				args = append(args, "--base", base, "--head", head, "--advisory")
			} else {
				writeCLIGitFile(t, repo, "secret.env", "sample="+token+"\n")
				gitCLI(t, repo, "add", "secret.env")
			}
			code, stdout, stderr := run(t, args, cli.Env{}, "")
			wantCode := 1
			if mode == "ci_diff" {
				wantCode = 0
			}
			if code != wantCode || strings.Contains(stdout, token) || strings.Contains(stderr, token) {
				t.Fatalf("real scanner CLI: exit=%d expected_exit=%d stdout_redacted=%t stderr_redacted=%t", code, wantCode, !strings.Contains(stdout, token), !strings.Contains(stderr, token))
			}
			var result struct {
				Capability    string   `json:"capability"`
				Mode          string   `json:"mode"`
				FilesScanned  int      `json:"files_scanned"`
				Files         []string `json:"files"`
				Scanner       string   `json:"scanner"`
				EngineVersion string   `json:"engine_version"`
				RulesActive   int      `json:"rules_active"`
				FindingsCount int      `json:"findings_count"`
				Findings      []struct {
					RuleID        string `json:"rule_id"`
					File          string `json:"file"`
					CredentialRef string `json:"credential_ref"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(stdout), &result); err != nil {
				t.Fatal("real scanner CLI did not return a JSON report")
			}
			if result.Capability != "CAP-SCAN-02" || result.Mode != mode || result.FilesScanned != 1 ||
				len(result.Files) != 1 || result.Files[0] != "secret.env" || result.Scanner != "gitleaks" ||
				result.EngineVersion != secretscan.GitleaksPinnedVersion || result.RulesActive != secretscan.GitleaksDefaultRulesActive+secretscan.TrstctlRulesActive ||
				result.FindingsCount != 1 || len(result.Findings) != 1 || result.Findings[0].RuleID != "trstctl-api-token" ||
				result.Findings[0].File != "secret.env" || result.Findings[0].CredentialRef != "trstctl-api-token@secret.env" {
				t.Fatal("real scanner CLI report changed the exact mode, file, version, rule count or finding metadata")
			}
			if (mode == "staged" && !strings.Contains(stderr, "secret finding")) || (mode == "ci_diff" && stderr != "") {
				t.Fatal("real scanner CLI did not preserve blocking versus advisory diagnostics")
			}
		})
	}
}
