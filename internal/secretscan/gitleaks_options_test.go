// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitleaksRunnerDeepScanUsesGitHistoryAndDefaultExtendingCustomRules(t *testing.T) {
	repo := initSecretScanGitRepo(t)
	writeRepoFile(t, repo, "old.env", "API_KEY=old-value\n")
	gitSecretScan(t, repo, "add", "old.env")
	gitSecretScan(t, repo, "commit", "-m", "old secret")

	customRules := filepath.Join(t.TempDir(), "custom.toml")
	if err := os.WriteFile(customRules, []byte(`[[rules]]
id = "trstctl-custom-token"
description = "trstctl custom token"
regex = '''trst_[a-z0-9]{16}'''
secretGroup = 0
entropy = 3.5
`), 0o600); err != nil {
		t.Fatal(err)
	}
	argsPath := filepath.Join(t.TempDir(), "args.txt")
	configCopy := filepath.Join(t.TempDir(), "config.toml")
	fake := fakeGitleaksCommand(t, argsPath, configCopy, `[]`)

	report, err := (&GitleaksRunner{Binary: fake, AllowedRoots: []string{repo, filepath.Dir(customRules)}}).ScanWithOptions(context.Background(), repo, ScanOptions{
		Mode:            "deep",
		CustomRulesPath: customRules,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Mode != ScanModeGitHistory || !report.CustomRules {
		t.Fatalf("report mode/custom = %q/%v, want git_history with custom rules", report.Mode, report.CustomRules)
	}
	for _, want := range []string{"full-git-history", "custom-rules", "default-rules-100-plus", "entropy-rules"} {
		if !containsString(report.Capabilities, want) {
			t.Fatalf("capabilities %v missing %q", report.Capabilities, want)
		}
	}
	args := readText(t, argsPath)
	for _, want := range []string{"git", "--redact", "--config", "--log-opts", "--all", repo} {
		if !strings.Contains(args, want) {
			t.Fatalf("gitleaks args missing %q:\n%s", want, args)
		}
	}
	config := readText(t, configCopy)
	if !strings.Contains(config, "[extend]\nuseDefault = true") || !strings.Contains(config, `id = "trstctl-custom-token"`) {
		t.Fatalf("wrapper config did not extend defaults and include custom rule:\n%s", config)
	}
}

func TestGitleaksRunnerPlanValidatesWithoutExecutingScannerF39(t *testing.T) {
	repo := initSecretScanGitRepo(t)
	customRules := filepath.Join(repo, "custom.toml")
	if err := os.WriteFile(customRules, []byte(`[[rules]]
id = "trstctl-review-token"
description = "review-only rule"
regex = '''review_[a-z0-9]{16}'''
`), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "scanner-was-executed")
	fake := filepath.Join(t.TempDir(), "gitleaks")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ntouch "+shellQuoteForTest(marker)+"\nexit 99\n"), 0o755); err != nil { // #nosec G306 -- executable is an isolated test fixture
		t.Fatal(err)
	}
	runner := &GitleaksRunner{Binary: fake, AllowedRoots: []string{repo}}

	plan, err := runner.Plan(repo, ScanOptions{Mode: "deep", CustomRulesPath: customRules})
	if err != nil {
		t.Fatal(err)
	}
	resolvedRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	if plan.TargetPath != resolvedRepo || plan.Mode != ScanModeGitHistory || !plan.CustomRules {
		t.Fatalf("plan = %+v, want exact history/custom-rules request", plan)
	}
	if plan.RulesActive != GitleaksDefaultRulesActive+TrstctlRulesActive+1 {
		t.Fatalf("rules_active = %d, want default rules, trstctl's own (P14-L4) and one reviewed custom rule", plan.RulesActive)
	}
	if len(plan.CustomRulesSHA256) != 64 {
		t.Fatalf("custom_rules_sha256 = %q, want canonical SHA-256 evidence", plan.CustomRulesSHA256)
	}
	firstDigest := plan.CustomRulesSHA256
	if err := os.WriteFile(customRules, []byte(`[[rules]]
id = "trstctl-review-token-v2"
description = "changed review-only rule"
regex = '''review_v2_[a-z0-9]{16}'''
`), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := runner.Plan(repo, ScanOptions{Mode: "deep", CustomRulesPath: customRules})
	if err != nil {
		t.Fatal(err)
	}
	if changed.CustomRulesSHA256 == firstDigest {
		t.Fatal("custom-rules content changed without changing the reviewed digest")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("effect-free plan executed scanner; marker stat err = %v", err)
	}
}

func TestGitleaksRunnerRejectsCustomRulesThatWeakenDefaults(t *testing.T) {
	customRules := filepath.Join(t.TempDir(), "custom.toml")
	if err := os.WriteFile(customRules, []byte("[extend]\ndisabledRules = [\"generic-api-key\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := prepareCustomRulesConfig(t.Context(), customRules, []string{filepath.Dir(customRules)}, "")
	if err == nil || !strings.Contains(err.Error(), ErrInvalidCustomRules.Error()) {
		t.Fatalf("prepareCustomRulesConfig err = %v, want invalid custom rules", err)
	}
}

func TestGitleaksRunnerRejectsPathsOutsideConfiguredRoots(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "repository")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	runner := &GitleaksRunner{Binary: "/unused", AllowedRoots: []string{allowed}}
	if _, err := runner.Scan(context.Background(), target); err == nil || !strings.Contains(err.Error(), ErrInvalidScanTarget.Error()) {
		t.Fatalf("Scan outside configured roots err = %v, want invalid scan target", err)
	}
}

// CR-090. A Git history scan must keep the discovered repository root confined.
func TestGitleaksHistoryExecutionRequiresRepositoryRootInAllowlist(t *testing.T) {
	repo := initSecretScanGitRepo(t)
	allowed := filepath.Join(repo, "included")
	if err := os.Mkdir(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	argsPath := filepath.Join(t.TempDir(), "executed")
	binary := fakeGitleaksCommand(t, argsPath, filepath.Join(t.TempDir(), "config.toml"), `[]`)
	runner := &GitleaksRunner{Binary: binary, AllowedRoots: []string{allowed}}
	if _, err := runner.ScanWithOptions(t.Context(), allowed, ScanOptions{Mode: ScanModeGitHistory}); !errors.Is(err, ErrInvalidScanTarget) {
		t.Errorf("history scan returned %v, want confined target refusal", err)
	}
	if _, err := os.Stat(argsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scanner started for a repository outside the configured root: %v", err)
	}
}

func TestServedGitleaksCanScanItsWorkerOwnedCloneWithoutLocalRoots(t *testing.T) {
	checkout := t.TempDir()
	argsPath := filepath.Join(t.TempDir(), "executed")
	binary := fakeGitleaksCommand(t, argsPath, filepath.Join(t.TempDir(), "config.toml"), `[]`)
	runner := NewServedGitleaksRunner(binary, nil)
	if _, err := runner.Scan(t.Context(), checkout); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("ordinary local target should be refused: %v", err)
	}
	if _, err := os.Stat(argsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scanner ran before worker-owned clone admission: %v", err)
	}
	if report, err := runner.ScanClone(t.Context(), checkout); err != nil || report.Scanner != "gitleaks" {
		t.Fatalf("worker-owned clone was not scanned: scanner=%q err=%v", report.Scanner, err)
	}
}

func TestGitleaksRunnerRejectsCustomRulesOutsideConfiguredRoots(t *testing.T) {
	allowed := t.TempDir()
	customRules := filepath.Join(t.TempDir(), "custom.toml")
	if err := os.WriteFile(customRules, []byte("[[rules]]\nid = \"outside\"\nregex = '''outside'''\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareCustomRulesConfig(t.Context(), customRules, []string{allowed}, ""); err == nil || !strings.Contains(err.Error(), ErrInvalidCustomRules.Error()) {
		t.Fatalf("prepareCustomRulesConfig outside configured roots err = %v, want invalid custom rules", err)
	}
}

func fakeGitleaksCommand(t *testing.T, argsPath, configCopy, reportJSON string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gitleaks")
	script := pinnedVersionShellFixture() + `set -eu
report=""
config=""
printf '%s\n' "$@" > ` + shellQuoteForTest(argsPath) + `
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--report-path" ]; then
    shift
    report="$1"
  elif [ "$1" = "--config" ]; then
    shift
    config="$1"
  fi
  shift || true
done
if [ -n "$config" ]; then
  cp "$config" ` + shellQuoteForTest(configCopy) + `
fi
if [ -z "$report" ]; then
  echo "missing --report-path" >&2
  exit 2
fi
cat > "$report" <<'JSON'
` + reportJSON + `
JSON
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	return path
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func shellQuoteForTest(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
