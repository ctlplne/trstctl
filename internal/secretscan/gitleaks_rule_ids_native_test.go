// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func nativeGitleaksRuleIDs(t *testing.T, bin, target, config string) []string {
	t.Helper()
	report := filepath.Join(t.TempDir(), "catalog.sarif.json")
	cmd := exec.CommandContext(t.Context(), bin, "dir", target, "--config", config, "--redact", "--no-banner", // #nosec G204 -- resolved pinned scanner and test-owned inputs (CWE-78)
		"--report-format", "sarif", "--report-path", report, "--exit-code", "0")
	cmd.Env = sanitizedGitleaksEnv(os.Environ())
	if err := cmd.Run(); err != nil {
		t.Fatalf("pinned native rule catalog failed: %v", err)
	}
	raw, err := os.ReadFile(report) // #nosec G304 -- report path created by this test (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &sarif); err != nil || len(sarif.Runs) != 1 {
		t.Fatal("pinned native SARIF rule catalog is invalid")
	}
	ids := map[string]bool{}
	for _, rule := range sarif.Runs[0].Tool.Driver.Rules {
		ids[rule.ID] = true
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	slices.Sort(ordered)
	return ordered
}

func TestPinnedGitleaksDefaultRuleCatalogMatchesShippedIDs(t *testing.T) {
	bin := pinnedGitleaks(t)
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "sample.txt"), []byte("harmless input\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "defaults.toml")
	if err := os.WriteFile(config, []byte("[extend]\nuseDefault=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	actual := nativeGitleaksRuleIDs(t, bin, target, config)
	expected := append([]string(nil), pinnedGitleaksDefaultRuleIDs[:]...)
	slices.Sort(expected)
	if len(actual) != GitleaksDefaultRulesActive || !slices.Equal(actual, expected) {
		t.Fatalf("pinned native default IDs disagree: actual=%d shipped=%d published floor=%d", len(actual), len(expected), GitleaksDefaultRulesActive)
	}
}

func TestServedGitleaksCountsUniqueMergedRuleIDsAgainstNativeCatalog(t *testing.T) {
	bin := pinnedGitleaks(t)
	for _, tc := range []struct {
		name       string
		repository bool
		custom     bool
		want       int
	}{
		{"normal", false, false, GitleaksDefaultRulesActive + TrstctlRulesActive},
		{"repository overrides", true, false, GitleaksDefaultRulesActive + TrstctlRulesActive + 1},
		{"duplicate custom ID", false, true, GitleaksDefaultRulesActive + TrstctlRulesActive + 1},
		{"repository and duplicate custom ID", true, true, GitleaksDefaultRulesActive + TrstctlRulesActive + 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			target := filepath.Join(parent, testScanTenant)
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.repository {
				root := filepath.Clean(filepath.Join("..", ".."))
				if err := os.WriteFile(filepath.Join(target, ".gitleaks.toml"), []byte(readRepoFile(t, root, ".gitleaks.toml")), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			value := strings.Join([]string{"q9BZ3sNfH72WmRa4", "T8VkP65cYxU1dLoE"}, "")
			if err := os.WriteFile(filepath.Join(target, "sample.env"), []byte("API_KEY="+value+"\nCONTROL\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			custom := ""
			if tc.custom {
				custom = filepath.Join(target, "custom.toml")
				body := "[[rules]]\nid='operator-rule'\nregex='EARLIER'\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n"
				if err := os.WriteFile(custom, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			runner, err := NewServedGitleaksRunner(bin, []string{parent}).ForTenant(testScanTenant)
			if err != nil {
				t.Fatal(err)
			}
			opts := ScanOptions{CustomRulesPath: custom}
			plan, err := runner.PlanContext(t.Context(), target, opts)
			if err != nil {
				t.Fatal(err)
			}
			report, err := runner.ScanWithOptions(t.Context(), target, opts)
			if err != nil {
				t.Fatal(err)
			}
			config, cleanup, err := prepareCustomRulesConfig(t.Context(), custom, []string{target}, target)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			actual := nativeGitleaksRuleIDs(t, bin, target, config)
			if len(actual) != tc.want || report.RulesActive != len(actual) || plan.RulesActive != len(actual) {
				t.Fatalf("native=%d planned=%d reported=%d want=%d", len(actual), plan.RulesActive, report.RulesActive, tc.want)
			}
			for _, id := range pinnedGitleaksDefaultRuleIDs {
				if !slices.Contains(actual, id) {
					t.Fatalf("native config lost a published default rule: %q", id)
				}
			}
		})
	}
}
