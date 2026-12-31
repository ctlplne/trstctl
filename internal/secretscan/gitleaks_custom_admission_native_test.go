// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestServedGitleaksCustomRulesCannotReplaceBaselineOrEscapeConfigScope(t *testing.T) {
	bin := pinnedGitleaks(t)
	for _, mode := range []string{"outside_scope", "default_id", "trstctl_id"} {
		t.Run(mode, func(t *testing.T) {
			parent := t.TempDir()
			target := filepath.Join(parent, testScanTenant)
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			runner, err := NewServedGitleaksRunner(bin, []string{parent}).ForTenant(testScanTenant)
			if err != nil {
				t.Fatal(err)
			}
			custom := filepath.Join(target, "custom.toml")
			input, body, requiredRule := "", "", ""
			if mode == "outside_scope" {
				outside := filepath.Join(t.TempDir(), "owned-outside-config.toml")
				data := "[extend]\nuseDefault=true\n[[rules]]\nid='owned-outside-config-marker'\nregex='OUTSIDE_MARKER'\n"
				if err := os.WriteFile(outside, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
				input = "OUTSIDE_MARKER\n"
				body = "[ EXTEND ]\npath=" + tomlString(outside) + "\n[[rules]]\nid='caller-only'\nregex='CALLER_MARKER'\n"
				requiredRule = "owned-outside-config-marker"
			} else {
				name := "github-classic-token"
				requiredRule = "github-pat"
				if mode == "trstctl_id" {
					name = "trstctl-api-token"
					requiredRule = "trstctl-api-token"
				}
				for _, token := range tokenCorpus() {
					if token.Name == name {
						input = token.Sample + "\n"
					}
				}
				if input == "" {
					t.Fatal("synthetic corpus sample is missing")
				}
				body = "[[rules]]\nid='" + requiredRule + "'\nregex='^NO_TOKEN_VALUE_HERE$'\n"
			}
			if err := os.WriteFile(filepath.Join(target, "sample.txt"), []byte(input), 0o600); err != nil {
				t.Fatal(err)
			}
			baseline, err := runner.ScanWithOptions(t.Context(), target, ScanOptions{})
			if err != nil {
				t.Fatal("actual baseline scanner failed")
			}
			wantBaseline := 1
			if mode == "outside_scope" {
				wantBaseline = 0
			}
			if len(baseline.Findings) != wantBaseline {
				t.Fatal("independent native baseline finding count is wrong")
			}
			if wantBaseline == 1 && baseline.Findings[0].RuleID != requiredRule {
				t.Fatal("independent baseline rule is wrong")
			}
			if err := os.WriteFile(custom, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, admission := loadCustomRulesFragment(t.Context(), custom, []string{target})
			if errors.Is(admission, ErrInvalidCustomRules) {
				report, scanErr := runner.ScanWithOptions(t.Context(), target, ScanOptions{CustomRulesPath: custom})
				if !errors.Is(scanErr, ErrInvalidCustomRules) || report.Scanner != "" {
					t.Fatal("the actual scan path bypassed custom-rule admission")
				}
				return
			}
			if admission != nil {
				t.Fatal("custom admission failed before the intended native behavior")
			}
			report, err := runner.ScanWithOptions(t.Context(), target, ScanOptions{CustomRulesPath: custom})
			if err != nil {
				t.Fatal("accepted custom fragment did not reach the intended native scan")
			}
			outsideMarker := false
			for _, finding := range report.Findings {
				outsideMarker = outsideMarker || finding.RuleID == "owned-outside-config-marker"
			}
			if mode == "outside_scope" {
				if !outsideMarker {
					t.Fatal("accepted fragment did not reach the owned outside-config marker")
				}
			} else if len(report.Findings) != 0 {
				t.Fatal("the custom override did not lose the independent planted positive")
			}
			t.Logf("NATIVE_CUSTOM_ADMISSION mode=%s accepted=true baseline=%d custom=%d outside_marker=%t", mode, len(baseline.Findings), len(report.Findings), outsideMarker)
			t.Fatal("add-only custom rules replaced a reserved rule or expanded config file authority")
		})
	}
}
