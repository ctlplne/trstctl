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

func TestGitleaksRuleMetadataMatchesPinnedNativeMergeContract(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"defaults", "[extend]\nuseDefault=true\n", GitleaksDefaultRulesActive},
		{"default overrides", "[extend]\nuseDefault=true\n[[rules]]\nid='generic-api-key'\npath='.*'\n[[rules]]\nid='private-key'\npath='.*'\n", GitleaksDefaultRulesActive},
		{"one new rule", "[extend]\nuseDefault=true\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n", GitleaksDefaultRulesActive + 1},
		{"duplicate custom ID", "[[rules]]\nid='operator-rule'\nregex='EARLIER'\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n", 1},
		{"comment is not true", "[extend]\nuseDefault=false # true is only a comment\n[[rules]]\nid='only'\nregex='CONTROL'\n", 1},
		{"table text inside description", "[[rules]]\nid='only'\nregex='CONTROL'\ndescription='''\n[[rules]]\nid='phantom'\n'''\n", 1},
		{"weak native conversions", "[extend]\nuseDefault=\"true\"\n[[rules]]\nid=123\nregex='CONTROL'\n", GitleaksDefaultRulesActive + 1},
		{"schema key case", "[[RULES]]\nID='only'\nREGEX='CONTROL'\n", 1},
		{"rule ID case is retained", "[[rules]]\nid='only'\nregex='CONTROL'\n[[rules]]\nid='Only'\nregex='CONTROL'\n", 2},
		{"rule ID spaces are retained", "[[rules]]\nid='only'\nregex='CONTROL'\n[[rules]]\nid=' only '\nregex='CONTROL'\n", 2},
		{"upper table overwrites lowercase", "[extend]\nuseDefault=false\n[EXTEND]\nuseDefault=true\n[[rules]]\nid='only'\nregex='CONTROL'\n", GitleaksDefaultRulesActive + 1},
		{"upper table can disable inheritance", "[extend]\nuseDefault=true\n[EXTEND]\nuseDefault=false\n[[rules]]\nid='only'\nregex='CONTROL'\n", 1},
		{"camel field overwrites lowercase", "[extend]\nusedefault=false\nuseDefault=true\n[[rules]]\nid='only'\nregex='CONTROL'\n", GitleaksDefaultRulesActive + 1},
		{"equivalent aliases remain valid", "[Extend]\nuseDefault=true\n[EXTEND]\nuseDefault='true'\n[[rules]]\nid='only'\nregex='CONTROL'\n", GitleaksDefaultRulesActive + 1},
		{"empty disabled list is equivalent to absent", "[Extend]\nuseDefault=true\n[EXTEND]\nuseDefault=true\ndisabledRules=[]\n[[rules]]\nid='only'\nregex='CONTROL'\n", GitleaksDefaultRulesActive + 1},
		// These characterize standalone native config merging. Served repository
		// admission removes disabledRules and forces the published default floor.
		{"disabled inherited rules", "[extend]\nuseDefault=true\ndisabledRules=['private-key','generic-api-key']\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n", GitleaksDefaultRulesActive - 1},
		{"disabled explicit rule remains", "[extend]\nuseDefault=true\ndisabledRules=['generic-api-key']\n[[rules]]\nid='generic-api-key'\nregex='CONTROL'\n", GitleaksDefaultRulesActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := parseGitleaksRuleMetadata([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(metadata.mergeRuleIDs(nil)); got != tc.want {
				t.Fatalf("unique rules=%d, native contract wants%d", got, tc.want)
			}
		})
	}
}

func TestGitleaksRuleMetadataRefusesNondeterministicNativeAliases(t *testing.T) {
	for _, body := range []string{
		"[Extend]\nuseDefault=true\n[EXTEND]\nuseDefault=false\n[[rules]]\nid='only'\nregex='CONTROL'\n",
		"[extend]\nUseDefault=true\nuseDefault=false\n[[rules]]\nid='only'\nregex='CONTROL'\n",
		"[extend]\nuseDefault=true\n[[rules]]\nID='private-key'\nId='operator-rule'\nregex='CONTROL'\n",
	} {
		if _, err := parseGitleaksRuleMetadata([]byte(body)); !errors.Is(err, ErrInvalidCustomRules) || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("native alias ambiguity returned an exact estimate: %v", err)
		}
	}
}

func TestGitleaksRuleMetadataRejectsInvalidNativeShapeWithoutInputDiagnostics(t *testing.T) {
	for _, body := range []string{
		"[[rules]]\nid='unterminated-input-canary\n",
		"[[rules]]\nregex='CONTROL'\n",
		"[[rules]]\nid='  '\nregex='CONTROL'\n",
		"[extend]\nuseDefault=true\npath='input-canary'\n",
		"rules='input-canary'\n",
	} {
		if _, err := parseGitleaksRuleMetadata([]byte(body)); !errors.Is(err, ErrInvalidCustomRules) || strings.Contains(err.Error(), "input-canary") {
			t.Fatalf("invalid metadata must fail safely: %v", err)
		}
	}
}

func TestCustomGitleaksMetadataPreservesAddOnlyPolicy(t *testing.T) {
	for _, body := range []string{
		"[[rules]]\nid='github-pat'\nregex='CONTROL'\n",
		"[[rules]]\nid='trstctl-api-token'\nregex='CONTROL'\n",
		"[[rules]]\nid=\"github\\u002dpat\"\nregex='CONTROL'\n",
		"[ EXTEND ]\npath='outside-input-canary'\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n",
		"[\"ex\\u0074end\"]\nuseDefault=true\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n",
		"[\"al\\u006cowlist\"]\npaths=['.*']\n[[rules]]\nid='operator-rule'\nregex='CONTROL'\n",
		"# [[rules]] is only a comment\n",
	} {
		if err := validateCustomRulesFragment([]byte(body)); !errors.Is(err, ErrInvalidCustomRules) || strings.Contains(err.Error(), "input-canary") {
			t.Fatalf("non-additive fragment was admitted or echoed its input: %v", err)
		}
	}
	for _, id := range []string{"operator-rule", " github-pat ", "GitHub-PAT"} {
		body := "[[rules]]\nid='" + id + "'\nregex='CONTROL'\n"
		if err := validateCustomRulesFragment([]byte(body)); err != nil {
			t.Fatalf("distinct native rule ID %q was changed or refused: %v", id, err)
		}
	}
}

func TestGitleaksRuleCountKeepsBoundedNoFollowExtensionReads(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := write("base.toml", "[extend]\nuseDefault=true\n[[rules]]\nid='base-only'\nregex='CONTROL'\n")
	child := write("child.toml", "[extend]\npath="+tomlString(base)+"\n[[rules]]\nid='base-only'\npath='.*'\n[[rules]]\nid='child-only'\nregex='CONTROL'\n")
	if got, err := countGitleaksRules(child); err != nil || got != GitleaksDefaultRulesActive+2 {
		t.Fatalf("one-file merge=%d,%v; want defaults and two unique additions", got, err)
	}
	grandchild := write("grandchild.toml", "[extend]\npath="+tomlString(child)+"\n")
	if got, err := countGitleaksRules(grandchild); !errors.Is(err, ErrInvalidCustomRules) || got != 0 {
		t.Fatalf("unsupported chain returned a partial count: %d,%v", got, err)
	}
	link := filepath.Join(dir, "linked.toml")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	if got, err := countGitleaksRules(link); err == nil || got != 0 {
		t.Fatalf("symlink metadata was admitted: %d,%v", got, err)
	}
	large := write("large.toml", strings.Repeat("#", 2<<20+1))
	if got, err := countGitleaksRules(large); err == nil || got != 0 {
		t.Fatalf("oversized metadata was admitted: %d,%v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := countGitleaksRulesContext(ctx, base); !errors.Is(err, context.Canceled) || got != 0 {
		t.Fatalf("cancelled metadata read=%d,%v", got, err)
	}
}

func TestGitleaksPlanKeepsDefaultFloorAfterRepositoryDisableRequest(t *testing.T) {
	for _, tc := range []struct {
		name     string
		disabled string
		refused  bool
	}{
		{"false inheritance request is sanitized", "", false},
		{"explicit disable request is refused", "disabledRules=['private-key','generic-api-key']\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			body := "[extend]\nuseDefault=false\n" + tc.disabled + "[[rules]]\nid='operator-rule'\nregex='CONTROL'\n"
			if err := os.WriteFile(filepath.Join(repo, ".gitleaks.toml"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			args := filepath.Join(t.TempDir(), "executed")
			bin := fakeGitleaksCommand(t, args, filepath.Join(t.TempDir(), "config"), `[]`)
			runner := &GitleaksRunner{Binary: bin, AllowedRoots: []string{repo}}
			plan, err := runner.PlanContext(t.Context(), repo, ScanOptions{})
			if tc.refused {
				if !errors.Is(err, ErrInvalidCustomRules) {
					t.Fatalf("forbidden repository settings were admitted: %v", err)
				}
			} else if err != nil || plan.RulesActive != GitleaksDefaultRulesActive+TrstctlRulesActive+1 {
				t.Fatalf("sanitized inheritance request did not keep the default floor: rules=%d error=%v", plan.RulesActive, err)
			}
			if _, err := os.Stat(args); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("metadata plan executed the scanner: %v", err)
			}
		})
	}
}

func FuzzGitleaksRuleMetadata(f *testing.F) {
	for _, seed := range []string{
		"[extend]\nuseDefault=true\n",
		"[[rules]]\nid='one'\nregex='CONTROL'\n[[rules]]\nid='one'\nregex='LATER'\n",
		"[[rules]]\nid='one'\ndescription='''\n[[rules]]\n'''\nregex='CONTROL'\n",
		"[extend]\nuseDefault=false # true\n",
		"[[rules]]\nid='unfinished\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 2<<20 {
			return
		}
		metadata, err := parseGitleaksRuleMetadata(body)
		if err != nil {
			return
		}
		ids := metadata.mergeRuleIDs(nil)
		if len(ids) > GitleaksDefaultRulesActive+len(metadata.Rules) {
			t.Fatal("metadata manufactured rule IDs outside the inherited/declared sets")
		}
		if _, present := ids[""]; present {
			t.Fatal("an empty rule ID entered active evidence")
		}
	})
}
