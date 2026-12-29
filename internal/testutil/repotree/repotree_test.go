// SPDX-License-Identifier: BUSL-1.1

package repotree

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type recorder struct{ skipped, failed string }

func (r *recorder) Helper()                      {}
func (r *recorder) Skip(args ...any)             { r.skipped = fmt.Sprint(args...) }
func (r *recorder) Fatalf(f string, args ...any) { r.failed = fmt.Sprintf(f, args...) }

func copyOfTheSource(t *testing.T, paid bool) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module trstctl.com/trstctl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirs := []string{"internal/x"}
	if paid {
		dirs = append(dirs, "ee")
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(filepath.Join(root, "internal/x"))
}

func TestWithPaidCodeNothingIsSkippedOrDropped(t *testing.T) {
	copyOfTheSource(t, true)
	r := &recorder{}
	NeedPaidCode(r)
	folders := Trees(r, "../../internal", "../../ee")
	list := DropPaid(r, map[string]int{"ee/a.go": 1, "internal/b.go": 1})
	if r.skipped != "" || r.failed != "" || len(folders) != 2 || len(list) != 2 {
		t.Fatalf("skip %q, failure %q, folders %v, list %v", r.skipped, r.failed, folders, list)
	}
}

func TestWithoutPaidCodeTheCheckSaysWhyItSkips(t *testing.T) {
	copyOfTheSource(t, false)
	t.Setenv(RequirePaidCodeEnv, "")
	r := &recorder{}
	NeedPaidCode(r)
	if r.skipped != NoPaidCode || r.failed != "" {
		t.Fatalf("skip %q, failure %q", r.skipped, r.failed)
	}
	folders := Trees(r, "internal", "ee", "../../ee/kms", "cmd", "deep/ee")
	if want := []string{"internal", "cmd", "deep/ee"}; !slices.Equal(folders, want) {
		t.Fatalf("folders %v, want %v", folders, want)
	}
	list := DropPaid(r, map[string]int{"ee/a.go:f": 1, "internal/b.go:f": 1})
	if len(list) != 1 || list["internal/b.go:f"] != 1 {
		t.Fatalf("list %v", list)
	}
}

func TestALaneThatRequiresPaidCodeFailsWithoutIt(t *testing.T) {
	copyOfTheSource(t, false)
	t.Setenv(RequirePaidCodeEnv, "1")
	r := &recorder{}
	NeedPaidCode(r)
	if r.failed == "" {
		t.Fatal("a lane that requires ee/ did not fail without it")
	}
}
