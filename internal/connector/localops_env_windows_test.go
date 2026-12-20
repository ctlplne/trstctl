// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsLocalActionSystemEnvironment(t *testing.T) {
	root, err := windows.GetWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "untrusted-path")
	t.Setenv("PSModulePath", "untrusted-modules")
	t.Setenv("TRSTCTL_TEST_SENTINEL", "must not propagate")
	t.Setenv("WINDIR", "other")
	for _, iis := range []bool{false, true} {
		env, err := localActionEnvironment(iis)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"SystemRoot=" + root, "WINDIR=" + root, "PATH=" + sys}
		if iis {
			want = append(want, "PSModulePath="+filepath.Join(sys, "WindowsPowerShell", "v1.0", "Modules"))
		}
		if !slices.Equal(env, want) {
			t.Fatal("unexpected program or module search environment")
		}
	}
}
