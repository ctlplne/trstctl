// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Resolve native paths from Windows. Never copy the agent's environment or
// search user-controlled program or PowerShell module directories.
func localActionEnvironment(iisImport bool) ([]string, error) {
	root, err := windows.GetWindowsDirectory()
	if err != nil || root == "" {
		return nil, errors.New("connector: Windows directory unavailable")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil || sys == "" {
		return nil, errors.New("connector: Windows system directory unavailable")
	}
	env := []string{"SystemRoot=" + root, "WINDIR=" + root, "PATH=" + sys}
	if iisImport {
		env = append(env, "PSModulePath="+filepath.Join(sys, "WindowsPowerShell", "v1.0", "Modules"))
	}
	return env, nil
}
