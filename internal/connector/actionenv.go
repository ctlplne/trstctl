// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	actionEnvVariables = 32
	actionEnvValue     = 4096
)

// ValidateActionEnv checks the variables a host profile gives one action. The
// profile is the host owner's file, so the values are theirs; names that steer
// the dynamic loader are refused, because they change which code the pinned
// program runs.
func ValidateActionEnv(action string, env map[string]string) error {
	if len(env) > actionEnvVariables {
		return fmt.Errorf("connector: action %q names more than %d environment variables", action, actionEnvVariables)
	}
	for name, value := range env {
		if !validEnvName(name) {
			return fmt.Errorf("connector: action %q has an environment variable name %q that is not letters, digits and underscores", action, name)
		}
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") ||
			slices.Contains([]string{"GCONV_PATH", "GLIBC_TUNABLES", "LIBPATH", "SHLIB_PATH"}, upper) {
			return fmt.Errorf("connector: action %q may not set %s, which changes the code the program loads", action, name)
		}
		if len(value) > actionEnvValue || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("connector: action %q has a value for %s that is too long or holds a line break", action, name)
		}
	}
	return nil
}

func validEnvName(name string) bool {
	if name == "" || len(name) > 128 || name[0] >= '0' && name[0] <= '9' {
		return false
	}
	for _, r := range name {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

var secretName = regexp.MustCompile(`(?i)pass|pwd|secret|token|auth|credential|api_?-?key|private_?-?key`)

// NamesSecret reports whether a variable or an option of this name holds a secret.
func NamesSecret(name string) bool { return secretName.MatchString(name) }

// withoutOwnSecrets takes the secrets that the profile itself gave an action out of what the
// action wrote: a program may repeat its password, or its whole command line, when it fails. A
// value that names a file says where the secret is, and stays.
func withoutOwnSecrets(output string, a LocalAction) string {
	hide := func(name, value string) {
		if NamesSecret(name) && len(value) >= 4 && !NamesFile(value) {
			output = strings.ReplaceAll(output, value, "[redacted]")
		}
	}
	for name, value := range a.Env {
		hide(name, value)
	}
	for i, arg := range a.Args {
		name, value, joined := strings.Cut(arg, "=")
		if !strings.HasPrefix(name, "-") {
			continue
		}
		if !joined && i+1 < len(a.Args) {
			value = a.Args[i+1]
		}
		hide(name, value)
	}
	return output
}

// NamesFile reports whether value is the path of a file that exists. A secret can begin
// with a slash too, so the slash alone does not make it a path.
func NamesFile(value string) bool {
	if !filepath.IsAbs(value) {
		return false
	}
	_, err := os.Stat(value)
	return err == nil
}

// withActionEnv adds the action's own variables after the fixed ones, so a
// profile can also replace PATH for a program that needs one.
func withActionEnv(base []string, env map[string]string) []string {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		base = append(base, name+"="+env[name])
	}
	return base
}
