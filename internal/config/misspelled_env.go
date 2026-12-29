// SPDX-License-Identifier: BUSL-1.1

package config

import (
	_ "embed"
	"os"
	"regexp"
	"slices"
	"strings"
)

const envPrefix = "TRSTCTL_"

//go:embed known_env_names.txt
var knownEnvNamesFile string

// envReadElsewhere names variables that are no setting of the server and still belong to
// trstctl, although their names are close to one.
var envReadElsewhere = []string{"TRSTCTL_CONFIG_FILE", "TRSTCTL_FIPS", "TRSTCTL_CA_FILE", "TRSTCTL_SERVER_NAME", "TRSTCTL_GITLEAKS_BIN",
	"TRSTCTL_DR_POSTGRES_DSN", "TRSTCTL_DR_POSTGRES_ALLOW_PLAINTEXT"}

// kubernetesServiceLink matches the variables that Kubernetes makes for a Service named
// trstctl in every pod of the namespace.
var kubernetesServiceLink = regexp.MustCompile(`^TRSTCTL_(SERVICE_HOST|SERVICE_PORT(_[A-Z0-9_]+)?|PORT(_[0-9]+_(TCP|UDP)(_[A-Z]+)?)?)$`)

// knownEnvNames returns every variable that a trstctl program reads: the server's settings
// and the names that the agent, the CLI, the signer, the installer, the Helm chart and the
// pages use. The list is made from the repository and kept current by a test.
func knownEnvNames() []string {
	return strings.Fields(knownEnvNamesFile)
}

// MisspelledEnv returns the variables of an environment (in os.Environ form) that no
// trstctl program reads, each with the closest name that one reads, or "" when none is
// close. Such a variable has no effect, and nothing else says so. A name that another
// variable's value or the settings file mentions is left alone: a setting may name the
// variable that holds a secret.
func MisspelledEnv(environ []string) map[string]string {
	values := map[string]string{}
	for _, entry := range environ {
		if name, value, ok := strings.Cut(entry, "="); ok && strings.HasPrefix(name, envPrefix) && value != "" {
			values[name] = value
		}
	}
	if len(values) == 0 {
		return nil
	}
	settings := envSettings(func(name string) string { return values[name] })
	known := slices.Concat(settings, envReadElsewhere, knownEnvNames())
	slices.Sort(known)
	known = slices.Compact(known)
	mentioned := settingsFileText(environ)
	for _, entry := range environ {
		if _, value, ok := strings.Cut(entry, "="); ok {
			mentioned += "\n" + value
		}
	}
	out := map[string]string{}
	for name := range values {
		if _, found := slices.BinarySearch(known, name); found || kubernetesServiceLink.MatchString(name) || strings.Contains(mentioned, name) {
			continue
		}
		out[name] = closestSetting(name, known)
	}
	return out
}

// settingsFileText is the settings file of an environment, or "" when it has none.
func settingsFileText(environ []string) string {
	for _, entry := range environ {
		if path, ok := strings.CutPrefix(entry, "TRSTCTL_CONFIG_FILE="); ok && path != "" {
			data, err := os.ReadFile(path) // #nosec G304 -- the operator's own config file (CWE-22)
			if err != nil {
				return ""
			}
			return string(data)
		}
	}
	return ""
}

// MisspelledProcessEnv is MisspelledEnv of this process. The server package never reads its
// whole environment itself, where a tenant's settings could reach a credential of the host.
func MisspelledProcessEnv() map[string]string { return MisspelledEnv(os.Environ()) }

// envSettings returns every variable that the configuration is read from. A few are read
// only when another one is set, so it is read twice: from nothing, and from the values.
func envSettings(getenv func(string) string) []string {
	var names []string
	for _, read := range []func(string) string{func(string) string { return "" }, getenv} {
		Default().applyEnv(func(name string) string {
			names = append(names, name)
			return read(name)
		})
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !strings.HasPrefix(name, envPrefix) })
	slices.Sort(names)
	return slices.Compact(names)
}

// closestSetting returns the only setting that this name is without its first words, as in
// NOT_BEFORE_SKEW for LIFECYCLE_NOT_BEFORE_SKEW, or else the one that a few changed letters
// turn it into.
func closestSetting(name string, settings []string) string {
	words := strings.TrimPrefix(name, envPrefix)
	if strings.Contains(words, "_") {
		var longer []string
		for _, setting := range settings {
			if strings.HasSuffix(setting, "_"+words) {
				longer = append(longer, setting)
			}
		}
		if len(longer) == 1 {
			return longer[0]
		}
	}
	best, bestCost := "", min(len(words)/5, 3)+1
	for _, setting := range settings {
		if cost := editDistance(words, strings.TrimPrefix(setting, envPrefix)); cost < bestCost {
			best, bestCost = setting, cost
		}
	}
	return best
}

// editDistance counts the letters to change, add or remove to turn a into b.
func editDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		diagonal := row[0]
		row[0] = i
		for j := 1; j <= len(b); j++ {
			cost := diagonal
			if a[i-1] != b[j-1] {
				cost++
			}
			diagonal = row[j]
			row[j] = min(cost, row[j]+1, row[j-1]+1)
		}
	}
	return row[len(b)]
}
