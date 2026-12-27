// SPDX-License-Identifier: BUSL-1.1

// Package boundary holds the list of paid code (paid-code.yaml) and checks the
// tree against it: every paid feature of the license table has an entry, every
// listed path exists, and no code outside ee/ that looks paid is left out.
package boundary

import (
	"bytes"
	"fmt"
	"os"
	"sort"

	"gopkg.in/yaml.v3"
)

// ListPath is the list, relative to the repository root.
const ListPath = "tools/paidcode/paid-code.yaml"

// Format names the list's shape.
const Format = "trstctl.paid-code.v1"

// The states of a file outside ee/.
const (
	StateStays     = "stays"
	StateMovesSoon = "moves soon"
)

// Orders are the pieces of work that move paid code. A "moves soon" entry
// names one of them.
var Orders = []string{"company sign-in and audit retention", "console panels", "provider services"}

// List is paid-code.yaml.
type List struct {
	Format string `yaml:"format"`
	// CoreAlways are trees that stay in Core by rule, whatever they look like.
	CoreAlways []CoreRule          `yaml:"core_always"`
	Features   map[string]*Feature `yaml:"features"`
}

// CoreRule is one tree that stays in Core by rule.
type CoreRule struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

// Feature is the code of one paid feature.
type Feature struct {
	// Planned names the order that adds this feature to the license table. A
	// release candidate may not carry a planned feature.
	Planned string `yaml:"planned,omitempty"`
	// NoCode says why a feature has no code at all.
	NoCode string `yaml:"no_code,omitempty"`
	// PaidCode is the implementation under ee/.
	PaidCode []string `yaml:"ee,omitempty"`
	Signals  Signals  `yaml:"signals,omitempty"`
	Outside  []Entry  `yaml:"outside,omitempty"`
}

// Signals are what makes a file outside ee/ look like it holds this feature,
// besides the feature's license constant, the Go packages listed as "moves
// soon" and a package named like one under ee/.
type Signals struct {
	// Imports are Go import paths (with everything below them).
	Imports []string `yaml:"imports,omitempty"`
	// Routes are API path prefixes found in string literals.
	Routes []string `yaml:"routes,omitempty"`
	// Names are whole string literals: command words, job and destination names,
	// flags and setting keys.
	Names []string `yaml:"names,omitempty"`
	// Prefixes are string literal beginnings, such as environment variables.
	Prefixes []string `yaml:"prefixes,omitempty"`
}

// Entry is one file or folder outside ee/.
type Entry struct {
	Path   string `yaml:"path"`
	State  string `yaml:"state"`
	Order  string `yaml:"order,omitempty"`
	Reason string `yaml:"reason"`
	// Covers are the signals that this file is known to carry. A file that
	// stays may carry no other: a new paid route in a shared file fails the
	// check until somebody looks at it.
	Covers []string `yaml:"covers,omitempty"`
}

// Load reads the list and refuses unknown keys.
func Load(path string) (*List, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- developer tool reading the repo paths it is pointed at (CWE-22)
	if err != nil {
		return nil, err
	}
	var l List
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.Format != Format {
		return nil, fmt.Errorf("%s: format is %q, want %q", path, l.Format, Format)
	}
	return &l, nil
}

// FeatureNames returns the listed features in a stable order.
func (l *List) FeatureNames() []string {
	out := make([]string, 0, len(l.Features))
	for name := range l.Features {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
