// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/protocol"
)

// The version table in operations.md promises that the command line and the
// agents of the last release keep working. testdata/released-operations.txt
// holds that release's operations with the request fields they take; replace it,
// and the version here, when a release is published.
const lastRelease, lastReleaseAgentProtocol = "0.7.5", 1

// nothingUnreleased says whether the changelog's list of unreleased changes is empty or missing.
func nothingUnreleased(changelog string) bool {
	_, list, found := strings.Cut(changelog, "## [Unreleased]")
	if !found {
		return true
	}
	list, _, _ = strings.Cut(list, "\n## [")
	return strings.TrimSpace(list) == ""
}

func TestAnEmptyListOfUnreleasedChangesIsNotAnUnreleasedChange(t *testing.T) {
	for changelog, want := range map[string]bool{
		"## [Unreleased]\n\n## [0.7.6] - 2026-12-29\n\n- A change.\n":              true,
		"## [0.7.6] - 2026-12-29\n\n- A change.\n":                                 true,
		"## [Unreleased]\n\n### Fixed\n\n- A change.\n\n## [0.7.6] - 2026-12-29\n": false,
		"## [Unreleased]\n\n- A change.\n":                                         false,
	} {
		if got := nothingUnreleased(changelog); got != want {
			t.Errorf("%q: nothing unreleased is %v, want %v", changelog, got, want)
		}
	}
}

func TestTheLastReleaseKeepsWorkingAsTheVersionTableSays(t *testing.T) {
	changelog := read(t, "../CHANGELOG.md")
	releases := regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`).FindAllStringSubmatch(changelog, 2)
	// The commit that is tagged names its own release on top, above it at most an empty list of
	// unreleased changes. The first entry after it asks for the renewal.
	if len(releases) == 2 && nothingUnreleased(changelog) {
		releases = releases[1:]
	}
	if len(releases) == 0 || releases[0][1] != lastRelease {
		t.Fatalf("the newest release in the changelog is %v: renew testdata/released-operations.txt and the version table for it", releases)
	}
	table := read(t, "operations.md")
	if !strings.Contains(table, "for the last release, "+lastRelease) || !strings.Contains(table, "| This release | This release and "+lastRelease+" |") {
		t.Fatalf("operations.md does not say how %s works with this release", lastRelease)
	}
	if !protocol.Supported(lastReleaseAgentProtocol) {
		t.Fatalf("this control plane refuses the agents of %s", lastRelease)
	}

	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(read(t, "../internal/api/testdata/openapi.golden.json")), &spec); err != nil {
		t.Fatal(err)
	}
	type schema struct {
		Ref        string                     `json:"$ref"`
		Properties map[string]json.RawMessage `json:"properties"`
		AllOf      []json.RawMessage          `json:"allOf"`
		OneOf      []json.RawMessage          `json:"oneOf"`
		AnyOf      []json.RawMessage          `json:"anyOf"`
	}
	var fields func(raw json.RawMessage, into map[string]bool, seen map[string]bool)
	fields = func(raw json.RawMessage, into, seen map[string]bool) {
		var s schema
		if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
			return
		}
		if name := s.Ref[strings.LastIndex(s.Ref, "/")+1:]; name != "" && !seen[name] {
			seen[name] = true
			fields(spec.Components.Schemas[name], into, seen)
		}
		for name := range s.Properties {
			into[name] = true
		}
		for _, group := range [][]json.RawMessage{s.AllOf, s.OneOf, s.AnyOf} {
			for _, part := range group {
				fields(part, into, seen)
			}
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(read(t, "testdata/released-operations.txt")), "\n") {
		parts := strings.Fields(line)
		method, path := strings.ToLower(parts[0]), parts[1]
		raw, ok := spec.Paths[path][method]
		if !ok {
			t.Errorf("%s of %s calls %s %s, which is gone", "trstctl-cli", lastRelease, parts[0], path)
			continue
		}
		if len(parts) < 3 {
			continue
		}
		var op struct {
			RequestBody struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		}
		if err := json.Unmarshal(raw, &op); err != nil {
			t.Fatal(err)
		}
		accepted := map[string]bool{}
		fields(op.RequestBody.Content["application/json"].Schema, accepted, map[string]bool{})
		for _, field := range strings.Split(parts[2], ",") {
			if !accepted[field] {
				t.Errorf("%s %s no longer takes the field %q that %s sends", parts[0], path, field, lastRelease)
			}
		}
	}
}
