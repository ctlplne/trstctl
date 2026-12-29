// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The published schema names the fields the host reads, no more and no fewer.
func TestManifestSchemaNamesEveryField(t *testing.T) {
	raw, err := os.ReadFile("../../examples/connector-module/manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Items      json.RawMessage            `json:"items"`
	}
	var top schema
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	fields := func(value any) []string {
		var out []string
		typ := reflect.TypeOf(value)
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			out = append(out, name)
		}
		sort.Strings(out)
		return out
	}
	keys := func(s schema) []string {
		var out []string
		for name := range s.Properties {
			out = append(out, name)
		}
		sort.Strings(out)
		return out
	}
	nested := func(raw json.RawMessage) schema {
		var s schema
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	var manifest Manifest
	for name, pair := range map[string][2][]string{
		"manifest":    {keys(top), fields(manifest)},
		"host_api":    {keys(nested(top.Properties["host_api"])), fields(manifest.HostAPI)},
		"permissions": {keys(nested(top.Properties["permissions"])), fields(manifest.Permissions)},
		"limits":      {keys(nested(top.Properties["limits"])), fields(manifest.Limits)},
		"inputs":      {keys(nested(nested(top.Properties["inputs"]).Items)), fields(ManifestInput{})},
	} {
		if !slices.Equal(pair[0], pair[1]) {
			t.Errorf("%s: schema has %v, the host reads %v", name, pair[0], pair[1])
		}
	}
}
