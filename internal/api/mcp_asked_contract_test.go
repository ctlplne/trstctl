// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Every argument that looks like a secret is on one of two lists: hidden from the reviewer,
// or shown with the reason why it is none. A new field cannot slip past either way.
func TestEveryFieldThatLooksLikeASecretIsOnAList(t *testing.T) {
	a := New(nil, nil, nil)
	met := map[string]string{}
	var walk func(s *Schema, operation string, depth int)
	walk = func(s *Schema, operation string, depth int) {
		for s != nil && s.Ref != "" {
			s = a.spec.Components.Schemas[strings.TrimPrefix(s.Ref, "#/components/schemas/")]
		}
		if s == nil || depth > 8 {
			return
		}
		for name, child := range s.Properties {
			met[name] = operation
			walk(child, operation, depth+1)
		}
		walk(s.Items, operation, depth+1)
		walk(s.AdditionalProperties, operation, depth+1)
	}
	for _, rt := range a.routes() {
		if rt.reqSchema == "" || !rt.mutation && rt.method != http.MethodDelete {
			continue
		}
		walk(&Schema{Ref: "#/components/schemas/" + rt.reqSchema}, rt.opID, 0)
		for _, p := range mcpPathParamNames(rt.path) {
			met[p] = rt.opID
		}
	}
	if len(met) < 500 {
		t.Fatalf("the walk met only %d names", len(met))
	}
	var missing []string
	for name, operation := range met {
		_, hidden := mcpSecretArguments[name]
		_, cleared := mcpNotSecretArguments[name]
		if hidden && cleared {
			t.Errorf("%s is on both lists", name)
		}
		if !hidden && !cleared && mcpSecretShaped.MatchString(name) && !mcpReferenceArgument.MatchString(name) {
			missing = append(missing, name+" ("+operation+")")
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		t.Errorf("put each on mcpSecretArguments or mcpNotSecretArguments: %s", strings.Join(missing, ", "))
	}
	for _, name := range []string{"value", "current_passphrase", "seed", "token", "sealed_key_v2", "browser_cookies", "plaintext", "ciphertext", "attestations", "data"} {
		if mcpHiddenReason("/api/v1/anything", name) == "" {
			t.Errorf("%s would be shown", name)
		}
	}
	for _, name := range []string{"credential_ref", "token_ref", "endpoint_url", "path", "command", "query", "module", "allowed_dns_suffixes"} {
		if reason := mcpHiddenReason("/api/v1/anything", name); reason != "" {
			t.Errorf("%s is hidden: %s", name, reason)
		}
	}
}
