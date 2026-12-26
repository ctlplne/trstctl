// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A list the contract calls an array is an empty array when there is nothing in
// it. null instead of [] breaks a client that reads its length. This walks every
// collection that can be read on a new installation.
func TestEveryCoreListIsAnArrayWhenEmpty(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "list-reader", []string{"*"})
	get := func(path string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	code, raw := get("/api/v1/openapi.json")
	var doc map[string]any
	if code != http.StatusOK || json.Unmarshal(raw, &doc) != nil {
		t.Fatalf("openapi = %d", code)
	}
	paths, _ := doc["paths"].(map[string]any)
	names := make([]string, 0, len(paths))
	for path := range paths {
		names = append(names, path)
	}
	sort.Strings(names)
	walked := 0
	for _, path := range names {
		item, _ := paths[path].(map[string]any)
		operation, _ := item["get"].(map[string]any)
		schema := jsonPath(operation, "responses", "200", "content", "application/json", "schema")
		if schema == nil || strings.Contains(path, "{") {
			continue
		}
		code, body := get(path)
		if code != http.StatusOK {
			continue
		}
		var value any
		if err := json.Unmarshal(body, &value); err != nil {
			continue
		}
		walked++
		for _, field := range nullArrays(doc, schema, value, "$", 0) {
			t.Errorf("GET %s: %s is null where the contract says array", path, field)
		}
	}
	if walked < 60 {
		t.Fatalf("only %d collections answered; the walk proves too little", walked)
	}
}

func jsonPath(node map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		node, _ = node[key].(map[string]any)
	}
	return node
}

func nullArrays(doc, schema map[string]any, value any, at string, depth int) []string {
	if ref, _ := schema["$ref"].(string); ref != "" {
		schema = jsonPath(doc, "components", "schemas", ref[strings.LastIndex(ref, "/")+1:])
	}
	if schema == nil || depth > 8 {
		return nil
	}
	var out []string
	switch schema["type"] {
	case "array":
		if value == nil {
			return []string{at}
		}
		items, _ := schema["items"].(map[string]any)
		list, _ := value.([]any)
		for _, entry := range list {
			out = append(out, nullArrays(doc, items, entry, at+"[]", depth+1)...)
		}
	case "object":
		object, _ := value.(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		for name, property := range properties {
			if child, present := object[name]; present {
				shape, _ := property.(map[string]any)
				out = append(out, nullArrays(doc, shape, child, at+"."+name, depth+1)...)
			}
		}
	}
	return out
}
