// SPDX-License-Identifier: BUSL-1.1

package auditsink

import (
	"encoding/json"
	"testing"
)

// N0251: Object keeps key order and stays valid JSON for hostile values.
func TestN0251ObjectIsValidJSONForControlCharacters(t *testing.T) {
	got := Object("agent_id", "a\x01\x7f\xff\"b", "n", 3)
	if !json.Valid(got) {
		t.Fatalf("invalid JSON: %q", got)
	}
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil || m["n"] != float64(3) {
		t.Fatalf("decode %q: %v", got, err)
	}
	if string(Object("a", "x", "b", "y")) != `{"a":"x","b":"y"}` {
		t.Fatalf("order lost: %s", Object("a", "x", "b", "y"))
	}
	if string(Object()) != `{}` {
		t.Fatal("empty object")
	}
}
