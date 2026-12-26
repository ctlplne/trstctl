// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
)

// A read leaves credential references out, so an update made from what was read keeps them.
func TestKeepHiddenConfig(t *testing.T) {
	stored := json.RawMessage(`{"providers":[{"provider":"hashicorp-vault","token_ref":"env:A","mount":"secret"}],"old":"x"}`)
	for requested, want := range map[string]string{ // #nosec G101 -- names of references, none is a credential (CWE-798)
		`{"providers":[{"provider":"hashicorp-vault","mount":"kv"}]}`:   `{"providers":[{"mount":"kv","provider":"hashicorp-vault","token_ref":"env:A"}]}`,
		`{"providers":[{"provider":"hashicorp-vault","token_ref":""}]}`: `{"providers":[{"provider":"hashicorp-vault","token_ref":""}]}`,
		`{"providers":[]}`: `{"providers":[]}`,
	} {
		got, err := keepHiddenConfig(stored, json.RawMessage(requested))
		if err != nil || string(got) != want {
			t.Errorf("%s = %s, %v; want %s", requested, got, err, want)
		}
	}
}
