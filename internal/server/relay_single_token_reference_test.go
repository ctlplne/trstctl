// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
)

// TestC0369RelayRedemptionOpensOnlyTheTokenRef: a free-text field that reads
// as a stored secret reference is never opened for the relay.
func TestC0369RelayRedemptionOpensOnlyTheTokenRef(t *testing.T) {
	ok := json.RawMessage(`{"instance_url":"https://sn.example","ci_query":"sys_class_name=cmdb_ci","token_ref":"secret://sn-token"}`)
	refs, err := singleTokenReference(ok)
	if err != nil || len(refs) != 1 || refs[0] != "secret://sn-token" {
		t.Fatalf("legitimate payload = %v, %v", refs, err)
	}
	for name, payload := range map[string]json.RawMessage{
		"query names another secret": json.RawMessage(`{"ci_query":"secret://other","token_ref":"secret://sn-token"}`),
		"no token_ref":               json.RawMessage(`{"ci_query":"secret://other"}`),
		"token_ref not a reference":  json.RawMessage(`{"token_ref":"plain"}`),
		"not an object":              json.RawMessage(`["secret://x"]`),
	} {
		if refs, err := singleTokenReference(payload); err == nil {
			t.Errorf("%s: opened %v", name, refs)
		}
	}
}
