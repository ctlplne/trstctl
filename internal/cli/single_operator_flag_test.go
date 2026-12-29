// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// --single-operator=true sends the single-operator mark on the approval
// commands that accept it, and nowhere else.
func TestApprovalCommandsSendTheSingleOperatorMark(t *testing.T) {
	find := func(name ...string) Command {
		t.Helper()
		for _, c := range Commands() {
			if strings.Join(c.Name, " ") == strings.Join(name, " ") {
				return c
			}
		}
		t.Fatalf("no command %v", name)
		return Command{}
	}
	ceremony := find("ca", "ceremonies", "approve")
	path, _, body, _, err := buildRequest(ceremony, []string{"cer-1", "--single-operator=true"}, nil)
	var got map[string]any
	if err != nil || path != "/api/v1/ca/ceremonies/cer-1/approvals" || json.Unmarshal(body, &got) != nil || got["single_operator"] != true {
		t.Fatalf("ceremony approval = %s %s %v", path, body, err)
	}
	if _, _, body, _, err := buildRequest(ceremony, []string{"cer-1"}, nil); err != nil || body != nil {
		t.Fatalf("ceremony approval without the flag sent %s (%v)", body, err)
	}
	shared := find("approval-requests", "approve")
	_, _, body, _, err = buildRequest(shared, []string{"req-1", "sha256:abc", "--single-operator=true"}, nil)
	got = nil
	if err != nil || json.Unmarshal(body, &got) != nil || got["single_operator"] != true || got["intent_digest"] != "sha256:abc" {
		t.Fatalf("shared approval = %s %v", body, err)
	}
	if _, _, _, _, err := buildRequest(find("certificates", "list"), []string{"--single-operator=true"}, nil); err == nil {
		t.Fatal("a command that takes no approval accepted --single-operator")
	}
}
