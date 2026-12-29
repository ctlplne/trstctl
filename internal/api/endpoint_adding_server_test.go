// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// A refused add-a-server request names the command that fixes it and where to read the id.
func TestAddingServerRefusalsSayWhatToDo(t *testing.T) {
	const id = "3b569a49-1111-4222-8333-444444444444"
	for name, tc := range map[string]struct {
		req  endpointBindingRequest
		want string
	}{
		"no destination of its own": {endpointBindingRequest{PoolIdentityID: id}, "connector target create"},
		"bad id":                    {endpointBindingRequest{PoolIdentityID: "web", TargetID: id}, "identities list"},
		"also a replacement":        {endpointBindingRequest{PoolIdentityID: id, TargetID: id, ReplaceIdentityID: id}, "replace_identity_id"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkAddingServer(tc.req)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
	if err := checkAddingServer(endpointBindingRequest{PoolIdentityID: id, TargetID: id}); err != nil {
		t.Fatal(err)
	}
}
