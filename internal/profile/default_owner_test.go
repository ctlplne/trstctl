// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"encoding/json"
	"testing"
)

func TestDefaultOwnerIDIsACanonicalUUID(t *testing.T) {
	const team = "7c0a2f4e-5b1d-4c53-9a37-2f6d1e8b4a10"
	for spec, ok := range map[string]bool{
		`{"default_owner_id":"` + team + `"}`: true,
		`{}`:                                  true,
		`{"default_owner_id":"not-a-uuid"}`:   false,
		`{"default_owner_id":"00000000-0000-0000-0000-000000000000"}`: false,
		`{"default_owner_id":"7C0A2F4E-5B1D-4C53-9A37-2F6D1E8B4A10"}`: false,
	} {
		err := ValidateSpec(json.RawMessage(spec))
		if ok && err != nil {
			t.Errorf("%s: %v", spec, err)
		}
		if !ok && err == nil {
			t.Errorf("%s was accepted", spec)
		}
	}
}
