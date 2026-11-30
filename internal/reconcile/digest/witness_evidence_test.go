// SPDX-License-Identifier: BUSL-1.1

package digest

import (
	"encoding/json"
	"testing"
)

func FuzzWitnessEvidenceJSONBoundary(f *testing.F) {
	for _, seed := range []string{
		`{"entries":[{"record_key":{"StableID":"team/token=rotation"}}]}`,
		`{"entries":[{"record_key":{"StableID":"team/rotation"},"note":"token=rotation"}]}`,
		`{"entries":[{"record_key":{"StableID":1}}]}`,
		`{"entries":[`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1<<20 {
			t.Skip()
		}
		if !json.Valid(payload) && !containsSecretEvidenceOutsideWitnessIdentifiers(payload) {
			t.Fatal("invalid JSON passed witness evidence validation")
		}
	})
}
