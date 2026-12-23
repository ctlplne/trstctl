// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

// A profile that is being written has no version, and its name comes beside its body. The
// refusal starts with what the author knows it by, not with an empty name.
func TestProfileRefusalNamesOnlyWhatTheProfileHas(t *testing.T) {
	for spec, want := range map[string]string{
		`{"allowed_key_algorithms":["ecdsa-p256"]}`:                        `certificate profile allowed_key_algorithms: "ecdsa-p256" is spelled "ECDSA-P256" in certificate profiles`,
		`{"name":"web","allowed_key_algorithms":["ecdsa-p256"]}`:           `profile "web" allowed_key_algorithms:`,
		`{"name":"web","version":3,"allowed_key_algorithms":["nonsense"]}`: `profile "web" v3 allowed_key_algorithms:`,
	} {
		if err := ValidateSpec(json.RawMessage(spec)); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: %v, want it to start with %s", spec, err, want)
		}
	}
}
