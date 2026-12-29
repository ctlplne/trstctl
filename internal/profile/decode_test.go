// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"encoding/json"
	"testing"
	"time"
)

// A person writes days, weeks and years. What is stored is in hours, which every release
// reads, and the strict reading of the fields comes first.
func TestDecodeStoresLengthsOfTimeInHours(t *testing.T) {
	rule, stored, err := Decode(json.RawMessage(`{"max_validity":"90d","default_validity":"4w","acme_device_attestation":{"enabled":false,"max_age":"1d"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(rule.MaxValidity) != 90*24*time.Hour || time.Duration(rule.DefaultValidity) != 28*24*time.Hour {
		t.Errorf("read %v and %v", time.Duration(rule.MaxValidity), time.Duration(rule.DefaultValidity))
	}
	var kept struct {
		Max         string `json:"max_validity"`
		Default     string `json:"default_validity"`
		Attestation struct {
			MaxAge string `json:"max_age"`
		} `json:"acme_device_attestation"`
	}
	if err := json.Unmarshal(stored, &kept); err != nil || kept.Max != "2160h" || kept.Default != "672h" || kept.Attestation.MaxAge != "24h" {
		t.Errorf("stored %s, %v", stored, err)
	}
	for _, spec := range []string{`{"max_validity":"90d","max_validity":"1h"}`, `{"max_validity":"90d","MAX_VALIDITY":"1h"}`, `{"max_validity":"ninety days"}`} {
		if _, _, err := Decode(json.RawMessage(spec)); err == nil {
			t.Errorf("%s was accepted", spec)
		}
	}
}
