// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
)

func TestCTLogWorkerRejectsStoredQueryStrings(t *testing.T) {
	config, err := json.Marshal(map[string]any{
		"logs":            []string{"https://ct.example.test/log?cursor=1"},
		"watched_domains": []string{"example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := ctLogDiscoverySettings(config, nil); err == nil {
		t.Fatal("CT log worker accepted a stored URL with a query string")
	}
}
