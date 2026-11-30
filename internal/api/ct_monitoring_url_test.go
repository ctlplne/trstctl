// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
)

func TestCTMonitoringLogURLsRequireStableBasePaths(t *testing.T) {
	for _, raw := range []string{
		"https://ct.example.test/log?cursor=1",
		"http://127.0.0.1:8080/log?cursor=1",
		"http://127.0.0.1:8080/log",
		"http://10.20.0.4/log",
	} {
		if _, err := cleanCTLogURLs([]string{raw}); err == nil {
			t.Fatalf("CT log URL %q accepted a query string", raw)
		}
	}
	if logs, err := cleanCTLogURLs([]string{"https://ct.example.test/log"}); err != nil || len(logs) != 1 {
		t.Fatalf("valid CT log base URL: %v, %v", logs, err)
	}
	if logs, err := cleanCTLogURLs([]string{"http://127.0.0.1:8080/log"}, true); err != nil || len(logs) != 1 {
		t.Fatalf("local CT fixture URL: %v, %v", logs, err)
	}
}

func TestDiscoveryCTSourcesRequireStableLogURLs(t *testing.T) {
	for _, raw := range []json.RawMessage{
		json.RawMessage(`{"log":"https://ct.example.test/log?cursor=1"}`),
		json.RawMessage(`{"logs":["https://ct.example.test/log?cursor=1"]}`),
	} {
		if err := validateCTLogSourceURLs(raw); err == nil {
			t.Fatalf("CT discovery source accepted a log URL with a query string: %s", raw)
		}
	}
}
