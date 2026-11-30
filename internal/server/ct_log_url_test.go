// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestCTLogWorkerRejectsStoredQueryStrings(t *testing.T) {
	config, err := json.Marshal(map[string]any{
		"logs":            []string{"https://ct.example.test/log?cursor=1"},
		"watched_domains": []string{"example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := ctLogDiscoverySettings(config, nil, false); err == nil {
		t.Fatal("CT log worker accepted a stored URL with a query string")
	}
}

func TestCTLogWorkerRequiresHTTPS(t *testing.T) {
	config, err := json.Marshal(map[string]any{
		"logs":            []string{"http://127.0.0.1:8080/log"},
		"watched_domains": []string{"example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := ctLogDiscoverySettings(config, nil, false); err == nil {
		t.Fatal("stored CT URL accepted without HTTPS")
	}
}

func TestCTSubmissionWorkerRequiresHTTPS(t *testing.T) {
	payload, err := json.Marshal(ctSubmissionPayload{
		Capability: ctSubmissionCapability, EntryType: ctSubmissionCertificate,
		LogURL: "http://10.20.4.2/log", LeafDER: []byte{1},
		AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"10.20.4.2/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := &issuanceDispatcher{tenantPrivateEgressCeiling: []string{"10.20.0.0/16"}}
	if err := d.handleCTSubmission(t.Context(), orchestrator.Message{Payload: payload}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("stored CT submission URL was accepted: %v", err)
	}
}

func TestCTInclusionWorkerRequiresHTTPS(t *testing.T) {
	_, _, err := checkCTInclusion(t.Context(), store.CertificateSCT{LogURL: "http://10.20.4.2/log"},
		map[string]ctTreeHead{}, []string{"10.20.0.0/16"}, false)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("stored CT inclusion URL was accepted: %v", err)
	}
}
