// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"
)

// Two entries of one serving agent count as one host agent; an agent that is not
// serving does not count; the entries come back with their newest certificate.
func TestSPIFFEQualificationCountsHostAgentsServingEntries(t *testing.T) {
	got := buildSPIFFEQualification(SPIFFERuntimePosture{HostEntries: []SPIFFEHostEntry{
		{SPIFFEID: "spiffe://example.org/a", Agent: "host-a", AgentServing: true,
			Last: &SPIFFEHostCertificate{Serial: "01", NotAfter: "2026-12-24T10:00:00Z", Agent: "host-a", IssuedAt: "2026-12-24T09:00:00Z"}},
		{SPIFFEID: "spiffe://example.org/b", Agent: "host-a", AgentServing: true},
		{SPIFFEID: "spiffe://example.org/c", Agent: "host-b", AgentServing: false},
	}}, time.Now())
	if got.HostAgentsServing != 1 {
		t.Fatalf("host agents serving = %d, want 1", got.HostAgentsServing)
	}
	if len(got.HostEntries) != 3 || got.HostEntries[0].Last == nil || got.HostEntries[0].Last.Serial != "01" || got.HostEntries[1].Last != nil {
		t.Fatalf("entries = %+v", got.HostEntries)
	}
	if none := buildSPIFFEQualification(SPIFFERuntimePosture{}, time.Now()); none.HostEntries == nil || none.HostAgentsServing != 0 {
		t.Fatalf("an empty posture must give an empty list, not null: %+v", none.HostEntries)
	}
}

// The CMP check says which certificate a client trusts to check a response.
func TestCMPQualificationNamesTheResponseTrust(t *testing.T) {
	detail := func(p CMPRuntimePosture) string {
		p.RATransportReady = true
		for _, check := range buildCMPQualification(p, time.Now()).Checks {
			if check.ID == "ra-transport" {
				return check.Detail
			}
		}
		t.Fatal("no ra-transport check")
		return ""
	}
	for name, tc := range map[string]struct {
		posture CMPRuntimePosture
		want    string
	}{
		"managed":     {CMPRuntimePosture{ResponseIssuerManaged: true}, "CA that signs your devices"},
		"constraints": {CMPRuntimePosture{ResponseFallback: "constraints"}, "constraints of the CA that signs your devices refuse it"},
		"signing":     {CMPRuntimePosture{ResponseFallback: "signing"}, "could not sign it"},
		"platform":    {CMPRuntimePosture{}, "platform issuing CA certificate"},
	} {
		if got := detail(tc.posture); !strings.Contains(got, tc.want) {
			t.Errorf("%s: detail %q lacks %q", name, got, tc.want)
		}
	}
}
