// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// A host that trusts only the compromised CA refuses every service that moves to another CA
// under the same root. The preview names it with the command, the plan is not ready, and the
// run starts only when the root is there or a person says why it starts without.
func TestServedCompromisePreviewNamesHostsThatDoNotTrustTheNewRoot(t *testing.T) {
	f := newCompromiseFixture(t, []string{"a.lab.test"}, map[string]string{"a.lab.test": "web"})
	recordTrust := func(label string, authorities ...servedCAAuthority) {
		t.Helper()
		var findings []store.DiscoveryFinding
		for i, authority := range authorities {
			info, err := certinfo.Inspect(caCertDER(t, []byte(authority.CertificatePEM)))
			if err != nil {
				t.Fatal(err)
			}
			meta, _ := json.Marshal(map[string]string{"trust_store_kind": "os", "platform": "linux", "agent_id": f.agentID,
				"subject": info.Subject, "spki_sha256": info.SPKISHA256})
			findings = append(findings, store.DiscoveryFinding{Kind: "trust-store", Metadata: meta, Fingerprint: info.SHA256Fingerprint,
				Ref: "os//usr/local/share/ca-certificates/" + label + ".crt#" + string(rune('0'+i))})
		}
		if _, _, _, err := f.h.srv.orch.RecordAgentInventory(t.Context(), f.h.tenant, f.h.agent, f.agentID, "trust-"+label, findings); err != nil {
			t.Fatal(err)
		}
	}
	request := map[string]any{"issuer_id": f.old.ID, "replacement_authority_id": f.next.ID, "mode": "live", "reason": "its key was copied"}
	type view struct {
		Ready     bool     `json:"ready"`
		Blockers  []string `json:"blockers"`
		NewRoot   string   `json:"new_root_pem"`
		HostTrust []struct {
			HostName     string `json:"host_name"`
			HoldsNewRoot bool   `json:"holds_new_root"`
			Command      string `json:"command"`
		} `json:"host_trust"`
	}
	preview := func() view {
		var out view
		f.into(f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs/preview", request, http.StatusOK), &out)
		return out
	}
	recordTrust("intermediate-only", f.old)
	got := preview()
	if got.Ready || len(got.HostTrust) != 1 || got.HostTrust[0].HoldsNewRoot || !strings.Contains(got.HostTrust[0].Command, "new-root.pem") ||
		!strings.Contains(got.HostTrust[0].Command, "update-ca-certificates") || !strings.Contains(got.NewRoot, "BEGIN CERTIFICATE") ||
		len(got.Blockers) != 1 || !strings.Contains(got.Blockers[0], got.HostTrust[0].HostName) {
		t.Fatalf("preview with a host that trusts only the old CA: %+v", got)
	}
	refused := f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs", request, http.StatusConflict)
	if !strings.Contains(string(refused), "accept_untrusted_hosts_reason") {
		t.Fatalf("start refusal: %s", refused)
	}
	recordTrust("with-root", f.old, f.root)
	if got := preview(); !got.Ready || len(got.HostTrust) != 1 || !got.HostTrust[0].HoldsNewRoot {
		t.Fatalf("preview once the root is there: %+v", got)
	}
	recordTrust("intermediate-again", f.old)
	request["accept_untrusted_hosts_reason"] = "its clients are switched off tonight"
	if got := preview(); !got.Ready {
		t.Fatalf("preview with the reason given: %+v", got)
	}
	f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs", request, http.StatusCreated)
}
