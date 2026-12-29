// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// A trust source names the service accounts it accepts, can be tried with a proof
// without issuing anything, and a proof used twice is refused as a used proof.
func TestServedTrustSourceServiceAccountsProofTestAndProofReuse(t *testing.T) {
	l := newAgentLab(t, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{Enabled: true, TrustDomain: "served.test"}
	})
	h := l.h
	var sources struct {
		Items []struct {
			ID     string          `json:"id"`
			JWKS   json.RawMessage `json:"jwks"`
			Issuer string          `json:"issuer"`
		} `json:"items"`
	}
	if err := json.Unmarshal(l.call(http.MethodGet, "/api/v1/workloads/attester-trust-sources", l.owner, nil, http.StatusOK), &sources); err != nil || len(sources.Items) != 1 {
		t.Fatalf("trust sources = %+v (%v)", sources, err)
	}
	source := sources.Items[0]
	path := "/api/v1/workloads/attester-trust-sources/" + source.ID
	l.call(http.MethodPut, path, l.owner, map[string]any{"name": "agent-lab", "method": "k8s_sat", "issuer": source.Issuer,
		"audience": "trstctl", "jwks": source.JWKS, "allowed_service_accounts": []string{"qa/researcher"}}, http.StatusOK)
	proofOf := func(sa string) map[string]any { return l.request("unused", sa) }

	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for sa, accepted := range map[string]bool{"researcher": true, "other": false} {
		var result struct {
			Accepted bool   `json:"accepted"`
			Subject  string `json:"subject"`
			Reason   string `json:"reason"`
		}
		raw := l.call(http.MethodPost, path+"/test", l.owner, map[string]any{"payload_base64": proofOf(sa)["payload_base64"]}, http.StatusOK)
		if err := json.Unmarshal(raw, &result); err != nil || result.Accepted != accepted ||
			(accepted && result.Subject != "ns/qa/sa/researcher") || (!accepted && !strings.Contains(result.Reason, "not allowed")) {
			t.Fatalf("test of %s = %s", sa, raw)
		}
	}
	if after, err := h.log.LastSequence(t.Context()); err != nil || after != before {
		t.Fatalf("testing a proof recorded events (%d to %d, %v)", before, after, err)
	}
	l.call(http.MethodPost, path+"/test", l.stranger, map[string]any{"payload_base64": base64.StdEncoding.EncodeToString([]byte("x"))}, http.StatusForbidden)

	signed := l.signer.calls.Load()
	if status, raw := l.issue(l.owner, l.request("other-agent", "other")); status != http.StatusForbidden || l.signer.calls.Load() != signed {
		t.Fatalf("an account outside the list: HTTP %d %s", status, raw)
	}
	l.mustIssue("researcher", "researcher")

	first := proofOf("researcher")
	issue := func(key string, publicKey any) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attested-issuance", l.owner, key,
			map[string]any{"method": "k8s_sat", "payload_base64": first["payload_base64"], "public_key_pem": publicKey})
	}
	if status, raw := issue(events.NewID(), first["public_key_pem"]); status != http.StatusCreated {
		t.Fatalf("attested issuance: HTTP %d %s", status, raw)
	}
	status, raw := issue(events.NewID(), servedAttestedPublicKeyPEM(t))
	if status != http.StatusConflict || !strings.Contains(string(raw), "this proof was already used") || strings.Contains(string(raw), "Idempotency-Key was already used") {
		t.Fatalf("the same proof with another key: HTTP %d %s", status, raw)
	}
}
