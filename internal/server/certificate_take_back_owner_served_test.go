// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// A certificate taken back gets its owner from the identity that survived. One that nothing
// names an owner for is work until somebody answers for it.
func TestServedTakenBackCertificateHasAnOwnerOrIsWork(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "certs:issue", "identities:read", "identities:write", "owners:read", "owners:write", "nhi:read")
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners", token, "owner", map[string]any{"name": "web team", "kind": "team"})
	if code != http.StatusCreated {
		t.Fatalf("owner: %d %s", code, body)
	}
	owner := jsonStringField(t, body, "id")
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", token, "kept", map[string]any{"kind": "x509_certificate", "name": "kept.example.test", "owner_id": owner})
	if code != http.StatusCreated {
		t.Fatalf("identity: %d %s", code, body)
	}
	identity := jsonStringField(t, body, "id")
	kept, _ := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "kept.example.test")
	orphan, _ := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "orphan.example.test")
	status, out, answer := takeBack(t, h, h.tenant, token, "both", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(kept)) + string(certPEM(orphan))})
	if status != http.StatusOK || len(out.Items) != 2 || out.Items[0].OwnerID != owner || out.Items[0].IdentityID != identity || out.Items[1].OwnerID != "" {
		t.Fatalf("take back = %d %s", status, answer)
	}
	cameBack := func() map[string]bool {
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/certificates?needs_action=true", token, nil)
		var list struct {
			Items []struct {
				ID       string `json:"id"`
				CameBack bool   `json:"came_back_unowned"`
			} `json:"items"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &list) != nil {
			t.Fatalf("list: %d %s", code, body)
		}
		found := map[string]bool{}
		for _, item := range list.Items {
			found[item.ID] = item.CameBack
		}
		return found
	}
	if work := cameBack(); !work[out.Items[1].CertificateID] || work[out.Items[0].CertificateID] {
		t.Fatalf("list of work after the take-back = %v", work)
	}
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", token, "assign", map[string]any{
		"owner_id": owner, "inventory_ids": []string{"certificate/" + out.Items[1].CertificateID}, "reason": "answers for it"})
	if code != http.StatusOK {
		t.Fatalf("assign: %d %s", code, body)
	}
	if work := cameBack(); work[out.Items[1].CertificateID] {
		t.Fatalf("an owned certificate is still listed as nobody's: %v", work)
	}
}
