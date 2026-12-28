// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
)

// A rule that needs approval protects the names it covers, whichever rule or way is chosen;
// a certificate that somebody already has goes on being renewed without a new approval.
func TestServedApprovalRuleProtectsItsNames(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RequiredApprovals = 1 })
	token := func(subject string) string {
		return seedScopedTokenSubject(t, h.store, h.tenant, subject, string(authz.CertsIssue), string(authz.CertsRead),
			string(authz.IdentitiesRead), string(authz.IdentitiesWrite), string(authz.ProfilesRead), string(authz.ProfilesWrite),
			string(authz.OwnersRead), string(authz.OwnersWrite))
	}
	alice, bob := token("alice@example.test"), token("bob@example.test")
	createServedProfileVersion(t, h, alice, "first-rule", map[string]any{"max_validity": "720h", "allowed_dns_suffixes": []string{"apps.example.test"}})
	before := issueUnderServedRule(t, h, alice, "old.apps.example.test", "first-rule")
	if before.code != http.StatusOK {
		t.Fatalf("issue before any approval rule: %d %s", before.code, before.body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	protecting := createServedProfileVersionWithReview(t, h, alice, bob, "production-web", map[string]any{
		"max_validity": "720h", "requires_approval": true, "allowed_dns_suffixes": []string{"apps.example.test"}})
	if !strings.Contains(string(protecting.Spec), `"approval_covers"`) {
		t.Errorf("a new rule that needs approval does not say what it protects: %s", protecting.Spec)
	}

	other := issueUnderServedRule(t, h, alice, "pay.apps.example.test", "first-rule")
	if other.code != http.StatusForbidden || !strings.Contains(other.body, "identity_approval_required") || !strings.Contains(other.body, "production-web") {
		t.Fatalf("one person under another rule got %d %s, want a wait for a second person that names the rule", other.code, other.body)
	}

	ref := approvalForIdentityWithToken(t, h.ts, bob, other.id, "issue")
	if code, body := approveIdentityWithToken(t, h.ts, alice, other.id, "own-approval", ref); code != http.StatusForbidden {
		t.Fatalf("approving one's own request: %d %s", code, body)
	}
	var refused projections.ApprovalSelfRefused
	if err := h.log.Replay(t.Context(), 1, func(e events.Event) error {
		if e.Type != projections.EventApprovalSelfRefused {
			return nil
		}
		return json.Unmarshal(e.Data, &refused)
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(refused.Names, []string{"pay.apps.example.test"}) {
		t.Fatalf("the refused self-approval names %v", refused.Names)
	}

	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+before.id+"/transitions", alice, "deploy-old",
		map[string]string{"to": "deployed", "reason": "installed by hand"}); code != http.StatusOK {
		t.Fatalf("mark as installed: %d %s", code, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+before.id+"/transitions", alice, "renew-old",
		map[string]string{"to": "renewing", "reason": "renewal"})
	if code != http.StatusOK {
		t.Fatalf("renewal of the same names under the same rule: %d %s", code, body)
	}

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "est.apps.example.test", DNSNames: []string{"est.apps.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = h.srv.newProtocolIssuer().issueProtocolLeafChainForProfile(t.Context(), h.tenant, "est", "protected-est", csr, 0, custody.OriginRequester, "first-rule")
	if !errors.Is(err, profile.ErrApprovalRequired) {
		t.Fatalf("enrollment under another rule = %v, want approval required", err)
	}
}

type servedIssue struct {
	id, body string
	code     int
}

func issueUnderServedRule(t *testing.T, h *servedHarness, token, name, rule string) servedIssue {
	t.Helper()
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners", token, "owner-"+name, map[string]any{"name": "team " + name, "kind": "team"})
	if code != http.StatusCreated {
		t.Fatalf("owner: %d %s", code, body)
	}
	owner := jsonStringField(t, body, "id")
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", token, "identity-"+name, map[string]any{
		"kind": "x509_certificate", "name": name, "owner_id": owner, "attributes": map[string]any{"profile_name": rule}})
	if code != http.StatusCreated {
		t.Fatalf("identity: %d %s", code, body)
	}
	id := jsonStringField(t, body, "id")
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, "issue-"+name,
		map[string]string{"to": "issued", "reason": "first certificate"})
	return servedIssue{id: id, code: code, body: string(body)}
}

func jsonStringField(t *testing.T, body []byte, field string) string {
	t.Helper()
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		t.Fatal(err)
	}
	value, _ := object[field].(string)
	if value == "" {
		t.Fatalf("answer has no %s: %s", field, body)
	}
	return value
}
